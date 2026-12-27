#include <native_keychain/keychain.hpp>

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <limits>
#include <string>

namespace native_keychain {
namespace {

CFMutableDictionaryRef make_dict() {
    return CFDictionaryCreateMutable(
        nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

CFStringRef to_cf_string(std::string_view text) {
    if (text.size() > static_cast<std::size_t>(std::numeric_limits<CFIndex>::max())) {
        return nullptr;
    }
    return CFStringCreateWithBytes(
        nullptr, reinterpret_cast<const UInt8*>(text.data()),
        static_cast<CFIndex>(text.size()), kCFStringEncodingUTF8, false);
}

CFMutableDictionaryRef make_query(std::string_view service, std::string_view key) {
    CFMutableDictionaryRef item = make_dict();
    CFStringRef cf_service = to_cf_string(service);
    CFStringRef cf_account = to_cf_string(key);
    if (!item || !cf_service || !cf_account) {
        if (cf_account) CFRelease(cf_account);
        if (cf_service) CFRelease(cf_service);
        if (item) CFRelease(item);
        return nullptr;
    }
    CFDictionarySetValue(item, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(item, kSecAttrService, cf_service);
    CFDictionarySetValue(item, kSecAttrAccount, cf_account);
    CFRelease(cf_account);
    CFRelease(cf_service);
    return item;
}

class MacOSBackend final : public Backend {
public:
    explicit MacOSBackend(Options options) : options_(std::move(options)) {}

    ReadResult read(std::string_view key) override {
        if (key.empty() || key.contains('\0')) {
            return {.status = Status::Unavailable, .error = "invalid key"};
        }
        CFMutableDictionaryRef item = make_query(options_.service, key);
        if (!item) {
            return {.status = Status::Unavailable, .error = "failed to build keychain query"};
        }
        CFDictionarySetValue(item, kSecReturnData, kCFBooleanTrue);
        CFTypeRef data = nullptr;
        const OSStatus status = SecItemCopyMatching(item, &data);
        CFRelease(item);

        const std::unique_ptr<const void, decltype(&CFRelease)> result(data, CFRelease);
        if (status == errSecItemNotFound) {
            return {.status = Status::Missing};
        }
        if (status != errSecSuccess) {
            return {.status = Status::Unavailable, .error = "SecItemCopyMatching failed: " + std::to_string(status)};
        }

        if (!data || CFGetTypeID(data) != CFDataGetTypeID()) {
            return {.status = Status::Unavailable, .error = "invalid keychain result"};
        }
        const auto cf_data = static_cast<CFDataRef>(data);
        const CFIndex len = CFDataGetLength(cf_data);
        const UInt8* ptr = CFDataGetBytePtr(cf_data);
        if (len < 0 || (!ptr && len != 0)) {
            return {.status = Status::Unavailable, .error = "invalid keychain data"};
        }
        return {.status = Status::Found,
                .bytes = SecureBytes::from_bytes({ptr, static_cast<std::size_t>(len)})};
    }

    std::expected<void, std::string> write(
        std::string_view key, std::span<const std::byte> bytes) override {
        if (key.empty() || key.contains('\0') ||
            bytes.size() > static_cast<std::size_t>(std::numeric_limits<CFIndex>::max())) {
            return std::unexpected("invalid key or payload size");
        }
        CFMutableDictionaryRef item = make_query(options_.service, key);
        // The caller owns the buffer for the duration of these synchronous calls.
        CFDataRef cf_data = CFDataCreateWithBytesNoCopy(
            nullptr, reinterpret_cast<const UInt8*>(bytes.data()), static_cast<CFIndex>(bytes.size()), kCFAllocatorNull);
        CFMutableDictionaryRef update = make_dict();
        if (!item || !cf_data || !update) {
            if (update) CFRelease(update);
            if (cf_data) CFRelease(cf_data);
            if (item) CFRelease(item);
            return std::unexpected("failed to allocate CoreFoundation objects");
        }

        CFDictionarySetValue(update, kSecValueData, cf_data);
        OSStatus status = SecItemUpdate(item, update);
        if (status == errSecItemNotFound) {
            CFDictionarySetValue(item, kSecValueData, cf_data);
            status = SecItemAdd(item, nullptr);
            if (status == errSecDuplicateItem) {
                // A concurrent writer created the item after the first update.
                CFDictionaryRemoveValue(item, kSecValueData);
                status = SecItemUpdate(item, update);
            }
        }
        CFRelease(update);
        CFRelease(cf_data);
        CFRelease(item);
        if (status != errSecSuccess) {
            return std::unexpected("keychain write failed: " + std::to_string(status));
        }
        return {};
    }

    std::expected<void, std::string> remove(std::string_view key) override {
        if (key.empty() || key.contains('\0')) {
            return std::unexpected("invalid key");
        }
        CFMutableDictionaryRef item = make_query(options_.service, key);
        if (!item) {
            return std::unexpected("failed to build keychain query");
        }
        const OSStatus status = SecItemDelete(item);
        CFRelease(item);
        if (status != errSecSuccess && status != errSecItemNotFound) {
            return std::unexpected("SecItemDelete failed: " + std::to_string(status));
        }
        return {};
    }

private:
    Options options_;
};

} // namespace

std::unique_ptr<Backend> create_native_backend(Options options) {
    if (options.service.empty() || options.service.contains('\0')) {
        return nullptr;
    }
    return std::make_unique<MacOSBackend>(std::move(options));
}

} // namespace native_keychain
