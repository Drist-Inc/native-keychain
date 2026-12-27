#include <native_keychain/keychain.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dpapi.h>
#include <wincred.h>

#include <limits>
#include <string>

namespace native_keychain {
namespace {

std::expected<std::wstring, std::string> utf8_to_wide(std::string_view utf8) {
    if (utf8.empty()) {
        return std::wstring{};
    }
    if (utf8.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return std::unexpected("string too long");
    }
    const int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return std::unexpected("invalid UTF-8 string");
    }
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                            static_cast<int>(utf8.size()), wide.data(), needed) <= 0) {
        return std::unexpected("UTF-8 conversion failed");
    }
    return wide;
}

std::expected<SecureBytes, std::string> dpapi_impl(std::span<const std::byte> data, bool protect) {
    if (data.size() > static_cast<std::size_t>(std::numeric_limits<DWORD>::max())) {
        return std::unexpected("DPAPI payload exceeds DWORD limit");
    }
    SecureBytes copy(data);
    DATA_BLOB input{
        static_cast<DWORD>(copy.size()),
        copy.empty() ? nullptr : reinterpret_cast<BYTE*>(copy.data()),
    };
    DATA_BLOB output{};
    const BOOL ok = protect
        ? CryptProtectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)
        : CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output);
    if (!ok) {
        return std::unexpected("DPAPI error: " + std::to_string(GetLastError()));
    }
    const auto release = [size = output.cbData](BYTE* ptr) noexcept {
        secure_zero(ptr, size);
        LocalFree(ptr);
    };
    const std::unique_ptr<BYTE, decltype(release)> buffer(output.pbData, release);
    if (!buffer && output.cbData != 0) {
        return std::unexpected("invalid DPAPI output");
    }
    return SecureBytes::from_bytes({buffer.get(), output.cbData});
}

void free_credential(PCREDENTIALW credential) noexcept {
    secure_zero(credential->CredentialBlob, credential->CredentialBlobSize);
    for (DWORD i = 0; i < credential->AttributeCount; ++i) {
        const auto& attr = credential->Attributes[i];
        secure_zero(attr.Value, attr.ValueSize);
    }
    CredFree(credential);
}

class WindowsBackend final : public Backend {
public:
    explicit WindowsBackend(Options options) : options_(std::move(options)) {}

    ReadResult read(std::string_view key) override {
        if (key.empty() || key.contains('\0')) {
            return {.status = Status::Unavailable, .error = "invalid key"};
        }
        auto target = utf8_to_wide(std::string(key) + "@" + options_.service);
        if (!target) {
            return {.status = Status::Unavailable, .error = target.error()};
        }
        PCREDENTIALW credential = nullptr;
        if (!CredReadW(target->c_str(), CRED_TYPE_GENERIC, 0, &credential)) {
            const DWORD err = GetLastError();
            return {
                .status = (err == ERROR_NOT_FOUND) ? Status::Missing : Status::Unavailable,
                .error = (err == ERROR_NOT_FOUND) ? std::string{} : ("CredReadW failed: " + std::to_string(err)),
            };
        }

        std::unique_ptr<CREDENTIALW, decltype(&free_credential)> owner(credential, free_credential);
        SecureBytes bytes;
        if (credential->CredentialBlob && credential->CredentialBlobSize > 0) {
            bytes = SecureBytes::from_bytes(
                std::span<const uint8_t>(credential->CredentialBlob, credential->CredentialBlobSize));
        }

        // Large legacy records split one DPAPI blob across CredentialBlob and Attributes.
        if (credential->AttributeCount != 0) {
            for (DWORD i = 0; i < credential->AttributeCount; ++i) {
                const auto& attr = credential->Attributes[i];
                if (attr.Value && attr.ValueSize > 0) {
                    bytes.append(std::as_bytes(std::span<const uint8_t>(attr.Value, attr.ValueSize)));
                }
            }
            owner.reset();
            auto plain = dpapi_unprotect(bytes.span());
            if (!plain) {
                return {.status = Status::Unavailable, .error = plain.error()};
            }
            return {.status = Status::Found, .bytes = std::move(*plain)};
        }

        return {.status = Status::Found, .bytes = std::move(bytes)};
    }

    std::expected<void, std::string> write(
        std::string_view key, std::span<const std::byte> bytes) override {
        if (key.empty() || key.contains('\0')) {
            return std::unexpected("invalid key");
        }
        if (bytes.size() > CRED_MAX_CREDENTIAL_BLOB_SIZE) {
            return std::unexpected("secret exceeds Windows Credential Manager single-blob limit");
        }
        auto target = utf8_to_wide(std::string(key) + "@" + options_.service);
        auto user = utf8_to_wide(key);
        if (!target) {
            return std::unexpected(target.error());
        }
        if (!user) {
            return std::unexpected(user.error());
        }

        SecureBytes copy(bytes);
        CREDENTIALW cred{};
        cred.Type = CRED_TYPE_GENERIC;
        cred.TargetName = target->data();
        cred.UserName = user->data();
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
        cred.CredentialBlobSize = static_cast<DWORD>(copy.size());
        cred.CredentialBlob = copy.empty() ? nullptr : reinterpret_cast<LPBYTE>(copy.data());

        if (!CredWriteW(&cred, 0)) {
            return std::unexpected("CredWriteW failed: " + std::to_string(GetLastError()));
        }
        return {};
    }

    std::expected<void, std::string> remove(std::string_view key) override {
        if (key.empty() || key.contains('\0')) {
            return std::unexpected("invalid key");
        }
        auto target = utf8_to_wide(std::string(key) + "@" + options_.service);
        if (!target) {
            return std::unexpected(target.error());
        }
        if (!CredDeleteW(target->c_str(), CRED_TYPE_GENERIC, 0)) {
            const DWORD err = GetLastError();
            if (err != ERROR_NOT_FOUND) {
                return std::unexpected("CredDeleteW failed: " + std::to_string(err));
            }
        }
        return {};
    }

private:
    Options options_;
};

} // namespace

std::expected<SecureBytes, std::string> dpapi_protect(std::span<const std::byte> plaintext) {
    return dpapi_impl(plaintext, /*protect=*/true);
}

std::expected<SecureBytes, std::string> dpapi_unprotect(std::span<const std::byte> ciphertext) {
    return dpapi_impl(ciphertext, /*protect=*/false);
}

std::unique_ptr<Backend> create_native_backend(Options options) {
    if (options.service.empty() || options.service.contains('\0')) {
        return nullptr;
    }
    return std::make_unique<WindowsBackend>(std::move(options));
}

} // namespace native_keychain
