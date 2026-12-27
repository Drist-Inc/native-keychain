#include <native_keychain/keychain.hpp>

namespace native_keychain {
namespace {

class StubBackend final : public Backend {
public:
    ReadResult read(std::string_view) override {
        return {.status = Status::Unavailable, .error = "no native keychain backend on this platform"};
    }
    std::expected<void, std::string> write(std::string_view, std::span<const std::byte>) override {
        return std::unexpected("no native keychain backend on this platform");
    }
    std::expected<void, std::string> remove(std::string_view) override {
        return std::unexpected("no native keychain backend on this platform");
    }
};

} // namespace

std::unique_ptr<Backend> create_native_backend(Options options) {
    if (options.service.empty() || options.service.contains('\0')) {
        return nullptr;
    }
    return std::make_unique<StubBackend>();
}

} // namespace native_keychain
