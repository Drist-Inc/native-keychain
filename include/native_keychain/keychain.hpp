#pragma once

#include <native_keychain/secure_bytes.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>

namespace native_keychain {

enum class Status {
    Found,
    Missing,
    Unavailable,
};

struct ReadResult {
    Status status = Status::Unavailable;
    SecureBytes bytes{};
    std::string error{};
};

struct Options {
    // Service / application identifier (e.g. "MyApp"). Must be non-empty and contain no NULs.
    std::string service;

    // Linux libsecret schema name (compatible with QtKeychain's "org.qt.keychain" by default).
    std::string schema_name = "org.qt.keychain";

    // Linux only: fall back to KDE KWallet 5/6 D-Bus read/remove for legacy binary entries.
    bool kwallet_legacy_fallback = false;

    // Linux only: keys ending with this suffix skip KWallet legacy lookup (e.g. "/master-key").
    std::string kwallet_skip_suffix{};
};

class Backend {
public:
    virtual ~Backend() = default;

    // Reads a secret stored under `key`.
    [[nodiscard]] virtual ReadResult read(std::string_view key) = 0;

    // Writes (creates or replaces) a secret stored under `key`.
    [[nodiscard]] virtual std::expected<void, std::string> write(
        std::string_view key, std::span<const std::byte> bytes) = 0;

    // Removes a secret stored under `key`. Succeeds if the key is already absent.
    [[nodiscard]] virtual std::expected<void, std::string> remove(std::string_view key) = 0;
};

// Creates the OS-native keychain backend for the current platform.
// Returns nullptr for an empty service or one containing a NUL.
// Native keys must be non-empty UTF-8 without NULs. Invalid reads return Unavailable.
[[nodiscard]] std::unique_ptr<Backend> create_native_backend(Options options);

#if defined(_WIN32)
// Windows DPAPI helpers (CRYPTPROTECT_UI_FORBIDDEN) with automatic memory wiping.
[[nodiscard]] std::expected<SecureBytes, std::string> dpapi_protect(std::span<const std::byte> plaintext);
[[nodiscard]] std::expected<SecureBytes, std::string> dpapi_unprotect(std::span<const std::byte> ciphertext);
#endif

// Thread-safe in-memory Backend implementation for deterministic testing and fault injection.
class MemoryBackend final : public Backend {
public:
    struct Faults {
        bool unavailable = false;
        bool fail_write = false;
        bool fail_remove = false;
    };

    ReadResult read(std::string_view key) override;
    std::expected<void, std::string> write(std::string_view key, std::span<const std::byte> bytes) override;
    std::expected<void, std::string> remove(std::string_view key) override;

    void set_faults(Faults faults);
    [[nodiscard]] std::size_t size() const;
    void clear();

private:
    mutable std::mutex mutex_;
    std::unordered_map<std::string, SecureBytes> records_;
    Faults faults_{};
};

} // namespace native_keychain
