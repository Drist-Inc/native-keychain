#include <native_keychain/base64.hpp>
#include <native_keychain/keychain.hpp>

#include <gio/gio.h>
#include <libsecret/secret.h>

#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>

namespace native_keychain {
namespace {

std::optional<std::string> detect_kwallet_suffix() {
    const char* kde_ver = std::getenv("KDE_SESSION_VERSION");
    const char* desktop = std::getenv("DESKTOP_SESSION");
    const std::string_view ver = kde_ver ? std::string_view(kde_ver) : std::string_view{};
    const std::string_view desk = desktop ? std::string_view(desktop) : std::string_view{};
    if (ver == "4" || desk == "kde4") {
        return std::string{};
    }
    if (ver == "5" || ver == "6") {
        return std::string(ver);
    }
    return std::nullopt;
}

struct KWalletReply {
    Status status = Status::Missing;
    SecureBytes bytes{};
    bool removed = false;
    std::string error{};
};

KWalletReply kwallet_call(const Options& opts, std::string_view key, bool do_remove) {
    if (!opts.kwallet_legacy_fallback) {
        return {.status = Status::Missing};
    }
    if (!opts.kwallet_skip_suffix.empty() && key.ends_with(opts.kwallet_skip_suffix)) {
        return {.status = Status::Missing};
    }
    const auto suffix = detect_kwallet_suffix();
    if (!suffix) {
        return {.status = Status::Missing};
    }

    g_autoptr(GError) err = nullptr;
    g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &err);
    if (!bus) {
        return {.status = Status::Unavailable, .error = err ? err->message : "session bus unavailable"};
    }

    const std::string bus_name = "org.kde.kwalletd" + *suffix;
    const std::string obj_path = "/modules/kwalletd" + *suffix;
    constexpr const char* iface = "org.kde.KWallet";
    constexpr gint kTimeoutMs = 5000;

    auto call = [&](const char* method, GVariant* params, GError** call_err) -> GVariant* {
        return g_dbus_connection_call_sync(
            bus, bus_name.c_str(), obj_path.c_str(), iface, method, params, nullptr,
            G_DBUS_CALL_FLAGS_NONE, kTimeoutMs, nullptr, call_err);
    };

    g_autoptr(GVariant) wallet_res = call("networkWallet", nullptr, &err);
    if (!wallet_res) {
        if (err && g_dbus_error_is_remote_error(err)) {
            g_autofree gchar* remote = g_dbus_error_get_remote_error(err);
            if (remote && std::strcmp(remote, "org.freedesktop.DBus.Error.ServiceUnknown") == 0) {
                return {.status = Status::Missing};
            }
        }
        return {.status = Status::Unavailable, .error = err ? err->message : "kwallet networkWallet failed"};
    }

    const gchar* wallet_name = nullptr;
    g_variant_get(wallet_res, "(&s)", &wallet_name);
    if (!wallet_name) {
        return {.status = Status::Unavailable, .error = "empty wallet name"};
    }

    g_autoptr(GVariant) open_res =
        call("open", g_variant_new("(sxs)", wallet_name, gint64{0}, opts.service.c_str()), &err);
    if (!open_res) {
        return {.status = Status::Unavailable, .error = err ? err->message : "kwallet open failed"};
    }
    gint32 handle = -1;
    g_variant_get(open_res, "(i)", &handle);
    if (handle < 0) {
        return {.status = Status::Unavailable, .error = "kwallet access denied"};
    }

    const std::string key_str(key);
    g_autoptr(GVariant) has_res =
        call("hasEntry", g_variant_new("(isss)", handle, opts.service.c_str(), key_str.c_str(), opts.service.c_str()),
             &err);
    if (!has_res) {
        return {.status = Status::Unavailable, .error = err ? err->message : "kwallet hasEntry failed"};
    }
    gboolean exists = FALSE;
    g_variant_get(has_res, "(b)", &exists);
    if (!exists) {
        return {.status = Status::Missing};
    }

    if (do_remove) {
        g_autoptr(GVariant) rem_res = call(
            "removeEntry",
            g_variant_new("(isss)", handle, opts.service.c_str(), key_str.c_str(), opts.service.c_str()), &err);
        if (!rem_res) {
            return {.status = Status::Unavailable, .error = err ? err->message : "kwallet removeEntry failed"};
        }
        gint32 rc = -1;
        g_variant_get(rem_res, "(i)", &rc);
        return {.status = (rc == 0) ? Status::Found : Status::Unavailable, .removed = (rc == 0)};
    }

    g_autoptr(GVariant) read_res =
        call("readEntry",
             g_variant_new("(isss)", handle, opts.service.c_str(), key_str.c_str(), opts.service.c_str()), &err);
    if (!read_res) {
        return {.status = Status::Unavailable, .error = err ? err->message : "kwallet readEntry failed"};
    }

    g_autoptr(GVariant) arr = g_variant_get_child_value(read_res, 0);
    gsize n_bytes = 0;
    const void* raw = g_variant_get_fixed_array(arr, &n_bytes, 1);
    SecureBytes secret;
    if (raw && n_bytes > 0) {
        secret = SecureBytes(std::span<const std::byte>(static_cast<const std::byte*>(raw), n_bytes));
    }
    return {.status = Status::Found, .bytes = std::move(secret)};
}

class LinuxBackend final : public Backend {
public:
    explicit LinuxBackend(Options options) : options_(std::move(options)) {
        schema_.name = options_.schema_name.c_str();
        schema_.flags = SECRET_SCHEMA_DONT_MATCH_NAME;
        schema_.attributes[0] = {"user", SECRET_SCHEMA_ATTRIBUTE_STRING};
        schema_.attributes[1] = {"server", SECRET_SCHEMA_ATTRIBUTE_STRING};
        schema_.attributes[2] = {"type", SECRET_SCHEMA_ATTRIBUTE_STRING};
        schema_.attributes[3] = {nullptr, SECRET_SCHEMA_ATTRIBUTE_STRING};
    }

    ReadResult read(std::string_view key) override {
        if (key.empty() || key.find('\0') != std::string_view::npos) {
            return {.status = Status::Missing, .error = "invalid key"};
        }
        const std::string key_str(key);
        g_autoptr(GError) error = nullptr;

        for (const bool binary : {false, true}) {
            gchar* password = secret_password_lookup_sync(
                &schema_, nullptr, &error,
                "user", key_str.c_str(),
                "server", options_.service.c_str(),
                "type", binary ? "base64" : "plaintext",
                nullptr);
            if (error) {
                break;
            }
            if (!password) {
                continue;
            }
            const std::size_t len = std::strlen(password);
            const std::string_view view(password, len);
            if (!binary) {
                SecureBytes out = SecureBytes::from_string(view);
                secret_password_free(password);
                return {.status = Status::Found, .bytes = std::move(out)};
            }
            auto decoded = base64_decode(view);
            secret_password_free(password);
            if (!decoded) {
                return {.status = Status::Unavailable, .error = decoded.error()};
            }
            return {.status = Status::Found, .bytes = std::move(*decoded)};
        }

        const auto wallet = kwallet_call(options_, key, /*do_remove=*/false);
        if (wallet.status == Status::Found) {
            return {.status = Status::Found, .bytes = std::move(wallet.bytes)};
        }
        if (wallet.status == Status::Unavailable) {
            return {.status = Status::Unavailable, .error = wallet.error};
        }
        if (error) {
            return {.status = Status::Unavailable, .error = error->message};
        }
        return {.status = Status::Missing};
    }

    std::expected<void, std::string> write(
        std::string_view key, std::span<const std::byte> bytes) override {
        if (key.empty() || key.find('\0') != std::string_view::npos) {
            return std::unexpected("invalid key");
        }
        auto encoded = base64_encode(bytes);
        if (!encoded) {
            return std::unexpected(encoded.error());
        }

        // Null-terminated secret buffer wiped on scope exit via SecureBytes.
        SecureBytes cstr(encoded->size() + 1u);
        if (!encoded->empty()) {
            std::memcpy(cstr.data(), encoded->data(), encoded->size());
        }
        cstr.data()[encoded->size()] = std::byte{0};

        const std::string key_str(key);
        const std::string label = key_str + "@" + options_.service;
        g_autoptr(GError) error = nullptr;
        const gboolean ok = secret_password_store_sync(
            &schema_, SECRET_COLLECTION_DEFAULT, label.c_str(),
            reinterpret_cast<const gchar*>(cstr.data()), nullptr, &error,
            "user", key_str.c_str(),
            "server", options_.service.c_str(),
            "type", "base64",
            nullptr);
        if (!ok) {
            return std::unexpected(error ? std::string(error->message) : "secret_password_store_sync failed");
        }
        return {};
    }

    std::expected<void, std::string> remove(std::string_view key) override {
        if (key.empty() || key.find('\0') != std::string_view::npos) {
            return std::unexpected("invalid key");
        }
        const std::string key_str(key);
        g_autoptr(GError) error = nullptr;
        // Omit "type" attribute to clear both plaintext and base64 entries.
        const gboolean removed = secret_password_clear_sync(
            &schema_, nullptr, &error,
            "user", key_str.c_str(),
            "server", options_.service.c_str(),
            nullptr);
        if (!removed) {
            const auto wallet = kwallet_call(options_, key, /*do_remove=*/true);
            if (wallet.status == Status::Found && wallet.removed) {
                return {};
            }
            if (wallet.status == Status::Unavailable) {
                return std::unexpected(wallet.error);
            }
        }
        if (error) {
            return std::unexpected(error->message);
        }
        return {};
    }

private:
    Options options_;
    SecretSchema schema_{};
};

} // namespace

std::unique_ptr<Backend> create_native_backend(Options options) {
    if (options.service.empty()) {
        return nullptr;
    }
    if (options.schema_name.empty()) {
        options.schema_name = "org.qt.keychain";
    }
    return std::make_unique<LinuxBackend>(std::move(options));
}

} // namespace native_keychain
