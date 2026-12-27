#include <native_keychain/base64.hpp>
#include <native_keychain/keychain.hpp>

#include <gio/gio.h>
#include <libsecret/secret.h>

#include <cstdlib>
#include <optional>
#include <string>
#include <utility>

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

bool valid_name(std::string_view name) {
    // A positive length also makes g_utf8_validate reject embedded NULs.
    return !name.empty() && std::in_range<gssize>(name.size()) &&
           g_utf8_validate(name.data(), static_cast<gssize>(name.size()), nullptr);
}

ReadResult kwallet_call(const Options& opts, std::string_view key, bool do_remove) {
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

    const char* destination = bus_name.c_str();
    auto call = [&](const char* method, GVariant* params, const char* reply, GError** call_err) -> GVariant* {
        return g_dbus_connection_call_sync(
            bus, destination, obj_path.c_str(), iface, method, params, G_VARIANT_TYPE(reply),
            G_DBUS_CALL_FLAGS_NONE, kTimeoutMs, nullptr, call_err);
    };

    g_autoptr(GVariant) wallet_res = call("networkWallet", nullptr, "(s)", &err);
    if (!wallet_res) {
        if (g_error_matches(err, G_DBUS_ERROR, G_DBUS_ERROR_SERVICE_UNKNOWN)) {
            return {.status = Status::Missing};
        }
        return {.status = Status::Unavailable, .error = err ? err->message : "kwallet networkWallet failed"};
    }

    const gchar* wallet_name = nullptr;
    g_variant_get(wallet_res, "(&s)", &wallet_name);
    if (!wallet_name || !*wallet_name) {
        return {.status = Status::Unavailable, .error = "empty wallet name"};
    }

    // The compatibility daemon owns the unversioned name plus both versioned aliases.
    // Older daemons share wallet handles, including early kwalletd6 releases.
    auto name_owner = [&](const char* name) {
        return g_dbus_connection_call_sync(
            bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            "GetNameOwner", g_variant_new("(s)", name), G_VARIANT_TYPE("(s)"),
            G_DBUS_CALL_FLAGS_NONE, kTimeoutMs, nullptr, &err);
    };
    g_autoptr(GVariant) owner = name_owner(destination);
    if (!owner) {
        return {.status = Status::Unavailable, .error = err->message};
    }
    g_variant_get(owner, "(&s)", &destination);
    g_autoptr(GVariant) compat = name_owner("org.kde.kwalletd");
    if (!compat && !g_error_matches(err, G_DBUS_ERROR, G_DBUS_ERROR_NAME_HAS_NO_OWNER)) {
        return {.status = Status::Unavailable, .error = err->message};
    }
    g_clear_error(&err);
    const bool per_app_handle = !suffix->empty() && compat && g_variant_equal(owner, compat);

    g_autoptr(GVariant) open_res =
        call("open", g_variant_new("(sxs)", wallet_name, gint64{0}, opts.service.c_str()), "(i)", &err);
    if (!open_res) {
        return {.status = Status::Unavailable, .error = err ? err->message : "kwallet open failed"};
    }
    gint32 handle = -1;
    g_variant_get(open_res, "(i)", &handle);
    if (handle < 0) {
        return {.status = Status::Unavailable, .error = "kwallet access denied"};
    }

    struct WalletSession {
        decltype(call)& invoke;
        gint32 handle;
        const char* app;
        bool per_app_handle;

        int try_close(bool force) const {
            g_autoptr(GVariant) reply = invoke(
                "close", g_variant_new("(ibs)", handle, force, app), "(i)", nullptr);
            if (!reply) return -1;
            gint32 rc;
            g_variant_get(reply, "(i)", &rc);
            return rc;
        }

        int close() const {
            const int rc = try_close(false);
            if (rc != 1) return rc;
            // KWallet 5 releases our session while leaving the shared wallet open.
            // KWallet 6.20 retains the per-application handle until forced.
            return per_app_handle ? try_close(true) : 0;
        }

        ReadResult finish(ReadResult result) {
            const int rc = close();
            handle = -1;
            if (rc != 0) {
                if (!result.error.empty()) result.error += ". ";
                result.error += "kwallet close failed: " + std::to_string(rc);
                return {.status = Status::Unavailable, .error = std::move(result.error)};
            }
            return result;
        }

        ~WalletSession() {
            if (handle >= 0) close();
        }
    } session{call, handle, opts.service.c_str(), per_app_handle};

    const std::string key_str(key);
    g_autoptr(GVariant) has_res =
        call("hasEntry", g_variant_new("(isss)", handle, opts.service.c_str(), key_str.c_str(), opts.service.c_str()),
             "(b)", &err);
    if (!has_res) {
        return session.finish({.status = Status::Unavailable, .error = err ? err->message : "kwallet hasEntry failed"});
    }
    gboolean exists = FALSE;
    g_variant_get(has_res, "(b)", &exists);
    if (!exists) {
        return session.finish({.status = Status::Missing});
    }

    if (do_remove) {
        g_autoptr(GVariant) rem_res = call(
            "removeEntry",
            g_variant_new("(isss)", handle, opts.service.c_str(), key_str.c_str(), opts.service.c_str()), "(i)", &err);
        if (!rem_res) {
            return session.finish({.status = Status::Unavailable,
                                   .error = err ? err->message : "kwallet removeEntry failed"});
        }
        gint32 rc = -1;
        g_variant_get(rem_res, "(i)", &rc);
        if (rc != 0) {
            return session.finish({.status = Status::Unavailable,
                                   .error = "kwallet removeEntry failed: " + std::to_string(rc)});
        }
        return session.finish({.status = Status::Found});
    }

    g_autoptr(GVariant) read_res =
        call("readEntry",
             g_variant_new("(isss)", handle, opts.service.c_str(), key_str.c_str(), opts.service.c_str()), "(ay)", &err);
    if (!read_res) {
        return session.finish({.status = Status::Unavailable, .error = err ? err->message : "kwallet readEntry failed"});
    }

    g_autoptr(GVariant) arr = g_variant_get_child_value(read_res, 0);
    gsize n_bytes = 0;
    const void* raw = g_variant_get_fixed_array(arr, &n_bytes, 1);
    SecureBytes secret;
    if (raw && n_bytes > 0) {
        secret = SecureBytes(std::span<const std::byte>(static_cast<const std::byte*>(raw), n_bytes));
    }
    return session.finish({.status = Status::Found, .bytes = std::move(secret)});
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
        if (!valid_name(key)) {
            return {.status = Status::Unavailable, .error = "invalid key"};
        }
        const std::string key_str(key);
        g_autoptr(GError) error = nullptr;

        // Writes always use base64, even when a legacy plaintext item still exists.
        for (const bool binary : {true, false}) {
            g_autoptr(GHashTable) attrs = secret_attributes_build(
                &schema_, "user", key_str.c_str(), "server", options_.service.c_str(),
                "type", binary ? "base64" : "plaintext", nullptr);
            std::unique_ptr<gchar, decltype(&secret_password_free)> password(
                secret_password_lookupv_nonpageable_sync(&schema_, attrs, nullptr, &error),
                secret_password_free);
            if (error) {
                break;
            }
            if (!password) {
                if (auto absent = confirm_absent(attrs); !absent) {
                    return {.status = Status::Unavailable, .error = absent.error()};
                }
                continue;
            }
            const std::string_view view(password.get());
            if (!binary) {
                return {.status = Status::Found, .bytes = SecureBytes::from_string(view)};
            }
            auto decoded = base64_decode(view);
            if (!decoded) {
                return {.status = Status::Unavailable, .error = decoded.error()};
            }
            return {.status = Status::Found, .bytes = std::move(*decoded)};
        }

        return legacy_fallback(key, /*do_remove=*/false, error);
    }

    std::expected<void, std::string> write(
        std::string_view key, std::span<const std::byte> bytes) override {
        if (!valid_name(key)) {
            return std::unexpected("invalid key");
        }
        auto encoded = base64_encode(bytes);
        if (!encoded) {
            return std::unexpected(encoded.error());
        }

        // Add the C terminator and wipe the previous buffer on reallocation.
        encoded->resize(encoded->size() + 1u);

        const std::string key_str(key);
        const std::string label = key_str + "@" + options_.service;
        g_autoptr(GError) error = nullptr;
        const gboolean ok = secret_password_store_sync(
            &schema_, SECRET_COLLECTION_DEFAULT, label.c_str(),
            reinterpret_cast<const gchar*>(encoded->data()), nullptr, &error,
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
        if (!valid_name(key)) {
            return std::unexpected("invalid key");
        }
        const std::string key_str(key);
        g_autoptr(GError) error = nullptr;
        // Omit "type" attribute to clear both plaintext and base64 entries.
        g_autoptr(GHashTable) attrs = secret_attributes_build(
            &schema_, "user", key_str.c_str(), "server", options_.service.c_str(), nullptr);
        secret_password_clearv_sync(&schema_, attrs, nullptr, &error);
        if (!error) {
            // Clear can delete unlocked records and leave locked ones behind.
            if (auto absent = confirm_absent(attrs); !absent) {
                return absent;
            }
        }
        // A successful clear must not reveal an older KWallet entry on the next read.
        const auto wallet = legacy_fallback(key, /*do_remove=*/true, error);
        if (wallet.status == Status::Unavailable) {
            return std::unexpected(wallet.error);
        }
        return {};
    }

private:
    std::expected<void, std::string> confirm_absent(GHashTable* attrs) const {
        // Check the selected backend for locked matches without requesting another unlock.
        g_autoptr(GError) error = nullptr;
        g_autolist(GObject) matches = secret_password_searchv_sync(
            &schema_, attrs, SECRET_SEARCH_NONE, nullptr, &error);
        if (error) {
            return std::unexpected(error->message);
        }
        if (matches) {
            return std::unexpected("matching secret is locked or unavailable");
        }
        return {};
    }

    ReadResult legacy_fallback(std::string_view key, bool do_remove, const GError* error) const {
        // KDE may have no Secret Service. Other failures must remain visible.
        if (error && !g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_SERVICE_UNKNOWN)) {
            return {.status = Status::Unavailable, .error = error->message};
        }
        auto wallet = kwallet_call(options_, key, do_remove);
        if (error && wallet.status == Status::Missing) {
            return {.status = Status::Unavailable, .error = error->message};
        }
        return wallet;
    }

    Options options_;
    SecretSchema schema_{};
};

} // namespace

std::unique_ptr<Backend> create_native_backend(Options options) {
    if (!valid_name(options.service) || (!options.schema_name.empty() && !valid_name(options.schema_name))) {
        return nullptr;
    }
    if (options.schema_name.empty()) {
        options.schema_name = "org.qt.keychain";
    }
    return std::make_unique<LinuxBackend>(std::move(options));
}

} // namespace native_keychain
