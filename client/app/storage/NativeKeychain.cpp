#include <QtSystemDetection>

#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
// Include GIO before Qt defines its signals macro.
#include <libsecret/secret.h>

#include <QDBusConnection>
#include <QDBusReply>
#elif defined(Q_OS_DARWIN)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#elif defined(Q_OS_WIN)
#include <qt_windows.h>

#include <dpapi.h>
#include <openssl/mem.h>
#include <wincred.h>
#elif defined(Q_OS_ANDROID)
#include <QJniArray>
#include <QSettings>
#endif

#include "storage/SecretStore.h"

#ifdef Q_OS_WIN
QByteArray SecretBackend::dpapi(QByteArray data, bool protect) {
    DATA_BLOB input{static_cast<DWORD>(data.size()), reinterpret_cast<BYTE*>(data.data())}, output{};
    const BOOL ok =
        protect ? CryptProtectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)
                : CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output);
    if (protect)
        OPENSSL_cleanse(data.data(), data.size());
    if (!ok)
        return {};
    QByteArray result(reinterpret_cast<const char*>(output.pbData), output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
}
#endif

namespace {
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    constexpr auto schema = [] {
        SecretSchema value{};
        value.name = "org.qt.keychain";
        value.flags = SECRET_SCHEMA_DONT_MATCH_NAME;
        value.attributes[0] = {"user", SECRET_SCHEMA_ATTRIBUTE_STRING};
        value.attributes[1] = {"server", SECRET_SCHEMA_ATTRIBUTE_STRING};
        value.attributes[2] = {"type", SECRET_SCHEMA_ATTRIBUTE_STRING};
        return value;
    }();

    // Plasma could store v1 binary records directly in the network wallet.
    std::optional<QDBusMessage> legacyWallet(const QString& key, const QString& method) {
        if (key.endsWith("/master-key"))
            return {};
        auto version = qEnvironmentVariable("KDE_SESSION_VERSION");
        if (version == "4" || qEnvironmentVariable("DESKTOP_SESSION") == "kde4")
            version.clear();
        else if (version != "5" && version != "6")
            return {};

        const auto bus = QDBusConnection::sessionBus();
        const auto call = [&](const QString& name, const QVariantList& args = {}) {
            auto message = QDBusMessage::createMethodCall("org.kde.kwalletd" + version,
                                                          "/modules/kwalletd" + version,
                                                          "org.kde.KWallet",
                                                          name);
            message.setArguments(args);
            return bus.call(message);
        };
        const QDBusReply<QString> wallet = call("networkWallet");
        if (!wallet.isValid()) {
            if (wallet.error().type() == QDBusError::ServiceUnknown)
                return {};
            return QDBusMessage::createError(wallet.error());
        }
        const QString service = QStringLiteral("Driscord");
        const QDBusReply<int> handle = call("open", {wallet.value(), qint64{0}, service});
        if (!handle.isValid() || handle.value() < 0)
            return QDBusMessage::createError(QDBusError::AccessDenied, "Wallet unavailable");
        const QVariantList args{handle.value(), service, key, service};
        const QDBusReply<bool> exists = call("hasEntry", args);
        if (!exists.isValid())
            return QDBusMessage::createError(exists.error());
        if (!exists.value())
            return {};
        return call(method, args);
    }

    class NativeBackend final : public SecretBackend {
    public:
        void read(const QString& key, ReadDone done) override {
            const auto user = key.toUtf8();
            g_autoptr(GError) error = nullptr;
            for (const bool binary : {false, true}) {
                auto* password = secret_password_lookup_sync(&schema,
                                                             nullptr,
                                                             &error,
                                                             "user",
                                                             user.constData(),
                                                             "server",
                                                             "Driscord",
                                                             "type",
                                                             binary ? "base64" : "plaintext",
                                                             nullptr);
                if (error)
                    break;
                if (!password)
                    continue;
                QByteArray bytes(password);
                secret_password_free(password);
                if (binary)
                    bytes = QByteArray::fromBase64(bytes, QByteArray::AbortOnBase64DecodingErrors);
                return done({.status = Status::Found, .bytes = std::move(bytes)});
            }
            if (const auto wallet = legacyWallet(key, "readEntry")) {
                const QDBusReply<QByteArray> record(*wallet);
                if (!record.isValid())
                    return done({.status = Status::Unavailable});
                return done({.status = Status::Found, .bytes = record.value()});
            }
            done({.status = error ? Status::Unavailable : Status::Missing});
        }

        void write(const QString& key, const QByteArray& bytes, Done done) override {
            const auto user = key.toUtf8();
            auto password = bytes.toBase64();
            const bool ok = secret_password_store_sync(&schema,
                                                       SECRET_COLLECTION_DEFAULT,
                                                       (user + "@Driscord").constData(),
                                                       password.constData(),
                                                       nullptr,
                                                       nullptr,
                                                       "user",
                                                       user.constData(),
                                                       "server",
                                                       "Driscord",
                                                       "type",
                                                       "base64",
                                                       nullptr);
            password.fill(0);
            done(ok, {});
        }

        void remove(const QString& key, Done done) override {
            // Omit type to clear both v1 encodings. An absent item is already clean.
            g_autoptr(GError) error = nullptr;
            const bool removed = secret_password_clear_sync(&schema,
                                                            nullptr,
                                                            &error,
                                                            "user",
                                                            key.toUtf8().constData(),
                                                            "server",
                                                            "Driscord",
                                                            nullptr);
            if (!removed) {
                if (const auto wallet = legacyWallet(key, "removeEntry")) {
                    const QDBusReply<int> result(*wallet);
                    return done(result.isValid() && result.value() == 0, {});
                }
            }
            done(!error, {});
        }
    };
#elif defined(Q_OS_DARWIN)
    CFMutableDictionaryRef dictionary() {
        return CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    }

    CFMutableDictionaryRef query(const QString& key) {
        // Keep v1's default macOS keychain and its accessibility settings.
        const auto item = dictionary();
        const auto account = key.toCFString();
        CFDictionarySetValue(item, kSecClass, kSecClassGenericPassword);
        CFDictionarySetValue(item, kSecAttrService, CFSTR("Driscord"));
        CFDictionarySetValue(item, kSecAttrAccount, account);
        CFRelease(account);
        return item;
    }

    class NativeBackend final : public SecretBackend {
    public:
        void read(const QString& key, ReadDone done) override {
            const auto item = query(key);
            CFDictionarySetValue(item, kSecReturnData, kCFBooleanTrue);
            CFTypeRef data = nullptr;
            const auto status = SecItemCopyMatching(item, &data);
            CFRelease(item);
            if (status == errSecItemNotFound)
                return done({.status = Status::Missing});
            if (status != errSecSuccess || !data)
                return done({.status = Status::Unavailable});
            auto bytes = QByteArray::fromCFData(static_cast<CFDataRef>(data));
            CFRelease(data);
            done({.status = Status::Found, .bytes = std::move(bytes)});
        }

        void write(const QString& key, const QByteArray& bytes, Done done) override {
            const auto item = query(key);
            const auto data = bytes.toCFData();
            const auto update = dictionary();
            CFDictionarySetValue(update, kSecValueData, data);
            auto status = SecItemUpdate(item, update);
            if (status == errSecItemNotFound) {
                CFDictionarySetValue(item, kSecValueData, data);
                status = SecItemAdd(item, nullptr);
            }
            CFRelease(update);
            CFRelease(data);
            CFRelease(item);
            done(status == errSecSuccess, {});
        }

        void remove(const QString& key, Done done) override {
            const auto item = query(key);
            const auto status = SecItemDelete(item);
            CFRelease(item);
            done(status == errSecSuccess || status == errSecItemNotFound, {});
        }
    };
#elif defined(Q_OS_WIN) || defined(Q_OS_ANDROID)
    // Only v1 accounts reach this backend. The worker handles v2 keys directly.
    class NativeBackend final : public SecretBackend {
    public:
        void write(const QString&, const QByteArray&, Done done) override { done(false, {}); }

#ifdef Q_OS_WIN
        void read(const QString& key, ReadDone done) override {
            const auto target = (key + "@Driscord").toStdWString();
            PCREDENTIALW credential = nullptr;
            if (!CredReadW(target.c_str(), CRED_TYPE_GENERIC, 0, &credential))
                return done({.status = GetLastError() == ERROR_NOT_FOUND ? Status::Missing : Status::Unavailable});
            QByteArray bytes(reinterpret_cast<const char*>(credential->CredentialBlob), credential->CredentialBlobSize);
            // Large v1 records split one DPAPI blob across the credential and its attributes.
            if (credential->AttributeCount != 0) {
                for (DWORD i = 0; i < credential->AttributeCount; ++i) {
                    const auto& attribute = credential->Attributes[i];
                    bytes.append(reinterpret_cast<const char*>(attribute.Value), attribute.ValueSize);
                }
                bytes = dpapi(std::move(bytes), false);
            }
            CredFree(credential);
            done({.status = Status::Found, .bytes = std::move(bytes)});
        }

        void remove(const QString& key, Done done) override {
            const auto target = (key + "@Driscord").toStdWString();
            done(CredDeleteW(target.c_str(), CRED_TYPE_GENERIC, 0) || GetLastError() == ERROR_NOT_FOUND, {});
        }
#else
        static constexpr auto legacyStore = "org/driscord/LegacySession";

        void read(const QString& key, ReadDone done) override {
            const QSettings settings("Driscord");
            const auto data = settings.value(key + "/data");
            if (settings.status() != QSettings::NoError)
                return done({.status = Status::Unavailable});
            if (!data.isValid())
                return done({.status = Status::Missing});
            auto bytes = QJniObject::callStaticMethod<QByteArray>(legacyStore, "read", key, data.toByteArray());
            if (bytes.isEmpty())
                return done({.status = Status::Unavailable});
            done({.status = Status::Found, .bytes = std::move(bytes)});
        }

        void remove(const QString& key, Done done) override {
            QSettings settings("Driscord");
            if (settings.contains(key + "/data") && !QJniObject::callStaticMethod<jboolean>(legacyStore, "remove", key))
                return done(false, {});
            settings.remove(key + "/data");
            settings.remove(key + "/type");
            settings.sync();
            done(settings.status() == QSettings::NoError, {});
        }
#endif
    };
#endif
} // namespace

std::unique_ptr<SecretBackend> SecretBackend::native() { return std::make_unique<NativeBackend>(); }
