#include "storage/SecureStoreWorker.h"
#include "api/tokens.hpp"
#include "storage/Aead.h"
#include "utils/log.hpp"
#include <QCryptographicHash>
#include <QDataStream>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>
#include <QTimer>
#include <QUuid>
#include <openssl/mem.h>
#include <openssl/rand.h>
#include <qtkeychain/keychain.h>
#include <utility>

#ifdef Q_OS_WIN
#include <qt_windows.h>

#include <dpapi.h>
#endif

#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
#include <glib.h>
#endif

namespace {
    using Session = driscord::account::StoredSession;
    using Waiter = driscord::account::TokenSession::Waiter;

    constexpr qsizetype maxFile = 1024 * 1024;
    constexpr qsizetype maxAccounts = 256;

    QByteArray randomKey() {
        QByteArray key(32, Qt::Uninitialized);
        if (RAND_bytes(reinterpret_cast<unsigned char*>(key.data()), key.size()) != 1)
            return {};
        return key;
    }

    std::optional<QJsonObject> readObject(const QString& path) {
        const QFileInfo info(path);
        if (info.isSymLink())
            return {};
        if (!info.exists())
            return QJsonObject{};
        QFile f(path);
        if (!info.isFile() || !f.open(QIODevice::ReadOnly))
            return {};
        const auto bytes = f.read(maxFile + 1);
        if (bytes.size() > maxFile || f.error() != QFileDevice::NoError)
            return {};
        auto obj = QJsonDocument::fromJson(bytes).object();
        if (obj.isEmpty())
            return {};
        return obj;
    }

    bool writeObject(const QString& path, const QJsonObject& value) {
        if (QFileInfo(path).isSymLink())
            return false;
        const auto bytes = QJsonDocument(value).toJson(QJsonDocument::Compact);
        QSaveFile f(path);
        f.setDirectWriteFallback(false);
        return bytes.size() <= maxFile && f.open(QIODevice::WriteOnly) &&
               f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner) && f.write(bytes) == bytes.size() &&
               f.commit();
    }

    QByteArray fromBase64(const QJsonValue& value) {
        return QByteArray::fromBase64(value.toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    }
#ifdef Q_OS_WIN
    QByteArray dpapi(QByteArray data, bool protect) {
        DATA_BLOB input{static_cast<DWORD>(data.size()), reinterpret_cast<BYTE*>(data.data())}, output{};
        const BOOL ok =
            protect
                ? CryptProtectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)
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

    class NativeBackend final
        : public QObject
        , public SecretBackend {
    public:
        NativeBackend() {
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
            // CEF disables Qt's GLib dispatcher; service only keychain's private context during jobs.
            m_context = g_main_context_new();
            g_main_context_push_thread_default(m_context);
            m_pump.setInterval(10);
            connect(&m_pump, &QTimer::timeout, this, [this] { g_main_context_iteration(m_context, false); });
#endif
        }
        ~NativeBackend() override {
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
            m_pump.stop();
            g_main_context_pop_thread_default(m_context);
            g_main_context_unref(m_context);
#endif
        }
        void read(const QString& key, ReadDone done) override {
            auto* job = new QKeychain::ReadPasswordJob(QStringLiteral("Driscord"), this);
            job->setKey(key);
            job->setInsecureFallback(false);
            QObject::connect(job, &QKeychain::Job::finished, job, [this, job, done = std::move(done)](QKeychain::Job*) {
                stopPump();
                if (job->error() == QKeychain::NoError)
                    done({.status = Status::Found, .bytes = job->binaryData()});
                else if (job->error() == QKeychain::EntryNotFound)
                    done({.status = Status::Missing});
                else
                    done({.status = Status::Unavailable, .error = job->errorString()});
            });
            start(job);
        }
        void write(const QString& key, const QByteArray& bytes, Done done) override {
            auto* job = new QKeychain::WritePasswordJob(QStringLiteral("Driscord"), this);
            job->setKey(key);
            job->setBinaryData(bytes);
            job->setInsecureFallback(false);
            QObject::connect(job, &QKeychain::Job::finished, job, [this, job, done = std::move(done)](QKeychain::Job*) {
                stopPump();
                done(job->error() == QKeychain::NoError, job->errorString());
            });
            start(job);
        }
        void remove(const QString& key, Done done) override {
            auto* job = new QKeychain::DeletePasswordJob(QStringLiteral("Driscord"), this);
            job->setKey(key);
            job->setInsecureFallback(false);
            QObject::connect(job, &QKeychain::Job::finished, job, [this, job, done = std::move(done)](QKeychain::Job*) {
                stopPump();
                done(job->error() == QKeychain::NoError || job->error() == QKeychain::EntryNotFound,
                     job->errorString());
            });
            start(job);
        }

    private:
        void start(QKeychain::Job* job) {
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
            m_pump.start();
#endif
            job->start();
        }
        void stopPump() {
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
            m_pump.stop();
#endif
        }
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
        GMainContext* m_context = nullptr;
        QTimer m_pump;
#endif
    };
} // namespace

SecureStoreWorker::SecureStoreWorker(QString origin,
                                     QString legacyOrigin,
                                     QString root,
                                     QString settingsFile,
                                     QSettings::Format settingsFormat,
                                     QString profile,
                                     SecretStore::BackendFactory factory)
    : m_origin(std::move(origin))
    , m_legacyOrigin(std::move(legacyOrigin))
    , m_root(std::move(root))
    , m_settingsFile(std::move(settingsFile))
    , m_settingsFormat(settingsFormat)
    , m_profile(std::move(profile))
    , m_factory(std::move(factory)) {}

void SecureStoreWorker::enqueue(std::function<void()> work) {
    m_queue.push_back(std::move(work));
    if (m_state == QueueState::Idle) {
        m_state = QueueState::Working;
        auto task = std::move(m_queue.front());
        task();
    }
}

void SecureStoreWorker::finish() {
    m_queue.pop_front();
    m_state = QueueState::Idle;
    if (!m_queue.empty()) {
        m_state = QueueState::Working;
        QMetaObject::invokeMethod(
            this,
            [this] {
                auto task = std::move(m_queue.front());
                task();
            },
            Qt::QueuedConnection);
    }
}

bool SecureStoreWorker::removeLegacy() {
    if (m_origin != m_legacyOrigin)
        return true;
    QSettings settings(m_settingsFile, m_settingsFormat);
    settings.remove(QStringLiteral("secrets/refresh_token"));
    settings.remove(QStringLiteral("session/refresh_token"));
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        LOG_WARNING() << "[auth] storage reason=credential_cleanup";

        return false;
    }
    return true;
}

std::optional<Session> SecureStoreWorker::legacy() const {
    if (m_origin != m_legacyOrigin)
        return std::nullopt;
    const QSettings settings(m_settingsFile, m_settingsFormat);
    const auto token =
        settings.value(QStringLiteral("secrets/refresh_token"), settings.value(QStringLiteral("session/refresh_token")))
            .toString();
    const qint64 id = settings.value(QStringLiteral("session/user_id")).toLongLong();
    if (token.isEmpty() || id <= 0)
        return std::nullopt;
    return Session{.refresh_token = token.toStdString(),
                   .username =
                       handlers::Username{settings.value(QStringLiteral("session/username")).toString().toStdString()},
                   .user_id = handlers::UserId{id}};
}

QString SecureStoreWorker::fallbackPath(qint64 id) const {
    return QDir(m_root).filePath(QStringLiteral("session-%1.ini").arg(id));
}

std::optional<Session> SecureStoreWorker::fallback(qint64 id) const {
    if (id > 0) {
        if (const auto stored = readFallback(fallbackPath(id)); stored && stored->user_id.value == id)
            return stored;
    }
    const auto stored = readFallback(QDir(m_root).filePath(QStringLiteral("session.ini")));
    return stored && (id <= 0 || stored->user_id.value == id) ? stored : std::nullopt;
}

std::optional<Session> SecureStoreWorker::readFallback(const QString& path) {
    const QFileInfo info(path);
    if (!info.isFile() || info.isSymLink() || info.size() > maxFile)
        return {};
    const QSettings settings(path, QSettings::IniFormat);
    const auto token = settings.value(QStringLiteral("session/refresh_token")).toString();
    const auto id = settings.value(QStringLiteral("session/user_id")).toLongLong();
    if (token.isEmpty() || id <= 0)
        return std::nullopt;
    return Session{.refresh_token = token.toStdString(),
                   .username =
                       handlers::Username{settings.value(QStringLiteral("session/username")).toString().toStdString()},
                   .user_id = handlers::UserId{id}};
}

std::optional<SecureStoreWorker::Record> SecureStoreWorker::decode(const QByteArray& bytes, qint64 id) const {
    if (bytes.size() > 64 * 1024)
        return std::nullopt;
    const auto document = QJsonDocument::fromJson(bytes);
    const auto value = document.object();
    const auto key =
        QByteArray::fromBase64(value.value("cache_key").toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    const auto token = value.value("refresh_token").toString();
    if (!document.isObject() || value.value("schema").toInt() != 1 || value.value("origin").toString() != m_origin ||
        value.value("user_id").toString().toLongLong() != id || id <= 0 || key.size() != 32 || token.isEmpty())
        return std::nullopt;
    return Record{.session = {.refresh_token = token.toStdString(),
                              .username = handlers::Username{value.value("username").toString().toStdString()},
                              .user_id = handlers::UserId{id}},
                  .key = key};
}

void SecureStoreWorker::shutdown() {
    enqueue([this] {
        finish();
        thread()->quit();
    });
}

SecureStoreWorker::~SecureStoreWorker() { OPENSSL_cleanse(m_key.data(), m_key.size()); }

QString SecureStoreWorker::keyName(const QString& suffix) const {
    const auto scope = m_profile + QLatin1Char('\n') + m_origin;
    return QString::fromLatin1(QCryptographicHash::hash(scope.toUtf8(), QCryptographicHash::Sha256).toHex()) +
           QLatin1Char('/') + suffix;
}

void SecureStoreWorker::initializeKey(Done done) {
    if (!m_key.isEmpty())
        return done(true);
    if (!m_backend)
        m_backend = m_factory ? m_factory() : std::make_unique<NativeBackend>();

    const auto path = QDir(m_root).filePath("local_state.json");
    const auto state = readObject(path);
    if (!state || (state->isEmpty() && QFileInfo::exists(m_storePath)))
        return done(false);
    const auto crypt = state->value("os_crypt").toObject();
    const auto mode = crypt.value("mode").toString();
    auto complete =
        [this, done = std::move(done), path, mode](QByteArray key, const QString& target, QByteArray blob = {}) {
            if (key.size() != 32)
                return done(false);
            if (target != mode) {
                QJsonObject entry{{"mode", target}};
                if (target == "basic_text")
                    blob = key;
                if (!blob.isEmpty())
                    entry.insert("encrypted_key", QString::fromLatin1(blob.toBase64()));
                if (!writeObject(path, {{"os_crypt", entry}}))
                    return done(false);
            }
            m_key = std::move(key);
            done(true);
        };
    if (!state->isEmpty() && mode.isEmpty())
        return complete({}, {});
    const auto encoded = fromBase64(crypt.value("encrypted_key"));
#ifdef Q_OS_WIN
    if (!m_factory) {
        if (mode == "dpapi" && encoded.startsWith("DPAPI"))
            return complete(dpapi(encoded.mid(5), false), mode);
        if (!mode.isEmpty())
            return complete({}, {});
        auto key = randomKey();
        auto blob = dpapi(key, true);
        if (blob.isEmpty() || dpapi(blob, false) != key)
            return complete({}, {});
        return complete(key, "dpapi", "DPAPI" + blob);
    }
#endif
    const bool basic = mode == "basic_text";
    if ((basic && encoded.size() != 32) || (!basic && !mode.isEmpty() && mode != "keychain"))
        return complete({}, {});
#ifdef Q_OS_ANDROID
    if (!m_factory)
        return complete(basic ? encoded : randomKey(), "basic_text");
#endif
    const auto name = keyName("master-key");
    m_backend->read(name, [this, complete, mode, basic, encoded, name](SecretBackend::Reply reply) {
        using Status = SecretBackend::Status;
        if (reply.status == Status::Found) {
            if (basic && encoded != reply.bytes)
                return complete(encoded, "basic_text");
            return complete(reply.bytes, "keychain");
        }
        if (mode == "keychain")
            return complete({}, {});
        const auto key = basic ? encoded : randomKey();
        if (reply.status == Status::Unavailable || key.size() != 32)
            return complete(key, "basic_text");
        m_backend->write(name, key, [this, key, name, complete, basic](bool ok, QString) {
            if (!ok)
                return complete(key, "basic_text");
            m_backend->read(name, [key, complete, basic](SecretBackend::Reply check) {
                if (check.status == SecretBackend::Status::Found && check.bytes == key)
                    return complete(key, "keychain");
                complete(basic ? key : QByteArray{}, "basic_text");
            });
        });
    });
}

QByteArray SecureStoreWorker::aad(qint64 id) const {
    QByteArray bytes;
    QDataStream out(&bytes, QIODevice::WriteOnly);
    out.setVersion(QDataStream::Qt_6_0);
    out << QByteArray("DRISCORD_SESSION_V2") << m_profile << m_origin << id << quint32(2);
    return bytes;
}

bool SecureStoreWorker::put(const Record& record, QString epoch) {
    const auto& session = record.session;
    const auto id = session.user_id.value;
    if (id <= 0 || record.key.size() != 32 || session.refresh_token.empty() || session.refresh_token.size() > 64 * 1024)
        return false;
    auto plain = QJsonDocument(QJsonObject{{"refresh_token", QString::fromStdString(session.refresh_token)},
                                           {"cache_key", QString::fromLatin1(record.key.toBase64())}})
                     .toJson(QJsonDocument::Compact);
    const auto bytes = driscord::aead::seal(m_key, aad(id), plain);
    OPENSSL_cleanse(plain.data(), plain.size());
    if (bytes.isEmpty())
        return false;
    if (m_accounts.size() >= maxAccounts && !m_accounts.contains(QString::number(id)))
        return false;
    m_accounts.insert(QString::number(id),
                      QJsonObject{{"username", QString::fromStdString(session.username.value)},
                                  {"epoch", epoch},
                                  {"payload", "v10:" + QString::fromLatin1(bytes.toBase64())}});
    return true;
}

std::optional<SecureStoreWorker::Record> SecureStoreWorker::get(qint64 id) const {
    const auto account = m_accounts.value(QString::number(id)).toObject();
    const auto payload = account.value("payload").toString();
    if (id <= 0 || !payload.startsWith("v10:") || payload.size() > 128 * 1024)
        return {};
    auto bytes = driscord::aead::open(m_key, aad(id), fromBase64(payload.mid(4)));
    if (!bytes)
        return {};
    const auto value = QJsonDocument::fromJson(*bytes).object();
    OPENSSL_cleanse(bytes->data(), bytes->size());
    const auto key = fromBase64(value.value("cache_key"));
    const auto token = value.value("refresh_token").toString();
    if (key.size() != 32 || token.isEmpty())
        return {};
    return Record{.session = {.refresh_token = token.toStdString(),
                              .username = handlers::Username{account.value("username").toString().toStdString()},
                              .user_id = handlers::UserId{id}},
                  .key = key};
}

bool SecureStoreWorker::commit() {
    QJsonObject doc{{"schema", 2}, {"active_user_id", m_active}, {"accounts", m_accounts}};
    if (!m_cleanup.isEmpty())
        doc.insert("legacy_cleanup", QJsonArray::fromStringList(m_cleanup));
    return writeObject(m_storePath, doc);
}

void SecureStoreWorker::transaction(Done work) {
    enqueue([this, work = std::move(work)] {
        auto finishWork = [this, work](bool ok) {
            work(ok);
            if (ok) {
                QVariantList accounts;
                for (auto it = m_accounts.constBegin(); it != m_accounts.constEnd(); ++it)
                    accounts.append(QVariantMap{{"id", it.key().toLongLong()},
                                                {"name", it.value().toObject().value("username").toString()}});
                accountsChanged(std::move(accounts));
            }
            m_lock.reset();
            finish();
        };
        const QDir root(m_root);
        if (QFileInfo(m_root).isSymLink() || !QDir().mkpath(m_root))
            return finishWork(false);
        m_storePath = root.filePath("sessions.json");
        // Atomic rename alone cannot serialize concurrent first launch or account updates.
        m_lock = std::make_unique<QLockFile>(root.filePath("sessions.lock"));
        m_lock->setStaleLockTime(0);
        if (!m_lock->tryLock(5000))
            return finishWork(false);
        const bool startup = m_key.isEmpty();
        initializeKey([this, finishWork, startup](bool ready) {
            if (!ready)
                return finishWork(false);
            const auto doc = readObject(m_storePath);
            if (!doc)
                return finishWork(false);
            if (doc->isEmpty())
                return migrate(finishWork);
            if (doc->value("schema").toInt() != 2 || !doc->value("accounts").isObject() ||
                !doc->value("active_user_id").isString())
                return finishWork(false);
            m_accounts = doc->value("accounts").toObject();
            m_active = doc->value("active_user_id").toString();
            if (m_accounts.size() > maxAccounts || (!m_active.isEmpty() && !m_accounts.contains(m_active)))
                return finishWork(false);
            if (startup) {
                for (auto it = m_accounts.constBegin(); it != m_accounts.constEnd(); ++it) {
                    const auto id = it.key().toLongLong();
                    if (id <= 0 || QString::number(id) != it.key() || !get(id))
                        return finishWork(false);
                }
            }
            m_cleanup.clear();
            const auto pending = doc->value("legacy_cleanup").toArray();
            if (pending.size() > maxAccounts + 1)
                return finishWork(false);
            for (const auto item : pending) {
                const auto name = item.toString();
                if (name.toLongLong() <= 0 || QString::number(name.toLongLong()) != name)
                    return finishWork(false);
                m_cleanup.append(name);
            }
            if (startup && !m_cleanup.isEmpty())
                return cleanup(m_cleanup, finishWork);
            finishWork(true);
        });
    });
}

void SecureStoreWorker::load(driscord::account::TokenSession::StoredDone done, std::uint64_t generation) {
    transaction([this, done = std::move(done), generation](bool ok) {
        m_epoch.clear();
        m_activeUserId = ok ? m_active.toLongLong() : 0;
        const auto record = ok ? get(m_activeUserId) : std::nullopt;
        if (!record)
            return done(std::nullopt);
        m_epoch = m_accounts.value(m_active).toObject().value("epoch").toString();
        keyAvailable(m_activeUserId, record->key, generation);
        restoring(m_activeUserId, QString::fromStdString(record->session.username.value), generation);
        done(record->session);
    });
}

void SecureStoreWorker::save(Session session, Waiter done, std::uint64_t generation, bool renewal) {
    transaction([this, session = std::move(session), done = std::move(done), generation, renewal](bool ok) {
        const auto id = session.user_id.value;
        const auto name = QString::number(id);
        if (!renewal) {
            m_activeUserId = id;
            m_epoch.clear();
        }
        if (!ok)
            return done(false);
        const auto previous = get(id);
        if (m_accounts.contains(name) && !previous)
            return done(false);
        // A new login for the same user invalidates outstanding saves and clears.
        const auto epoch = renewal ? m_epoch : QUuid::createUuid().toString(QUuid::WithoutBraces);
        if (renewal) {
            if (!previous || id != m_activeUserId ||
                m_accounts.value(name).toObject().value("epoch").toString() != epoch)
                return done(false);
            const auto before = driscord::api::token_expiry(previous->session.refresh_token);
            if (before && driscord::api::token_expiry(session.refresh_token) <= before)
                return done(true);
        } else
            m_active = name;
        const auto key = previous ? previous->key : randomKey();
        const auto oldAccounts = m_accounts;
        if (!put({.session = session, .key = key}, epoch) || !commit()) {
            m_accounts = oldAccounts;
            return done(false);
        }
        m_epoch = epoch;
        if (!renewal)
            keyAvailable(id, key, generation);
        done(true);
    });
}

void SecureStoreWorker::clear(Waiter done, std::uint64_t generation) {
    transaction([this, done = std::move(done), generation](bool ok) {
        if (!ok)
            return done(false);
        const auto id = QString::number(m_activeUserId);
        if (!m_accounts.contains(id) || m_accounts.value(id).toObject().value("epoch").toString() != m_epoch)
            return done(true);
        const auto entry = m_accounts.take(id);
        if (m_active == id)
            m_active.clear();
        if (!commit()) {
            m_accounts.insert(id, entry);
            return done(false);
        }
        cleared(m_activeUserId, generation);
        m_epoch.clear();
        done(true);
    });
}

void SecureStoreWorker::selectAccount(qint64 id, Waiter done) {
    transaction([this, id, done = std::move(done)](bool ok) {
        if (!ok || !get(id))
            return done(false);
        m_active = QString::number(id);
        done(commit());
    });
}

void SecureStoreWorker::migrate(Done done) {
    const auto old = readObject(QDir(m_root).filePath("session.json"));
    if (!old || (!old->isEmpty() && old->value("schema").toInt() != 1))
        return done(false);
    m_accounts = {};
    m_cleanup.clear();
    if (old->contains("accounts") && !old->value("accounts").isObject())
        return done(false);
    m_legacyAccounts = old->value("accounts").toObject();
    m_active = old->value("user_id").toString();
    // A logout tombstone suppresses only the last active account.
    if (old->value("logged_out").toBool()) {
        if (m_active.toLongLong() > 0)
            m_cleanup.append(QString::number(m_active.toLongLong()));
        m_legacyAccounts.remove(m_active);
        m_active.clear();
    } else if (m_active.toLongLong() > 0 && !m_legacyAccounts.contains(m_active)) {
        m_legacyAccounts.insert(m_active, *old);
    }
    if (old->isEmpty()) {
        const auto files = QDir(m_root).entryList({"session-*.ini"}, QDir::Files | QDir::NoSymLinks);
        for (const auto& file : files) {
            const auto id = file.mid(8, file.size() - 12);
            if (id.toLongLong() > 0 && QString::number(id.toLongLong()) == id)
                m_legacyAccounts.insert(id, QJsonObject{});
        }
        auto previous = fallback(0);
        if (!previous)
            previous = legacy();
        if (previous) {
            m_active = QString::number(previous->user_id.value);
            m_legacyAccounts.insert(m_active, QJsonObject{});
        } else if (m_legacyAccounts.size() == 1)
            m_active = m_legacyAccounts.keys().first();
    }
    if (m_legacyAccounts.size() > maxAccounts)
        return done(false);
    m_cleanup.append(m_legacyAccounts.keys());
    importNext(m_legacyAccounts.keys(), std::move(done));
}

void SecureStoreWorker::importNext(QStringList ids, Done done) {
    if (ids.isEmpty()) {
        if (!m_accounts.contains(m_active))
            m_active.clear();
        if (!commit())
            return done(false);
        if (m_cleanup.isEmpty())
            return done(true);
        const auto verified = readObject(m_storePath);
        if (!verified || verified->value("accounts").toObject() != m_accounts)
            return done(false);
        for (const auto& name : m_accounts.keys())
            if (!get(name.toLongLong()))
                return done(false);
        return cleanup(m_cleanup, std::move(done));
    }
    const auto name = ids.takeFirst();
    const auto id = name.toLongLong();
    if (id <= 0 || QString::number(id) != name)
        return done(false);
    m_backend->read(keyName(name),
                    [this, id, name, ids = std::move(ids), done = std::move(done)](SecretBackend::Reply reply) mutable {
                        auto record = decode(reply.bytes, id);
                        auto plain = fallback(id);
                        if (!plain && !record && !QFileInfo::exists(QDir(m_root).filePath("session.json")))
                            plain = legacy();
                        if (reply.status == SecretBackend::Status::Found && !record)
                            return done(false);
                        if (reply.status == SecretBackend::Status::Unavailable &&
                            (!plain || plain->user_id.value != id))
                            return done(false);
                        if (plain && plain->user_id.value == id) {
                            if (!record)
                                record = Record{.session = *plain, .key = randomKey()};
                            else
                                record->session = *plain;
                        }
                        if (record && !put(*record, QUuid::createUuid().toString(QUuid::WithoutBraces)))
                            return done(false);
                        importNext(std::move(ids), std::move(done));
                    });
}

void SecureStoreWorker::cleanup(QStringList ids, Done done) {
    if (ids.isEmpty()) {
        const auto dir = QDir(m_root);
        const bool settingsRemoved = removeLegacy();
        for (const auto& file : {dir.filePath("session.ini"), dir.filePath("session.json")}) {
            if (QFileInfo::exists(file) && !QFile::remove(file))
                LOG_WARNING() << "[auth] legacy file cleanup failed";
        }
        m_legacyAccounts = {};
        if (settingsRemoved && !QFileInfo::exists(dir.filePath("session.json")) &&
            !QFileInfo::exists(dir.filePath("session.ini"))) {
            if (!commit())
                LOG_WARNING() << "[auth] legacy cleanup pending";
        }
        return done(true);
    }
    const auto name = ids.takeFirst();
    const auto path = fallbackPath(name.toLongLong());
    const bool removed = !QFileInfo::exists(path) || QFile::remove(path);
    m_backend->remove(keyName(name),
                      [this, name, removed, ids = std::move(ids), done = std::move(done)](bool ok, QString) mutable {
                          if (ok && removed)
                              m_cleanup.removeAll(name);
                          cleanup(std::move(ids), std::move(done));
                      });
}
