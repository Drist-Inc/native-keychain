#include "storage/SecureStoreWorker.h"
#include "utils/log.hpp"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QSaveFile>
#include <QTimer>
#include <openssl/rand.h>
#include <qtkeychain/keychain.h>
#include <utility>

#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
#include <glib.h>
#endif

namespace {
    using Session = driscord::account::StoredSession;
    using Waiter = driscord::account::TokenSession::Waiter;

    QString pendingRotation(const QJsonObject& account) {
        const auto id = account.value("rotation_id").toString();
        if (!account.value("rotation_pending").toBool() || id.size() != 32 ||
            QByteArray::fromHex(id.toLatin1()).toHex() != id.toLatin1())
            return {};
        return id;
    }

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
        m_queue.front()();
    }
}

void SecureStoreWorker::finish() {
    m_queue.pop_front();
    m_state = QueueState::Idle;
    if (!m_queue.empty()) {
        m_state = QueueState::Working;
        QMetaObject::invokeMethod(this, [this] { m_queue.front()(); }, Qt::QueuedConnection);
    }
}

void SecureStoreWorker::unavailable(const QString& detail) {
    notice(detail.isEmpty() ? tr("Secure storage is unavailable. This sign-in will not be remembered.")
                            : tr("Secure storage is unavailable. This sign-in will not be remembered. %1").arg(detail));
}

bool SecureStoreWorker::ready() {
    if (!m_lock) {
        if (!QDir().mkpath(m_root)) {
            LOG_WARNING() << "[auth] storage reason=directory_unavailable";
            unavailable(tr("Cannot create the credential directory."));
            return false;
        }
        auto lock = std::make_unique<QLockFile>(QDir(m_root).filePath(QStringLiteral("credentials.lock")));
        if (!lock->tryLock(0)) {
            LOG_WARNING() << "[auth] storage reason=profile_locked";
            unavailable(tr("This profile is already open in another process."));
            return false;
        }
        m_lock = std::move(lock);
    }
    if (!m_backend)
        m_backend = m_factory ? m_factory() : std::make_unique<NativeBackend>();
    return true;
}

QString SecureStoreWorker::keyName(qint64 id) const {
    const auto scope = m_profile + QLatin1Char('\n') + m_origin;
    return QString::fromLatin1(QCryptographicHash::hash(scope.toUtf8(), QCryptographicHash::Sha256).toHex()) +
           QLatin1Char('/') + QString::number(id);
}

QJsonObject SecureStoreWorker::journal() const {
    QFile file(QDir(m_root).filePath(QStringLiteral("session.json")));
    if (!file.open(QIODevice::ReadOnly)) {
        if (file.exists())
            LOG_WARNING() << "[auth] storage reason=journal_read";
        return {};
    }
    if (file.size() > 16 * 1024) {
        LOG_WARNING() << "[auth] restore skipped reason=oversized_journal";
        return {{"logged_out", true}};
    }
    const auto document = QJsonDocument::fromJson(file.readAll());
    if (!document.isObject() || document.object().value("schema").toInt() != 1) {
        LOG_WARNING() << "[auth] restore skipped reason=invalid_journal";
        return {{"logged_out", true}};
    }
    return document.object();
}

QJsonObject SecureStoreWorker::accounts(const QJsonObject& journal) {
    auto result = journal.value("accounts").toObject();
    const auto id = journal.value("user_id").toString();
    if (id.toLongLong() > 0 && !journal.value("logged_out").toBool() && !result.contains(id)) {
        result.insert(id,
                      QJsonObject{{"username", journal.value("username")},
                                  {"rotation_pending", journal.value("rotation_pending")}});
    }
    return result;
}

void SecureStoreWorker::publishAccounts(const QJsonObject& accounts) {
    QVariantList list;
    for (auto it = accounts.constBegin(); it != accounts.constEnd(); ++it) {
        const auto account = it.value().toObject();
        if (!account.value("rotation_pending").toBool() || !pendingRotation(account).isEmpty()) {
            list.append(QVariantMap{{"id", it.key().toLongLong()}, {"name", account.value("username").toString()}});
        }
    }
    accountsChanged(std::move(list));
}

bool SecureStoreWorker::writeJournal(qint64 id,
                                     const QString& username,
                                     bool pending,
                                     bool loggedOut,
                                     QString rotation) {
    QSaveFile file(QDir(m_root).filePath(QStringLiteral("session.json")));
    file.setDirectWriteFallback(false);
    auto saved = accounts(journal());
    const auto key = QString::number(id);
    if (loggedOut)
        saved.remove(key);
    else {
        QJsonObject account{{"username", username}, {"rotation_pending", pending}};
        // Keep the retry ID across the write-ahead marker used when replacing a credential.
        if (pending && rotation.isEmpty())
            rotation = pendingRotation(saved.value(key).toObject());
        if (!rotation.isEmpty())
            account.insert("rotation_id", rotation);
        saved.insert(key, account);
    }
    const QJsonObject value{{"accounts", saved},
                            {"schema", 1},
                            {"user_id", QString::number(id)},
                            {"username", username},
                            {"rotation_pending", pending},
                            {"logged_out", loggedOut}};
    const auto bytes = QJsonDocument(value).toJson(QJsonDocument::Compact);
    if (bytes.size() > 16 * 1024 || !file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() ||
        !file.commit()) {
        LOG_WARNING() << "[auth] storage reason=journal_write";
        unavailable(tr("Cannot commit the credential journal."));
        return false;
    }
    publishAccounts(saved);
    return true;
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
        unavailable(tr("Cannot remove the previous credential record."));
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

bool SecureStoreWorker::saveFallback(const Session& session) {
    const qint64 id = session.user_id.value;
    if (m_record && m_record->session.user_id.value != id)
        m_record.reset();
    const auto username = QString::fromStdString(session.username.value);
    if (!writeJournal(id, username, true, false))
        return false;
    const auto path = fallbackPath(id);
    QFile file(path);
    const auto permissions = QFileDevice::ReadOwner | QFileDevice::WriteOwner;
    if (!file.open(QIODevice::ReadWrite, permissions) || !file.setPermissions(permissions)) {
        unavailable(tr("Cannot save the session in application settings."));
        return false;
    }
    file.close();
    QSettings settings(path, QSettings::IniFormat);
    settings.setValue(QStringLiteral("session/refresh_token"), QString::fromStdString(session.refresh_token));
    settings.setValue(QStringLiteral("session/username"), username);
    settings.setValue(QStringLiteral("session/user_id"), id);
    settings.sync();
    if (settings.status() != QSettings::NoError || !writeJournal(id, username, session.keep_rotation, false)) {
        unavailable(tr("Cannot save the session in application settings."));
        return false;
    }
    notice(tr("Secure storage is unavailable. This sign-in is saved in application settings without encryption."));
    return true;
}

bool SecureStoreWorker::removeFallback(qint64 id) {
    const auto path = fallbackPath(id);
    const auto previous = QDir(m_root).filePath(QStringLiteral("session.ini"));
    const auto stored = readFallback(previous);
    if ((QFile::exists(path) && !QFile::remove(path)) ||
        (QFile::exists(previous) && (!stored || stored->user_id.value == id) && !QFile::remove(previous))) {
        LOG_WARNING() << "[auth] storage reason=credential_cleanup";
        unavailable(tr("Cannot remove the previous credential record."));
        return false;
    }
    return true;
}

QByteArray SecureStoreWorker::encode(const Record& record) const {
    return QJsonDocument(QJsonObject{{"schema", 1},
                                     {"origin", m_origin},
                                     {"user_id", QString::number(record.session.user_id.value)},
                                     {"username", QString::fromStdString(record.session.username.value)},
                                     {"refresh_token", QString::fromStdString(record.session.refresh_token)},
                                     {"cache_key", QString::fromLatin1(record.key.toBase64())}})
        .toJson(QJsonDocument::Compact);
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

void SecureStoreWorker::writeRecord(Record record, Waiter done) {
    const auto bytes = encode(record);
    const auto name = keyName(record.session.user_id.value);
    m_backend->write(name,
                     bytes,
                     [this, record = std::move(record), bytes, name, done = std::move(done)](bool ok, QString) mutable {
                         if (!ok) {
                             done(saveFallback(record.session));
                             finish();
                             return;
                         }
                         m_backend->read(name,
                                         [this, record = std::move(record), bytes, done = std::move(done)](
                                             SecretBackend::Reply reply) mutable {
                                             if (reply.status == SecretBackend::Status::Unavailable) {
                                                 done(saveFallback(record.session));
                                                 finish();
                                                 return;
                                             }
                                             if (reply.status != SecretBackend::Status::Found || reply.bytes != bytes) {
                                                 LOG_WARNING() << "[auth] storage reason=credential_verification";
                                                 unavailable(tr("The credential write could not be verified."));
                                                 done(false);
                                                 finish();
                                                 return;
                                             }
                                             const auto id = record.session.user_id.value;
                                             const auto username =
                                                 QString::fromStdString(record.session.username.value);
                                             if (!removeLegacy() || !removeFallback(id) ||
                                                 !writeJournal(id, username, record.session.keep_rotation, false)) {
                                                 done(false);
                                                 finish();
                                                 return;
                                             }
                                             m_record = std::move(record);
                                             keyAvailable(id, m_record->key, m_generation);
                                             notice({});
                                             done(true);
                                             finish();
                                         });
                     });
}

void SecureStoreWorker::restoreRecord(Record record, bool pending, driscord::account::TokenSession::StoredDone done) {
    if (!removeLegacy()) {
        done(std::nullopt);
        finish();
        return;
    }
    m_record = std::move(record);
    keyAvailable(m_record->session.user_id.value, m_record->key, m_generation);
    restoring(m_record->session.user_id.value, QString::fromStdString(m_record->session.username.value), m_generation);
    if (pending) {
        notice(tr("The previous session refresh did not finish. Please sign in again."));
        done(std::nullopt);
    } else {
        done(m_record->session);
    }
    finish();
}

void SecureStoreWorker::load(driscord::account::TokenSession::StoredDone done, std::uint64_t generation) {
    enqueue([this, generation, done = std::move(done)]() mutable {
        m_generation = generation;
        if (!ready()) {
            done(std::nullopt);
            finish();
            return;
        }
        const auto state = journal();
        const auto saved = accounts(state);
        publishAccounts(saved);
        const qint64 id = state.value("user_id").toString().toLongLong();
        const auto plain = fallback(id);
        const auto old = plain ? plain : state.isEmpty() ? legacy() : std::nullopt;
        if (state.value("logged_out").toBool()) {
            LOG_INFO() << "[auth] restore skipped reason=logged_out";
            if (id > 0) {
                cleared(id, m_generation);
                m_backend->remove(keyName(id), [this, done = std::move(done)](bool ok, QString error) mutable {
                    if (!ok)
                        unavailable(error);
                    done(std::nullopt);
                    finish();
                });
            } else {
                done(std::nullopt);
                finish();
            }
            return;
        }
        const bool resume = state.value("rotation_pending").toBool() &&
                            !pendingRotation(saved.value(QString::number(id)).toObject()).isEmpty();
        if (state.value("rotation_pending").toBool() && !resume)
            LOG_WARNING() << "[auth] storage reason=pending_without_rotation_id";
        if (resume) {
            LOG_INFO() << "[auth] restore resuming interrupted rotation";
            // A fallback supersedes an older keychain entry. Migrating it now
            // would clear the marker before the server confirms the rotation.
            if (plain) {
                m_activeUserId = id;
                done(plain);
                finish();
                return;
            }
        }
        const qint64 selected = id > 0 ? id : old ? old->user_id.value : 0;
        m_activeUserId = selected;
        if (selected <= 0) {
            LOG_INFO() << "[auth] restore skipped reason=no_account";
            done(std::nullopt);
            finish();
            return;
        }
        m_backend->read(
            keyName(selected),
            [this, selected, old, plain, state, resume, done = std::move(done)](SecretBackend::Reply reply) mutable {
                if (reply.status == SecretBackend::Status::Found) {
                    if (auto record = decode(reply.bytes, selected)) {
                        if (plain && plain->user_id.value == selected && !state.value("rotation_pending").toBool()) {
                            const auto session = *plain;
                            record->session = session;
                            writeRecord(std::move(*record), [this, session, done = std::move(done)](bool ok) mutable {
                                if (ok)
                                    restoring(session.user_id.value,
                                              QString::fromStdString(session.username.value),
                                              m_generation);
                                done(ok ? std::optional(session) : std::nullopt);
                            });
                            return;
                        }
                        if (state.isEmpty() && !writeJournal(selected,
                                                             QString::fromStdString(record->session.username.value),
                                                             false,
                                                             false)) {
                            done(std::nullopt);
                            finish();
                            return;
                        }
                        restoreRecord(std::move(*record),
                                      state.value("rotation_pending").toBool() && !resume,
                                      std::move(done));
                        return;
                    }
                    LOG_WARNING() << "[auth] storage reason=invalid_credential";
                    unavailable(tr("The secure credential record is invalid. Please sign in again."));
                } else if (reply.status == SecretBackend::Status::Unavailable) {
                    if (old && old->user_id.value == selected && !state.value("rotation_pending").toBool()) {
                        const bool ok = saveFallback(*old);
                        done(ok ? old : std::nullopt);
                        finish();
                        return;
                    }
                    LOG_WARNING() << "[auth] storage reason=keychain_unavailable";
                    unavailable(reply.error);
                } else if (old && old->user_id.value == selected && !state.value("rotation_pending").toBool()) {
                    QByteArray key(32, Qt::Uninitialized);
                    if (RAND_bytes(reinterpret_cast<unsigned char*>(key.data()), key.size()) != 1) {
                        unavailable(tr("Cannot generate an encryption key."));
                        done(std::nullopt);
                        finish();
                        return;
                    }
                    const auto session = *old;
                    writeRecord({.session = session, .key = std::move(key)},
                                [this, session, done = std::move(done)](bool ok) mutable {
                                    if (ok)
                                        restoring(session.user_id.value,
                                                  QString::fromStdString(session.username.value),
                                                  m_generation);
                                    done(ok ? std::optional(session) : std::nullopt);
                                });
                    return;
                } else {
                    LOG_WARNING() << "[auth] storage reason=credential_missing";
                    cleared(selected, m_generation);
                }
                done(std::nullopt);
                finish();
            });
    });
}

void SecureStoreWorker::save(Session session, Waiter done, std::uint64_t generation) {
    enqueue([this, generation, session = std::move(session), done = std::move(done)]() mutable {
        m_generation = generation;
        m_activeUserId = session.user_id.value;
        if (!ready() || session.user_id.value <= 0 || session.refresh_token.empty() ||
            !writeJournal(session.user_id.value, QString::fromStdString(session.username.value), true, false)) {
            done(false);
            finish();
            return;
        }
        if (m_record && m_record->session.user_id == session.user_id) {
            writeRecord({.session = std::move(session), .key = m_record->key}, std::move(done));
            return;
        }
        const auto id = session.user_id.value;
        m_backend->read(
            keyName(id),
            [this, session = std::move(session), done = std::move(done)](SecretBackend::Reply reply) mutable {
                QByteArray key;
                if (reply.status == SecretBackend::Status::Found) {
                    if (auto record = decode(reply.bytes, session.user_id.value))
                        key = record->key;
                } else if (reply.status == SecretBackend::Status::Unavailable) {
                    done(saveFallback(session));
                    finish();
                    return;
                }
                if (key.size() != 32) {
                    key.resize(32);
                    if (RAND_bytes(reinterpret_cast<unsigned char*>(key.data()), key.size()) != 1) {
                        unavailable(tr("Cannot generate an encryption key."));
                        done(false);
                        finish();
                        return;
                    }
                }
                writeRecord({.session = std::move(session), .key = std::move(key)}, std::move(done));
            });
    });
}

void SecureStoreWorker::prepareRefresh(Session session,
                                       driscord::account::TokenSession::Prepared done,
                                       std::uint64_t generation) {
    enqueue([this, generation, session = std::move(session), done = std::move(done)]() mutable {
        m_generation = generation;
        if (!ready()) {
            done({});
            finish();
            return;
        }
        const auto id = session.user_id.value;
        auto rotation = pendingRotation(accounts(journal()).value(QString::number(id)).toObject());
        if (rotation.isEmpty()) {
            QByteArray random(16, Qt::Uninitialized);
            if (RAND_bytes(reinterpret_cast<unsigned char*>(random.data()), random.size()) == 1)
                rotation = QString::fromLatin1(random.toHex());
        }
        if (rotation.isEmpty() ||
            !writeJournal(id, QString::fromStdString(session.username.value), true, false, rotation))
            done({});
        else
            done(rotation.toStdString());
        finish();
    });
}

void SecureStoreWorker::clear(Waiter done, std::uint64_t generation) {
    enqueue([this, generation, done = std::move(done)]() mutable {
        m_generation = generation;
        if (!ready()) {
            done(false);
            finish();
            return;
        }
        const auto state = journal();
        const qint64 id = m_activeUserId > 0 ? m_activeUserId : state.value("user_id").toString().toLongLong();
        if (!writeJournal(id, {}, false, true) || !removeLegacy() || !removeFallback(id)) {
            done(false);
            finish();
            return;
        }
        m_record.reset();
        if (id <= 0) {
            done(true);
            finish();
            return;
        }
        cleared(id, m_generation);
        m_backend->remove(keyName(id), [this, done = std::move(done)](bool ok, QString error) mutable {
            if (!ok)
                unavailable(error);
            done(ok);
            finish();
        });
    });
}

void SecureStoreWorker::selectAccount(qint64 id, Waiter done) {
    enqueue([this, id, done = std::move(done)] {
        const auto account = accounts(journal()).value(QString::number(id)).toObject();
        const bool pending = account.value("rotation_pending").toBool();
        const bool ok = ready() && !account.isEmpty() && (!pending || !pendingRotation(account).isEmpty()) &&
                        writeJournal(id, account.value("username").toString(), pending, false);
        if (ok) {
            m_activeUserId = id;
            m_record.reset();
        }
        done(ok);
        finish();
    });
}

void SecureStoreWorker::shutdown() {
    enqueue([this] {
        finish();
        thread()->quit();
    });
}
