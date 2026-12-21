#pragma once

#include "storage/SecretStore.h"

#include <QJsonObject>
#include <QLockFile>
#include <QSettings>
#include <deque>
#include <optional>

class SecureStoreWorker : public QObject {
    Q_OBJECT
public:
    SecureStoreWorker(QString origin,
                      QString legacyOrigin,
                      QString root,
                      QString settingsFile,
                      QSettings::Format settingsFormat,
                      QString profile,
                      SecretStore::BackendFactory factory);
    ~SecureStoreWorker() override;
    void load(driscord::account::TokenSession::StoredDone done, std::uint64_t generation);
    void save(driscord::account::StoredSession session,
              driscord::account::TokenSession::Waiter done,
              std::uint64_t generation,
              bool renewal);
    void clear(driscord::account::TokenSession::Waiter done, std::uint64_t generation);

    void selectAccount(qint64 id, driscord::account::TokenSession::Waiter done);
    void shutdown();

    std::function<void(qint64, QByteArray, std::uint64_t)> keyAvailable;
    std::function<void(qint64, std::uint64_t)> cleared;
    std::function<void(qint64, QString, std::uint64_t)> restoring;
    std::function<void(QVariantList)> accountsChanged;

private:
    enum class QueueState
    {
        Idle,
        Working
    };
    struct Record {
        driscord::account::StoredSession session;
        QByteArray key;
    };
    void enqueue(std::function<void()> work);
    void finish();
    using Done = driscord::account::TokenSession::Waiter;
    void transaction(Done work);
    SecretBackend& backend();
    void initializeKey(Done done);
    void migrate(Done done);
    void importNext(QStringList ids, Done done);
    void cleanup(QStringList ids, Done done);
    QString keyName(const QString& suffix) const;
    QByteArray aad(qint64 id) const;
    bool commit();
    bool put(const Record& record, QString epoch);
    std::optional<Record> get(qint64 id) const;
    bool removeLegacy();
    std::optional<driscord::account::StoredSession> legacy() const;
    std::optional<driscord::account::StoredSession> fallback(qint64 id) const;
    static std::optional<driscord::account::StoredSession> readFallback(const QString& path);
    QString fallbackPath(qint64 id) const;
    std::optional<Record> decode(const QByteArray& bytes, qint64 id) const;
    QJsonObject m_accounts;
    QJsonObject m_legacyAccounts;
    QStringList m_cleanup;
    QString m_active;
    QString m_epoch;
    QByteArray m_key;
    QString m_storePath;
    QString m_origin;
    QString m_legacyOrigin;
    QString m_root;
    QString m_settingsFile;
    QSettings::Format m_settingsFormat;
    QString m_profile;
    SecretStore::BackendFactory m_factory;
    std::unique_ptr<SecretBackend> m_backend;
    std::unique_ptr<QLockFile> m_lock;
    qint64 m_activeUserId = 0;

    std::deque<std::function<void()>> m_queue;
    QueueState m_state = QueueState::Idle;
};
