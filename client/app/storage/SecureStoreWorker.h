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
    void load(driscord::account::TokenSession::StoredDone done, std::uint64_t generation);
    void save(driscord::account::StoredSession session,
              driscord::account::TokenSession::Waiter done,
              std::uint64_t generation);
    void prepareRefresh(driscord::account::StoredSession session,
                        driscord::account::TokenSession::Prepared done,
                        std::uint64_t generation);
    void clear(driscord::account::TokenSession::Waiter done, std::uint64_t generation);

    void selectAccount(qint64 id, driscord::account::TokenSession::Waiter done);
    void shutdown();

    std::function<void(qint64, QByteArray, std::uint64_t)> keyAvailable;
    std::function<void(qint64, std::uint64_t)> cleared;
    std::function<void(qint64, QString, std::uint64_t)> restoring;
    std::function<void(QString)> notice;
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
    bool ready();
    QString keyName(qint64 id) const;
    QJsonObject journal() const;
    static QJsonObject accounts(const QJsonObject& journal);
    void publishAccounts(const QJsonObject& accounts);
    bool writeJournal(qint64 id, const QString& username, bool pending, bool loggedOut, QString rotation = {});
    bool removeLegacy();
    std::optional<driscord::account::StoredSession> legacy() const;
    std::optional<driscord::account::StoredSession> fallback(qint64 id) const;
    static std::optional<driscord::account::StoredSession> readFallback(const QString& path);
    QString fallbackPath(qint64 id) const;
    bool saveFallback(const driscord::account::StoredSession& session);
    bool removeFallback(qint64 id);
    QByteArray encode(const Record& record) const;
    std::optional<Record> decode(const QByteArray& bytes, qint64 id) const;
    void writeRecord(Record record, driscord::account::TokenSession::Waiter done);
    void restoreRecord(Record record, bool pending, driscord::account::TokenSession::StoredDone done);
    void unavailable(const QString& detail);

    std::uint64_t m_generation = 0;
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
    std::optional<Record> m_record;
    std::deque<std::function<void()>> m_queue;
    QueueState m_state = QueueState::Idle;
};
