#pragma once

#include "api/account/session.hpp"

#include <QByteArray>
#include <QObject>
#include <QString>
#include <QThread>
#include <QVariantList>
#include <functional>
#include <memory>

class SecureStoreWorker;

class SecretBackend {
public:
    enum class Status
    {
        Found,
        Missing,
        Unavailable
    };
    struct Reply {
        Status status;
        QByteArray bytes{};
        QString error{};
    };
    using ReadDone = std::function<void(Reply)>;
    using Done = std::function<void(bool, QString)>;
    static std::unique_ptr<SecretBackend> native();
#ifdef Q_OS_WIN
    static QByteArray dpapi(QByteArray data, bool protect);
#endif
    virtual ~SecretBackend();
    virtual void read(const QString& key, ReadDone done) = 0;
    virtual void write(const QString& key, const QByteArray& bytes, Done done) = 0;
    virtual void remove(const QString& key, Done done) = 0;
};

class SecretStore : public QObject {
    Q_OBJECT
public:
    using BackendFactory = std::function<std::unique_ptr<SecretBackend>()>;
    SecretStore(const QString& apiOrigin, const QString& legacyOrigin, QObject* parent = nullptr);
    SecretStore(const QString& apiOrigin,
                const QString& legacyOrigin,
                BackendFactory backend,
                QObject* parent = nullptr);
    SecretStore(const QString& apiOrigin,
                const QString& legacyOrigin,
                BackendFactory backend,
                const QString& storageRoot,
                QObject* parent = nullptr);
    ~SecretStore() override;

    driscord::account::TokenSession::Storage storage();
    void selectAccount(qint64 userId, driscord::account::TokenSession::Waiter done);
    static QString canonicalOrigin(const QString& origin);
    static QString namespaceId(const QString& origin, qint64 userId);

signals:
    void cacheKeyAvailable(qint64 userId, const QByteArray& key);
    void accountsChanged(const QVariantList& accounts);
    void cacheCleared(qint64 userId);
    void restorationAvailable(qint64 userId, const QString& username);
    void storageNotice(const QString& notice);

private:
    void load(driscord::account::TokenSession::StoredDone done);
    void
    save(const driscord::account::StoredSession& session, driscord::account::TokenSession::Waiter done, bool renewal);
    void clear(driscord::account::TokenSession::Waiter done);

    std::uint64_t m_generation = 0;
    QThread m_thread;
    SecureStoreWorker* m_worker;
};
