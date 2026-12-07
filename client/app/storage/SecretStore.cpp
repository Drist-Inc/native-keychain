#include "storage/SecretStore.h"
#include "storage/SecureStoreWorker.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QPointer>
#include <QSettings>
#include <QStandardPaths>
#include <QTimer>

namespace {
    template<class Done>
    auto returnTo(SecretStore* store, Done done) {
        return [self = QPointer<SecretStore>(store), done = std::move(done)](auto value) mutable {
            if (self)
                QMetaObject::invokeMethod(
                    self,
                    [self, done = std::move(done), value = std::move(value)]() mutable {
                        if (self)
                            done(std::move(value));
                    },
                    Qt::QueuedConnection);
        };
    }
} // namespace

SecretBackend::~SecretBackend() = default;

QString SecretStore::namespaceId(const QString& origin, qint64 userId) {
    const auto scope = QCoreApplication::organizationName() + QLatin1Char('\n') + QCoreApplication::applicationName() +
                       QLatin1Char('\n') + canonicalOrigin(origin) + QLatin1Char('\n') + QString::number(userId);
    return QString::fromLatin1(QCryptographicHash::hash(scope.toUtf8(), QCryptographicHash::Sha256).toHex());
}

SecretStore::SecretStore(const QString& origin, const QString& legacyOrigin, QObject* parent)
    : SecretStore(origin, legacyOrigin, BackendFactory{}, parent) {}

SecretStore::SecretStore(const QString& origin, const QString& legacyOrigin, BackendFactory backend, QObject* parent)
    : SecretStore(origin, legacyOrigin, std::move(backend), QString{}, parent) {}

SecretStore::SecretStore(const QString& origin,
                         const QString& legacyOrigin,
                         BackendFactory backend,
                         const QString& storageRoot,
                         QObject* parent)
    : QObject(parent) {
    const QString canonical = canonicalOrigin(origin);
    const QString scope =
        QString::fromLatin1(QCryptographicHash::hash(canonical.toUtf8(), QCryptographicHash::Sha256).toHex());
    const QString root =
        storageRoot.isEmpty()
            ? QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)).filePath("auth/" + scope)
            : QDir(storageRoot).filePath(scope);
    const QSettings settings;
    m_worker = new SecureStoreWorker(canonical,
                                     canonicalOrigin(legacyOrigin),
                                     root,
                                     settings.fileName(),
                                     settings.format(),
                                     QCoreApplication::organizationName() + QLatin1Char('/') +
                                         QCoreApplication::applicationName(),
                                     std::move(backend));
    const QPointer<SecretStore> self(this);
    m_worker->keyAvailable = [self](qint64 id, QByteArray key, std::uint64_t generation) {
        if (self)
            QMetaObject::invokeMethod(
                self,
                [self, id, generation, key = std::move(key)] {
                    if (self && self->m_generation == generation)
                        emit self->cacheKeyAvailable(id, key);
                },
                Qt::QueuedConnection);
    };
    m_worker->cleared = [self](qint64 id, std::uint64_t generation) {
        if (self)
            QMetaObject::invokeMethod(
                self,
                [self, id, generation] {
                    if (self && self->m_generation == generation)
                        emit self->cacheCleared(id);
                },
                Qt::QueuedConnection);
    };
    m_worker->restoring = [self](qint64 id, QString username, std::uint64_t generation) {
        if (self)
            QMetaObject::invokeMethod(
                self,
                [self, id, generation, username = std::move(username)] {
                    if (self && self->m_generation == generation)
                        emit self->restorationAvailable(id, username);
                },
                Qt::QueuedConnection);
    };
    m_worker->accountsChanged = [self](QVariantList accounts) {
        if (self)
            QMetaObject::invokeMethod(
                self,
                [self, accounts = std::move(accounts)] {
                    if (self)
                        emit self->accountsChanged(accounts);
                },
                Qt::QueuedConnection);
    };
    m_worker->notice = [self](QString notice) {
        if (self)
            QMetaObject::invokeMethod(
                self,
                [self, notice = std::move(notice)] {
                    if (self)
                        emit self->storageNotice(notice);
                },
                Qt::QueuedConnection);
    };
    m_worker->moveToThread(&m_thread);
    connect(&m_thread, &QThread::finished, m_worker, &QObject::deleteLater);
    m_thread.setObjectName(QStringLiteral("secure-storage"));
    m_thread.start();
}

SecretStore::~SecretStore() {
    QMetaObject::invokeMethod(m_worker, [worker = m_worker] { worker->shutdown(); }, Qt::QueuedConnection);
    m_thread.wait();
}

driscord::account::TokenSession::Storage SecretStore::storage() {
    const QPointer<SecretStore> self(this);
    return {
        .save =
            [self](const auto& session, auto done) {
                if (self)
                    self->save(session, std::move(done));
                else
                    QTimer::singleShot(0, [done = std::move(done)] { done(false); });
            },
        .clear =
            [self](auto done) {
                if (self)
                    self->clear(std::move(done));
                else
                    QTimer::singleShot(0, [done = std::move(done)] { done(false); });
            },
        .load =
            [self](auto done) {
                if (self)
                    self->load(std::move(done));
                else
                    QTimer::singleShot(0, [done = std::move(done)] { done(std::nullopt); });
            },
        .prepare_refresh =
            [self](const auto& session, auto done) {
                if (self)
                    self->prepareRefresh(session, std::move(done));
                else
                    QTimer::singleShot(0, [done = std::move(done)] { done(false); });
            },
        .cancel_load =
            [self] {
                if (self)
                    ++self->m_generation;
            },
    };
}

void SecretStore::load(driscord::account::TokenSession::StoredDone done) {
    QMetaObject::invokeMethod(
        m_worker,
        [worker = m_worker, generation = m_generation, done = returnTo(this, std::move(done))]() mutable {
            worker->load(std::move(done), generation);
        },
        Qt::QueuedConnection);
}

void SecretStore::save(const driscord::account::StoredSession& session, driscord::account::TokenSession::Waiter done) {
    QMetaObject::invokeMethod(
        m_worker,
        [worker = m_worker, session, generation = m_generation, done = returnTo(this, std::move(done))]() mutable {
            worker->save(session, std::move(done), generation);
        },
        Qt::QueuedConnection);
}

void SecretStore::prepareRefresh(const driscord::account::StoredSession& session,
                                 driscord::account::TokenSession::Waiter done) {
    QMetaObject::invokeMethod(
        m_worker,
        [worker = m_worker, session, generation = m_generation, done = returnTo(this, std::move(done))]() mutable {
            worker->prepareRefresh(session, std::move(done), generation);
        },
        Qt::QueuedConnection);
}

void SecretStore::clear(driscord::account::TokenSession::Waiter done) {
    ++m_generation;
    QMetaObject::invokeMethod(
        m_worker,
        [worker = m_worker, generation = m_generation, done = returnTo(this, std::move(done))]() mutable {
            worker->clear(std::move(done), generation);
        },
        Qt::QueuedConnection);
}

void SecretStore::selectAccount(qint64 userId, driscord::account::TokenSession::Waiter done) {
    ++m_generation;
    QMetaObject::invokeMethod(
        m_worker,
        [worker = m_worker, userId, done = returnTo(this, std::move(done))]() mutable {
            worker->selectAccount(userId, std::move(done));
        },
        Qt::QueuedConnection);
}
