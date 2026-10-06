#include "storage/SecretStore.h"
#include <QSettings>
#include <QString>

namespace {
    const QString kGroup = QStringLiteral("session");
    const QString kRefreshToken = QStringLiteral("refresh_token");
} // namespace

namespace session_storage {
    void save(const driscord::account::StoredSession& session) {
        QSettings secrets;
        secrets.setValue("secrets/refresh_token", QString::fromStdString(session.refresh_token));
        QSettings cfg;
        cfg.beginGroup(kGroup);
        cfg.remove(kRefreshToken);
        cfg.setValue("username", QString::fromStdString(session.username.value));
        cfg.setValue("user_id", static_cast<qint64>(session.user_id.value));
        cfg.endGroup();
    }

    std::optional<driscord::account::StoredSession> load() {
        QSettings cfg;
        cfg.beginGroup(kGroup);
        const auto user = cfg.value("username").toString();
        const auto uid = cfg.value("user_id", 0).toLongLong();
        cfg.endGroup();
        const auto token = cfg.value("secrets/refresh_token").toString();
        if (token.isEmpty())
            return std::nullopt;
        return driscord::account::StoredSession{
            .refresh_token = token.toStdString(),
            .username = handlers::Username{user.toStdString()},
            .user_id = handlers::UserId{uid},
        };
    }

    void clear() {
        QSettings cfg;
        cfg.remove("secrets/refresh_token");
        cfg.remove(kGroup);
    }

} // namespace session_storage
