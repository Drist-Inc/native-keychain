#include "storage/SecretStore.h"
#include <QSettings>

namespace {

const QString kGroup = QStringLiteral("secrets");

class SettingsSecretStore final : public SecretStore {
public:
    void save(const QString& name, const QString& secret) override
    {
        QSettings settings;
        settings.setValue(kGroup + '/' + name, secret);
    }

    std::optional<QString> load(const QString& name) const override
    {
        const QSettings settings;
        const auto value = settings.value(kGroup + '/' + name);
        if (!value.isValid())
            return std::nullopt;
        return value.toString();
    }

    void remove(const QString& name) override
    {
        QSettings settings;
        settings.remove(kGroup + '/' + name);
    }
};

}

std::unique_ptr<SecretStore> makeSecretStore() { return std::make_unique<SettingsSecretStore>(); }
