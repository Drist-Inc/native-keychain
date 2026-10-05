#pragma once
#include <QString>
#include <memory>
#include <optional>

class SecretStore {
public:
    virtual ~SecretStore() = default;

    virtual void save(const QString& name, const QString& secret) = 0;
    virtual std::optional<QString> load(const QString& name) const = 0;
    virtual void remove(const QString& name) = 0;
};

std::unique_ptr<SecretStore> makeSecretStore();
