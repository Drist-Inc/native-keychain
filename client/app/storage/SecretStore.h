#pragma once
#include "api/account/session.hpp"
#include <optional>

namespace session_storage {
    void save(const driscord::account::StoredSession& session);
    std::optional<driscord::account::StoredSession> load();
    void clear();
} // namespace session_storage
