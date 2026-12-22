#include <native_keychain/keychain.hpp>

namespace native_keychain {

ReadResult MemoryBackend::read(std::string_view key) {
    std::scoped_lock lock(mutex_);
    if (faults_.unavailable) {
        return {.status = Status::Unavailable, .error = "backend unavailable"};
    }
    const auto it = records_.find(std::string(key));
    if (it == records_.end()) {
        return {.status = Status::Missing};
    }
    return {.status = Status::Found, .bytes = it->second};
}

std::expected<void, std::string> MemoryBackend::write(
    std::string_view key, std::span<const std::byte> bytes) {
    std::scoped_lock lock(mutex_);
    if (faults_.unavailable || faults_.fail_write) {
        return std::unexpected("write refused");
    }
    records_[std::string(key)] = SecureBytes(bytes);
    return {};
}

std::expected<void, std::string> MemoryBackend::remove(std::string_view key) {
    std::scoped_lock lock(mutex_);
    if (faults_.unavailable || faults_.fail_remove) {
        return std::unexpected("remove refused");
    }
    records_.erase(std::string(key));
    return {};
}

void MemoryBackend::set_faults(Faults faults) {
    std::scoped_lock lock(mutex_);
    faults_ = faults;
}

std::size_t MemoryBackend::size() const {
    std::scoped_lock lock(mutex_);
    return records_.size();
}

void MemoryBackend::clear() {
    std::scoped_lock lock(mutex_);
    records_.clear();
}

} // namespace native_keychain
