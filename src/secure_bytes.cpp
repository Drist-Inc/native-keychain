#include <native_keychain/secure_bytes.hpp>

#include <cstring>
#include <stdexcept>
#include <utility>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif defined(__GLIBC__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <strings.h>
#endif

namespace native_keychain {

void secure_zero(void* ptr, std::size_t size) noexcept {
    if (!ptr || size == 0) {
        return;
    }
#if defined(_WIN32)
    SecureZeroMemory(ptr, size);
#elif (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))) || \
    defined(__FreeBSD__) || defined(__OpenBSD__)
    explicit_bzero(ptr, size);
#else
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    for (std::size_t i = 0; i < size; ++i) {
        p[i] = 0;
    }
#endif
}

SecureBytes::SecureBytes(std::size_t size) : data_(size, std::byte{0}) {}

SecureBytes::SecureBytes(std::span<const std::byte> bytes)
    : data_(bytes.begin(), bytes.end()) {}

SecureBytes::~SecureBytes() {
    clear();
}

SecureBytes::SecureBytes(const SecureBytes& other) = default;

SecureBytes& SecureBytes::operator=(const SecureBytes& other) {
    if (this != &other) {
        clear();
        data_ = other.data_;
    }
    return *this;
}

SecureBytes::SecureBytes(SecureBytes&& other) noexcept
    : data_(std::move(other.data_)) {}

SecureBytes& SecureBytes::operator=(SecureBytes&& other) noexcept {
    if (this != &other) {
        clear();
        data_ = std::move(other.data_);
    }
    return *this;
}

SecureBytes SecureBytes::from_bytes(std::span<const uint8_t> bytes) {
    return SecureBytes(std::as_bytes(bytes));
}

SecureBytes SecureBytes::from_string(std::string_view text) {
    return SecureBytes(std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(text.data()), text.size()));
}

void SecureBytes::clear() noexcept {
    // Include spare storage in the wipe without writing past the vector's live elements.
    data_.resize(data_.capacity());
    secure_zero(data_.data(), data_.size());
    data_.clear();
}

void SecureBytes::resize(std::size_t new_size) {
    if (new_size < data_.size()) {
        secure_zero(data_.data() + new_size, data_.size() - new_size);
        data_.resize(new_size);
        return;
    }
    if (new_size > data_.capacity()) {
        std::vector<std::byte> grown(new_size, std::byte{0});
        if (!data_.empty()) {
            std::memcpy(grown.data(), data_.data(), data_.size());
        }
        clear();
        data_ = std::move(grown);
        return;
    }
    data_.resize(new_size, std::byte{0});
}

void SecureBytes::append(std::span<const std::byte> extra) {
    if (extra.empty()) {
        return;
    }
    const std::size_t old_size = data_.size();
    if (extra.size() > data_.max_size() - old_size) {
        throw std::length_error("SecureBytes::append");
    }

    const std::size_t new_size = old_size + extra.size();
    if (new_size > data_.capacity()) {
        // Keep the old storage alive until both ranges are copied, as extra can be a view into it.
        SecureBytes grown;
        const bool double_size = extra.size() < old_size && old_size <= data_.max_size() / 2;
        grown.data_.reserve(double_size ? old_size * 2 : new_size);
        grown.data_.insert(grown.data_.end(), data_.begin(), data_.end());
        grown.data_.insert(grown.data_.end(), extra.begin(), extra.end());
        data_.swap(grown.data_);
        return;
    }

    data_.resize(new_size);
    std::memcpy(data_.data() + old_size, extra.data(), extra.size());
}

bool SecureBytes::operator==(const SecureBytes& other) const noexcept {
    if (data_.size() != other.data_.size()) {
        return false;
    }
    // Constant-time comparison to avoid timing leaks on secrets.
    unsigned char diff = 0;
    for (std::size_t i = 0; i < data_.size(); ++i) {
        diff |= static_cast<unsigned char>(data_[i] ^ other.data_[i]);
    }
    return diff == 0;
}

} // namespace native_keychain
