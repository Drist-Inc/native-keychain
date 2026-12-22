#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace native_keychain {

// Securely zeroes `size` bytes at `ptr` in a way the compiler cannot optimize away.
void secure_zero(void* ptr, std::size_t size) noexcept;

// RAII byte container that securely wipes its storage on destruction, clear, and reallocation.
class SecureBytes {
public:
    SecureBytes() = default;
    explicit SecureBytes(std::size_t size);
    explicit SecureBytes(std::span<const std::byte> bytes);
    ~SecureBytes();

    SecureBytes(const SecureBytes& other);
    SecureBytes& operator=(const SecureBytes& other);
    SecureBytes(SecureBytes&& other) noexcept;
    SecureBytes& operator=(SecureBytes&& other) noexcept;

    static SecureBytes from_bytes(std::span<const uint8_t> bytes);
    static SecureBytes from_string(std::string_view text);

    [[nodiscard]] std::byte* data() noexcept { return data_.data(); }
    [[nodiscard]] const std::byte* data() const noexcept { return data_.data(); }
    [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }
    [[nodiscard]] bool empty() const noexcept { return data_.empty(); }

    [[nodiscard]] std::span<std::byte> mutable_span() noexcept { return data_; }
    [[nodiscard]] std::span<const std::byte> span() const noexcept { return data_; }
    [[nodiscard]] std::span<const uint8_t> uint8_span() const noexcept {
        return {reinterpret_cast<const uint8_t*>(data_.data()), data_.size()};
    }
    [[nodiscard]] std::string_view as_string_view() const noexcept {
        return {reinterpret_cast<const char*>(data_.data()), data_.size()};
    }

    void clear() noexcept;
    void resize(std::size_t new_size);
    void append(std::span<const std::byte> extra);

    [[nodiscard]] bool operator==(const SecureBytes& other) const noexcept;
    [[nodiscard]] bool operator!=(const SecureBytes& other) const noexcept { return !(*this == other); }

private:
    std::vector<std::byte> data_;
};

} // namespace native_keychain
