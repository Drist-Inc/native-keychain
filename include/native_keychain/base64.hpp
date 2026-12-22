#pragma once

#include <native_keychain/secure_bytes.hpp>

#include <cstddef>
#include <expected>
#include <span>
#include <string>
#include <string_view>

namespace native_keychain {

// Upper bound on binary input accepted by base64_encode (64 MiB), preventing 32-bit/size_t overflow.
inline constexpr std::size_t kMaxBase64InputBytes = 64u * 1024u * 1024u;

// Strict RFC 4648 Base64 encoding (standard alphabet, '=' padding).
// Returns error if input exceeds kMaxBase64InputBytes.
[[nodiscard]] std::expected<SecureBytes, std::string> base64_encode(std::span<const std::byte> input);

// Strict RFC 4648 Base64 decoding:
// - Rejects whitespace, non-alphabet characters, invalid lengths (len % 4 != 0),
//   misplaced '=' padding, and non-zero unused trailing bits.
[[nodiscard]] std::expected<SecureBytes, std::string> base64_decode(std::string_view encoded);

} // namespace native_keychain
