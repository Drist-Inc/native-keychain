#include <native_keychain/base64.hpp>

#include <array>
#include <cstdint>

namespace native_keychain {
namespace {

constexpr char kAlphabet[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

constexpr std::array<int8_t, 256> make_decode_table() {
    std::array<int8_t, 256> table{};
    table.fill(-1);
    for (int8_t i = 0; i < 64; ++i) {
        table[static_cast<unsigned char>(kAlphabet[static_cast<std::size_t>(i)])] = i;
    }
    return table;
}

constexpr auto kDecodeTable = make_decode_table();

} // namespace

std::expected<SecureBytes, std::string> base64_encode(std::span<const std::byte> input) {
    if (input.size() > kMaxBase64InputBytes) {
        return std::unexpected("base64 input exceeds maximum allowed size");
    }
    if (input.empty()) {
        return SecureBytes{};
    }

    const std::size_t out_len = ((input.size() + 2u) / 3u) * 4u;
    SecureBytes out(out_len);
    std::byte* dst = out.data();
    const std::size_t n = input.size();
    std::size_t i = 0;
    std::size_t j = 0;

    while (i + 3u <= n) {
        const uint32_t v = (static_cast<uint32_t>(std::to_integer<uint8_t>(input[i])) << 16u) |
                           (static_cast<uint32_t>(std::to_integer<uint8_t>(input[i + 1u])) << 8u) |
                           static_cast<uint32_t>(std::to_integer<uint8_t>(input[i + 2u]));
        dst[j] = static_cast<std::byte>(kAlphabet[(v >> 18u) & 0x3Fu]);
        dst[j + 1u] = static_cast<std::byte>(kAlphabet[(v >> 12u) & 0x3Fu]);
        dst[j + 2u] = static_cast<std::byte>(kAlphabet[(v >> 6u) & 0x3Fu]);
        dst[j + 3u] = static_cast<std::byte>(kAlphabet[v & 0x3Fu]);
        i += 3u;
        j += 4u;
    }

    const std::size_t rem = n - i;
    if (rem == 1u) {
        const uint32_t v = static_cast<uint32_t>(std::to_integer<uint8_t>(input[i])) << 16u;
        dst[j] = static_cast<std::byte>(kAlphabet[(v >> 18u) & 0x3Fu]);
        dst[j + 1u] = static_cast<std::byte>(kAlphabet[(v >> 12u) & 0x3Fu]);
        dst[j + 2u] = static_cast<std::byte>('=');
        dst[j + 3u] = static_cast<std::byte>('=');
    } else if (rem == 2u) {
        const uint32_t v = (static_cast<uint32_t>(std::to_integer<uint8_t>(input[i])) << 16u) |
                           (static_cast<uint32_t>(std::to_integer<uint8_t>(input[i + 1u])) << 8u);
        dst[j] = static_cast<std::byte>(kAlphabet[(v >> 18u) & 0x3Fu]);
        dst[j + 1u] = static_cast<std::byte>(kAlphabet[(v >> 12u) & 0x3Fu]);
        dst[j + 2u] = static_cast<std::byte>(kAlphabet[(v >> 6u) & 0x3Fu]);
        dst[j + 3u] = static_cast<std::byte>('=');
    }

    return out;
}

std::expected<SecureBytes, std::string> base64_decode(std::string_view encoded) {
    if (encoded.empty()) {
        return SecureBytes{};
    }
    constexpr std::size_t kMaxEncodedBytes = ((kMaxBase64InputBytes + 2u) / 3u) * 4u;
    if (encoded.size() > kMaxEncodedBytes) {
        return std::unexpected("base64 input exceeds maximum allowed size");
    }
    if ((encoded.size() % 4u) != 0u) {
        return std::unexpected("base64 length must be a multiple of 4");
    }

    const std::size_t n = encoded.size();
    std::size_t pad = 0;
    if (encoded[n - 1u] == '=') {
        ++pad;
        if (encoded[n - 2u] == '=') {
            ++pad;
        }
    }

    const std::size_t out_len = (n / 4u) * 3u - pad;
    SecureBytes out(out_len);
    std::byte* dst = out.data();
    std::size_t j = 0;

    const std::size_t full_quads = (pad == 0u) ? (n / 4u) : (n / 4u - 1u);
    for (std::size_t q = 0; q < full_quads; ++q) {
        const std::size_t idx = q * 4u;
        const int8_t a = kDecodeTable[static_cast<unsigned char>(encoded[idx])];
        const int8_t b = kDecodeTable[static_cast<unsigned char>(encoded[idx + 1u])];
        const int8_t c = kDecodeTable[static_cast<unsigned char>(encoded[idx + 2u])];
        const int8_t d = kDecodeTable[static_cast<unsigned char>(encoded[idx + 3u])];
        if (a < 0 || b < 0 || c < 0 || d < 0) {
            return std::unexpected("invalid base64 character");
        }
        const uint32_t v = (static_cast<uint32_t>(a) << 18u) |
                           (static_cast<uint32_t>(b) << 12u) |
                           (static_cast<uint32_t>(c) << 6u) |
                           static_cast<uint32_t>(d);
        dst[j] = static_cast<std::byte>((v >> 16u) & 0xFFu);
        dst[j + 1u] = static_cast<std::byte>((v >> 8u) & 0xFFu);
        dst[j + 2u] = static_cast<std::byte>(v & 0xFFu);
        j += 3u;
    }

    if (pad == 1u) {
        const std::size_t idx = n - 4u;
        const int8_t a = kDecodeTable[static_cast<unsigned char>(encoded[idx])];
        const int8_t b = kDecodeTable[static_cast<unsigned char>(encoded[idx + 1u])];
        const int8_t c = kDecodeTable[static_cast<unsigned char>(encoded[idx + 2u])];
        if (a < 0 || b < 0 || c < 0) {
            return std::unexpected("invalid base64 character in final quantum");
        }
        // RFC 4648 §3.5 canonical check: 2 trailing bits must be zero.
        if ((static_cast<uint32_t>(c) & 0x03u) != 0u) {
            return std::unexpected("non-canonical base64 padding bits");
        }
        const uint32_t v = (static_cast<uint32_t>(a) << 18u) |
                           (static_cast<uint32_t>(b) << 12u) |
                           (static_cast<uint32_t>(c) << 6u);
        dst[j] = static_cast<std::byte>((v >> 16u) & 0xFFu);
        dst[j + 1u] = static_cast<std::byte>((v >> 8u) & 0xFFu);
    } else if (pad == 2u) {
        const std::size_t idx = n - 4u;
        const int8_t a = kDecodeTable[static_cast<unsigned char>(encoded[idx])];
        const int8_t b = kDecodeTable[static_cast<unsigned char>(encoded[idx + 1u])];
        if (a < 0 || b < 0) {
            return std::unexpected("invalid base64 character in final quantum");
        }
        // RFC 4648 §3.5 canonical check: 4 trailing bits must be zero.
        if ((static_cast<uint32_t>(b) & 0x0Fu) != 0u) {
            return std::unexpected("non-canonical base64 padding bits");
        }
        const uint32_t v = (static_cast<uint32_t>(a) << 18u) |
                           (static_cast<uint32_t>(b) << 12u);
        dst[j] = static_cast<std::byte>((v >> 16u) & 0xFFu);
    }

    return out;
}

} // namespace native_keychain
