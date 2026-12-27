#include <native_keychain/base64.hpp>
#include <native_keychain/keychain.hpp>
#include <native_keychain/secure_bytes.hpp>

#include <array>
#include <atomic>
#include <barrier>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

#define CHECK(expr)                                                                     \
    do {                                                                                \
        if (!(expr)) {                                                                  \
            std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            std::abort();                                                               \
        }                                                                               \
    } while (0)

void test_secure_bytes() {
    using native_keychain::SecureBytes;
    using native_keychain::secure_zero;

    std::array<uint8_t, 64> raw{};
    raw.fill(0xA5);
    secure_zero(raw.data(), raw.size());
    for (uint8_t b : raw) {
        CHECK(b == 0);
    }

    SecureBytes a = SecureBytes::from_string("secret-key-material");
    SecureBytes b = SecureBytes::from_string("secret-key-material");
    SecureBytes c = SecureBytes::from_string("secret-key-materia!");
    CHECK(a == b);
    CHECK(a != c);
    CHECK(a.size() == 19);

    // Resize shrink and grow preserve prefix and zero-fill extension.
    a.resize(6);
    CHECK(a.as_string_view() == "secret");
    a.resize(10);
    CHECK(a.size() == 10);
    CHECK(a.uint8_span()[6] == 0);
    CHECK(a.uint8_span()[9] == 0);

    // Append and clear.
    const auto tail = SecureBytes::from_string("-ok");
    a.resize(6);
    a.append(tail.span());
    CHECK(a.as_string_view() == "secret-ok");

    // Move semantics.
    SecureBytes moved = std::move(a);
    CHECK(moved.as_string_view() == "secret-ok");
    moved.clear();
    CHECK(moved.empty());
}

void test_secure_bytes_append() {
    using native_keychain::SecureBytes;
    using namespace std::string_view_literals;

    auto bytes = SecureBytes::from_string("A\0BC"sv);
    bytes.append(bytes.span());
    CHECK(bytes.as_string_view() == "A\0BCA\0BC"sv);
    bytes.append(bytes.span().subspan(1, 2));
    CHECK(bytes.as_string_view() == "A\0BCA\0BC\0B"sv);

    // Repeat both operations with spare capacity after shrinking.
    bytes.resize(3);
    const auto* storage = bytes.data();
    bytes.append(bytes.span());
    bytes.append(bytes.span().subspan(1, 2));
    bytes.append({});
    CHECK(bytes.data() == storage);
    CHECK(bytes.as_string_view() == "A\0BA\0B\0B"sv);
    bytes.resize(2);
    bytes.resize(8);
    CHECK(bytes.as_string_view() == "A\0\0\0\0\0\0\0"sv);

    SecureBytes assembled;
    assembled.append(assembled.span());
    CHECK(assembled.empty());
    const auto part = SecureBytes::from_string("\xFF\0Z"sv);
    for (int i = 0; i < 64; ++i) {
        assembled.append(part.span());
    }
    CHECK(assembled.size() == 64 * part.size());
    for (std::size_t offset = 0; offset < assembled.size(); offset += part.size()) {
        CHECK(assembled.as_string_view().substr(offset, part.size()) == part.as_string_view());
    }
}

void test_base64_rfc4648() {
    using namespace native_keychain;

    // RFC 4648 Section 10 test vectors.
    const std::pair<std::string_view, std::string_view> vectors[] = {
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"},
    };
    for (const auto& [plain, b64] : vectors) {
        const auto enc = base64_encode(SecureBytes::from_string(plain).span());
        CHECK(enc.has_value());
        CHECK(enc->as_string_view() == b64);
        const auto dec = base64_decode(b64);
        CHECK(dec.has_value());
        CHECK(dec->as_string_view() == plain);
    }

    // All 256 byte values + lengths 0..67.
    std::vector<uint8_t> all_bytes(256);
    for (std::size_t i = 0; i < 256; ++i) {
        all_bytes[i] = static_cast<uint8_t>(i);
    }
    const auto enc_all = base64_encode(std::as_bytes(std::span<const uint8_t>(all_bytes)));
    CHECK(enc_all.has_value());
    const auto dec_all = base64_decode(enc_all->as_string_view());
    CHECK(dec_all.has_value());
    CHECK(dec_all->size() == 256);
    CHECK(std::memcmp(dec_all->data(), all_bytes.data(), 256) == 0);

    for (std::size_t len = 0; len <= 67; ++len) {
        const auto enc = base64_encode(std::as_bytes(std::span<const uint8_t>(all_bytes.data(), len)));
        CHECK(enc.has_value());
        const auto dec = base64_decode(enc->as_string_view());
        CHECK(dec.has_value());
        CHECK(dec->size() == len);
        if (len > 0) {
            CHECK(std::memcmp(dec->data(), all_bytes.data(), len) == 0);
        }
    }

    // Strict rejections: bad lengths, whitespace, illegal chars, misplaced '=', non-canonical pad bits.
    const std::string_view invalid[] = {
        "A",
        "AB",
        "ABC",
        "Zm9v=",
        "====",
        "A===",
        "Zm=v",
        "Zm9v\n",
        " Zm9v",
        "Zm9v ",
        "Zm9!",
        "Zh==", // non-zero 4 trailing bits (canonical for 'f' is "Zg==")
        "Zm9=", // non-zero 2 trailing bits (canonical for "fo" is "Zm8=")
        "Z===",
        "AA=A",
    };
    for (std::string_view bad : invalid) {
        const auto dec = base64_decode(bad);
        CHECK(!dec.has_value());
    }
}

void test_native_inputs() {
    using namespace native_keychain;
    using namespace std::string_literals;
    using namespace std::string_view_literals;

    CHECK(!create_native_backend(Options{.service = ""}));
    CHECK(!create_native_backend(Options{.service = "TestApp\0extra"s}));
    auto backend = create_native_backend(Options{.service = "TestApp"});
    CHECK(backend);
    for (auto key : {""sv, "test\0extra"sv, "\xff"sv}) {
        const auto result = backend->read(key);
        CHECK(result.status == Status::Unavailable);
        CHECK(!result.error.empty());
        CHECK(!backend->write(key, {}));
        CHECK(!backend->remove(key));
    }
#if defined(_WIN32)
    auto bytes = SecureBytes::from_string("test\0bytes"sv);
    const auto protected_bytes = dpapi_protect(bytes.span());
    CHECK(protected_bytes);
    const auto plain = dpapi_unprotect(protected_bytes->span());
    CHECK(plain && *plain == bytes);
    CHECK(!dpapi_unprotect(bytes.span()));
#endif
}

void test_memory_backend() {
    using namespace native_keychain;

    MemoryBackend mem;
    CHECK(mem.read("missing").status == Status::Missing);

    const std::array<uint8_t, 5> payload = {0x00, 0xFF, 0x10, 0x00, 0x7F};
    CHECK(mem.write("k1", std::as_bytes(std::span<const uint8_t>(payload))).has_value());
    auto r = mem.read("k1");
    CHECK(r.status == Status::Found);
    CHECK(r.bytes.size() == payload.size());
    CHECK(std::memcmp(r.bytes.data(), payload.data(), payload.size()) == 0);

    // Fault injection.
    mem.set_faults({.unavailable = true});
    CHECK(mem.read("k1").status == Status::Unavailable);
    CHECK(!mem.write("k2", std::as_bytes(std::span<const uint8_t>(payload))).has_value());
    CHECK(!mem.remove("k1").has_value());

    mem.set_faults({.fail_write = true});
    CHECK(!mem.write("k2", std::as_bytes(std::span<const uint8_t>(payload))).has_value());
    CHECK(mem.read("k1").status == Status::Found);

    mem.set_faults({.fail_remove = true});
    CHECK(!mem.remove("k1").has_value());

    mem.set_faults({});
    CHECK(mem.remove("k1").has_value());
    CHECK(mem.read("k1").status == Status::Missing);
    // Removing missing key succeeds idempotently.
    CHECK(mem.remove("k1").has_value());

    // 4-thread concurrency stress (TSan verified).
    constexpr int kThreads = 4;
    constexpr int kIters = 200;
    std::barrier start(kThreads);
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            start.arrive_and_wait();
            const std::string key = "worker-" + std::to_string(t);
            for (int i = 0; i < kIters; ++i) {
                const std::string val = "val-" + std::to_string(t) + "-" + std::to_string(i);
                const auto sec = SecureBytes::from_string(val);
                CHECK(mem.write(key, sec.span()).has_value());
                const auto got = mem.read(key);
                CHECK(got.status == Status::Found);
                CHECK(got.bytes == sec);
                if ((i % 7) == 0) {
                    CHECK(mem.remove(key).has_value());
                    CHECK(mem.read(key).status == Status::Missing);
                }
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }
}

} // namespace

int main() {
    test_secure_bytes();
    test_secure_bytes_append();
    test_base64_rfc4648();
    test_native_inputs();
    test_memory_backend();
    std::puts("[PASS] keychain_core (SecureBytes, strict RFC 4648 Base64, MemoryBackend + 4-thread stress)");
    return 0;
}
