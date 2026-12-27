# native-keychain

A standalone C++23 cross-platform OS secret storage library with zero framework
dependencies (no Qt, no OpenSSL). The static CMake target is
`native_keychain::native_keychain`.

## Platform Backends

| Platform | Native Backend | Notes |
| --- | --- | --- |
| **Linux** | `libsecret-1` (freedesktop Secret Service) + optional `GDBus` KDE KWallet 5/6 legacy fallback | Stores arbitrary binary secrets as strict RFC 4648 Base64; transparently reads both `plaintext` and `base64` records |
| **macOS** | Security.framework + CoreFoundation (`kSecClassGenericPassword`) | Native binary storage via `SecItemCopyMatching` / `SecItemUpdate` / `SecItemAdd` / `SecItemDelete` |
| **Windows** | Win32 Credential Manager (`CredReadW` / `CredWriteW` / `CredDeleteW`) + DPAPI (`CryptProtectData` / `CryptUnprotectData`) | Supports `dpapi_protect` / `dpapi_unprotect` and multi-attribute DPAPI blob reassembly for large credentials |
| **Android** | Optional `android/NativeKeychainLegacy.java` helper (`AndroidKeyStore` RSA + AES-256-GCM) | Pluggable `Backend` interface allows custom JNI or app-scoped keystores |

## Security Properties

- **Automatic secret zeroing (`SecureBytes`)**: RAII byte buffer that wipes heap memory using `explicit_bzero` / `SecureZeroMemory` / compiler-barrier volatile zeroing on destruction, clear, move, and reallocation.
- **Strict Base64 codec**: Built-in RFC 4648 Base64 encoder/decoder rejecting non-alphabet characters, malformed padding, non-zero trailing pad bits, and size overflows.
- **Explicit status tri-state**: Distinguishes `Status::Found`, `Status::Missing`, and `Status::Unavailable` (locked/headless/daemon-absent), so callers never silently confuse a locked keyring with a logged-out account.
- **No process-global state**: Every backend instance is scoped by `Options` (`service`, `schema_name`, optional legacy KWallet fallback).

## CMake FetchContent Usage

```cmake
include(FetchContent)

FetchContent_Declare(
    native_keychain
    GIT_REPOSITORY https://github.com/Drist-Inc/native-keychain.git
    GIT_TAG        main
)
FetchContent_MakeAvailable(native_keychain)

target_link_libraries(my_app PRIVATE native_keychain::native_keychain)
```

## Example

```cpp
#include <native_keychain/keychain.hpp>

using namespace native_keychain;

auto backend = create_native_backend(Options{.service = "MyApp"});

SecureBytes secret = SecureBytes::from_string("super-secret-master-key");
if (auto res = backend->write("account/master-key", secret.span()); !res) {
    // Handle write failure (res.error())
}

ReadResult reply = backend->read("account/master-key");
if (reply.status == Status::Found) {
    // reply.bytes is automatically wiped when reply goes out of scope.
}
```

## Build and Validate

Requires CMake 3.21+, a C++23 compiler (`std::expected`), and on Linux
`libsecret-1` 0.19+ and `gio-2.0` (`dbus-daemon` enables the live private-bus
Secret Service + KWallet integration test; Python `z3-solver` enables SMT
proofs, and `-DNATIVE_KEYCHAIN_REQUIRE_Z3=ON` makes Python 3 + `z3-solver`
mandatory at configure time).

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DNATIVE_KEYCHAIN_REQUIRE_Z3=ON
cmake --build build -j 12
ctest --test-dir build --output-on-failure --verbose

# ASan + UBSan
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_COMPILER=clang++ -DNATIVE_KEYCHAIN_ENABLE_SANITIZERS=ON
cmake --build build-asan -j 12
ctest --test-dir build-asan --output-on-failure --verbose

# TSan
cmake -S . -B build-tsan -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_CXX_COMPILER=clang++ -DNATIVE_KEYCHAIN_ENABLE_TSAN=ON
cmake --build build-tsan -j 12
ctest --test-dir build-tsan --output-on-failure --verbose
```

### Validation Layers

1. `test_keychain_core`: `SecureBytes` zeroing invariants, strict RFC 4648 Base64 edge cases and malformed-input rejection, `MemoryBackend` fault injection and 4-thread concurrency tests.
2. `test_linux_dbus`: spawns a private, activation-free `dbus-daemon` with a live `GDBus` mock implementing `org.freedesktop.secrets` and KWallet 5/6. It verifies real `libsecret-1` round-trips, binary NUL-containing payloads, plaintext fallback reads, locked entries with and without explicit errors, and KWallet read, remove and close behavior.
3. `verify_keychain_z3.py`: formal SMT (Z3) proofs (`UNSAT`) + mandatory mutant refutations (`SAT`) covering Base64 length/overflow bounds, canonical trailing-bit checks, encode/decode bijection, Windows Credential Manager multi-attribute DPAPI chunk arithmetic, and `SecureBytes` allocation bounds.

## License

MIT (see [LICENSE](LICENSE)).
