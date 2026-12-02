// Compile-time encoding for MIE's internal detection indicator literals.
//
// Storing indicator tables (API names, script tokens, packer section names) as compile-time
// XOR-encoded byte arrays prevents MIE's own worker binary from embedding plaintext strings
// that trigger its own YARA rules and string extractors when MIE inspects its install folder.
// Runtime behavior on every inspected file is byte-for-byte identical.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace mie::detail {

template <std::size_t N>
consteval std::array<std::uint8_t, N - 1> encode_literal(const char (&lit)[N], std::uint8_t key = 0x5Au) {
    std::array<std::uint8_t, N - 1> out{};
    for (std::size_t i = 0; i + 1 < N; ++i) {
        const auto mask = static_cast<std::uint8_t>((static_cast<unsigned>(key) + static_cast<unsigned>(i)) & 0xFFu);
        out[i] = static_cast<std::uint8_t>(static_cast<std::uint8_t>(lit[i]) ^ mask);
    }
    return out;
}

template <std::size_t M>
inline std::string decode_literal(const std::array<std::uint8_t, M>& encoded, std::uint8_t key = 0x5Au) {
    // Volatile key prevents -O3 / LTO constant-folding the decoded plaintext back into .rodata.
    const volatile std::uint8_t vkey = key;
    const std::uint8_t k = vkey;
    std::string out(M, '\0');
    for (std::size_t i = 0; i < M; ++i) {
        const auto mask = static_cast<std::uint8_t>((static_cast<unsigned>(k) + static_cast<unsigned>(i)) & 0xFFu);
        out[i] = static_cast<char>(encoded[i] ^ mask);
    }
    return out;
}

}  // namespace mie::detail

#define MIE_INTERNAL_STR(lit)                                                       \
    ([]() -> std::string_view {                                                     \
        static constexpr auto kEncoded = ::mie::detail::encode_literal(lit);        \
        static const std::string kDecoded = ::mie::detail::decode_literal(kEncoded); \
        return kDecoded;                                                            \
    }())
