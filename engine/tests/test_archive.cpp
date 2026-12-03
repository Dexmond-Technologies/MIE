// Unit cases of the tar reader that the parity test cannot show (it runs the parity profile only).
// Night of 2026-11-29 (seed 20261129), input 125173, reviewer B-4522: a GNU sparse 0.0 value that
// int() refuses, in the pax header before the FIRST member. The archive opens with no first member
// and no error; the next call reads on (TarFile.next 2771-2782), so the member after it is scanned.
// With the shipped profile (tar_bad_header_ends_silently = false) the bad header is also a reason,
// naming the header that was bad (the pax header at offset 0), and the member is still scanned.
#include <algorithm>
#include <cstdint>
#include <iterator>
#include <cstdio>
#include <span>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <lzma.h>

#include "mie/archive.hpp"
#include "../src/archive/internal.hpp"  // lzma_auto_memusage_for_test (P-Z, S1)

namespace {

using Bytes = std::vector<std::uint8_t>;

// The parity test's TEXT: the line 8 times (288 bytes).
const std::string kText = [] {
    std::string text;
    for (int i = 0; i < 8; ++i) text += "The garden needs water on Tuesday.\r\n";
    return text;
}();

void put(Bytes& block, std::size_t at, const std::string& text) {
    for (std::size_t i = 0; i < text.size(); ++i) block[at + i] = static_cast<std::uint8_t>(text[i]);
}

std::string octal(unsigned long long value, int width) {  // width digits and a NUL
    char text[32];
    std::snprintf(text, sizeof text, "%0*llo", width, value);
    return std::string(text) + '\0';
}

// A ustar header as the parity test's tar_header writes one (name, size, type; the rest fixed).
Bytes header(const std::string& name, std::size_t size, char type = '0') {
    Bytes block(512, 0);
    put(block, 0, name);
    put(block, 100, octal(0644, 7));
    put(block, 108, octal(0, 7));
    put(block, 116, octal(0, 7));
    put(block, 124, octal(size, 11));
    put(block, 136, octal(0, 11));
    put(block, 148, std::string(8, ' '));
    block[156] = static_cast<std::uint8_t>(type);
    put(block, 257, std::string("ustar\0", 6) + "00");
    unsigned sum = 0;
    for (const std::uint8_t b : block) sum += b;
    put(block, 148, octal(sum, 6) + " ");
    return block;
}

void append_blocks(Bytes& out, const std::string& data) {
    out.insert(out.end(), data.begin(), data.end());
    out.resize(out.size() + (512 - data.size() % 512) % 512, 0);
}

void member(Bytes& out, const std::string& name, const std::string& data) {
    const Bytes h = header(name, data.size());
    out.insert(out.end(), h.begin(), h.end());
    append_blocks(out, data);
}

// One pax record as the parity test's pax() writes it: "<length> <key>=<value>\n".
std::string record(const std::string& key, const std::string& value) {
    std::size_t length = key.size() + value.size() + 3;
    length += std::to_string(length + std::to_string(length).size()).size();
    return std::to_string(length) + " " + key + "=" + value + "\n";
}

void pax(Bytes& out, const std::string& body) {
    const Bytes h = header("././@PaxHeader", body.size(), 'x');
    out.insert(out.end(), h.begin(), h.end());
    append_blocks(out, body);
}

// The night's input shape: the sparse 0.0 offset "/00" in the pax header before the first member.
Bytes bad_sparse_offset_first() {
    Bytes out;
    pax(out, record("GNU.sparse.size", "400") + record("GNU.sparse.numblocks", "1") +
                 record("GNU.sparse.offset", "/00") + record("GNU.sparse.numbytes", "200"));
    member(out, "sparse00.bin", kText);
    member(out, "after.txt", kText);
    out.resize(out.size() + 1024, 0);
    return out;
}

std::vector<std::string> names(const mie::archive::Extraction& e) {
    std::vector<std::string> out;
    for (const auto& m : e.members) out.push_back(m.name);
    return out;
}

}  // namespace

TEST_CASE("tar: a bad GNU sparse 0.0 value before the first member, parity profile (input 125173)") {
    const Bytes file = bad_sparse_offset_first();
    REQUIRE(file.size() == 4096);  // the same layout as the night's input
    REQUIRE(file[582] == '/');     // and the same damaged byte
    CHECK(mie::archive::detect(file) == mie::archive::Kind::Tar);
    mie::archive::Budget budget;
    const mie::archive::Extraction e = mie::archive::extract(file, budget);
    CHECK(e.kind == mie::archive::Kind::Tar);
    CHECK(names(e) == std::vector<std::string>{"after.txt"});  // the reference's answer
    CHECK(e.reasons.empty());
    CHECK(e.complete);
}

TEST_CASE("tar: the same input, shipped profile: the member is scanned AND the bad header is a reason") {
    const Bytes file = bad_sparse_offset_first();
    mie::archive::Options shipped;
    shipped.tar_bad_header_ends_silently = false;
    mie::archive::Budget budget;
    const mie::archive::Extraction e = mie::archive::extract(file, budget, shipped);
    CHECK(e.kind == mie::archive::Kind::Tar);
    CHECK(names(e) == std::vector<std::string>{"after.txt"});
    CHECK(e.reasons == std::vector<std::string>{"invalid tar header at offset 0"});  // the pax header's offset
    CHECK_FALSE(e.complete);
}

// ---- the LZMA decoder's allowance (reviewer B-4545 (i) 1): liblzma's own figure, MEASURED -------
// lzma_auto_decoder with a memlimit of exactly 256 MiB, a header declaring a 256 MiB dictionary:
// MEMLIMIT, and lzma_memusage() then says what the decoder would need. The allowance must cover
// what that is over the dictionary, for each path.
namespace {

constexpr std::uint64_t kLimit = 256ull * 1024 * 1024;

std::uint64_t memusage_at_limit(const Bytes& head, const char* path) {
    lzma_stream stream = LZMA_STREAM_INIT;
    REQUIRE(lzma_auto_decoder(&stream, kLimit, 0) == LZMA_OK);
    std::uint8_t out[64];
    stream.next_in = head.data();
    stream.avail_in = head.size();
    stream.next_out = out;
    stream.avail_out = sizeof out;
    const lzma_ret result = lzma_code(&stream, LZMA_RUN);
    const std::uint64_t usage = lzma_memusage(&stream);
    lzma_end(&stream);
    CHECK(result == LZMA_MEMLIMIT_ERROR);
    std::printf("lzma_memusage at a 256 MiB dictionary, %s: %llu bytes, %llu over the dictionary; allowance %llu\n",
                path, static_cast<unsigned long long>(usage), static_cast<unsigned long long>(usage - kLimit),
                static_cast<unsigned long long>(mie::archive::kLzmaDecoderAllowance));
    return usage;
}

// Every buffer here is made at its final size and written by index (GCC 15 reports a false
// -Wstringop-overflow for push_back after a one-element initializer list: run 46335126562).
void store32(Bytes& out, std::size_t at, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) out[at + i] = static_cast<std::uint8_t>(value >> (8 * i));
}

// A .xz stream header (CRC32 check) and a first block header with the given filter flags bytes,
// then 16 zero bytes for the start of the compressed data.
Bytes xz_head(const Bytes& filters, std::uint8_t filter_count) {
    const std::size_t padded = (2 + filters.size() + 3) / 4 * 4;  // the block header before its CRC32
    Bytes out(12 + padded + 4 + 16, 0);
    const std::uint8_t stream_header[8] = {0xFD, '7', 'z', 'X', 'Z', 0x00, 0x00, 0x01};
    std::copy(std::begin(stream_header), std::end(stream_header), out.begin());
    store32(out, 8, lzma_crc32(out.data() + 6, 2, 0));
    out[12] = static_cast<std::uint8_t>((padded + 4) / 4 - 1);
    out[13] = static_cast<std::uint8_t>(filter_count - 1);
    std::copy(filters.begin(), filters.end(), out.begin() + 14);
    store32(out, 12 + padded, lzma_crc32(out.data() + 12, padded, 0));
    return out;
}

}  // namespace

TEST_CASE("lzma: the decoder's allowance covers liblzma's own state at a 256 MiB dictionary") {
    Bytes alone(13 + 16, 0);
    alone[0] = 0x5D;
    store32(alone, 1, static_cast<std::uint32_t>(kLimit));
    std::fill(alone.begin() + 5, alone.begin() + 13, std::uint8_t{0xFF});  // uncompressed size unknown
    const std::uint64_t over_alone = memusage_at_limit(alone, ".lzma") - kLimit;
    const std::uint64_t over_xz = memusage_at_limit(xz_head({0x21, 0x01, 32}, 1), ".xz LZMA2") - kLimit;
    const std::uint64_t over_bcj = memusage_at_limit(xz_head({0x04, 0x00, 0x21, 0x01, 32}, 2), ".xz BCJ x86 + LZMA2") - kLimit;
    CHECK(mie::archive::kLzmaDecoderAllowance >= over_alone);
    CHECK(mie::archive::kLzmaDecoderAllowance >= over_xz);
    CHECK(mie::archive::kLzmaDecoderAllowance >= over_bcj);
}

// ---- P-Z (reviewer B-4590, S1): a size-0 .lzma stream never makes liblzma size its dictionary ----
// Through the engine's own .xz/.lzma decoder: a header declaring 2 GiB or UINT32_MAX with an
// uncompressed size of 0, then the range coder's 5 bytes, ends as an empty stream, and liblzma's
// memory use stays under the ceiling. The same dictionary with an UNKNOWN size stays the ceiling.
namespace {

Bytes alone_header(std::uint32_t dictionary, bool size_zero) {
    Bytes out(13 + 5, 0);  // header, then the range coder's first 5 bytes (0x00 first)
    out[0] = 0x5D;
    store32(out, 1, dictionary);
    if (!size_zero) std::fill(out.begin() + 5, out.begin() + 13, std::uint8_t{0xFF});
    return out;
}

std::uint64_t engine_path_memusage(const Bytes& stream, std::string& ended) {
    return mie::archive::detail::lzma_auto_memusage_for_test(std::span<const std::uint8_t>(stream), kLimit, ended);
}

}  // namespace

TEST_CASE("lzma: a size-0 stream declaring a huge dictionary is decoded without it (P-Z, S1)") {
    for (const std::uint32_t dictionary : {0x80000000u, 0xFFFFFFFFu}) {
        std::string ended;
        const std::uint64_t usage = engine_path_memusage(alone_header(dictionary, true), ended);
        std::printf("P-Z size 0, declared dictionary %u: ended '%s', lzma_memusage %llu bytes (ceiling %llu)\n",
                    static_cast<unsigned>(dictionary), ended.c_str(), static_cast<unsigned long long>(usage),
                    static_cast<unsigned long long>(kLimit + mie::archive::kLzmaDecoderAllowance));
        CHECK(ended == "end");
        CHECK(usage <= kLimit + mie::archive::kLzmaDecoderAllowance);
    }
    std::string ended;
    const std::uint64_t usage = engine_path_memusage(alone_header(0x80000000u, false), ended);
    std::printf("P-Z unknown size, declared dictionary 2147483648: ended '%s', lzma_memusage %llu bytes\n", ended.c_str(),
                static_cast<unsigned long long>(usage));
    CHECK(ended == "HardCeiling");  // 177714's shape: still the ceiling
}
