// Unit cases of the tar reader that the parity test cannot show (it runs the parity profile only).
// Night of 2026-11-29 (seed 20261129), input 125173, reviewer B-4522: a GNU sparse 0.0 value that
// int() refuses, in the pax header before the FIRST member. The archive opens with no first member
// and no error; the next call reads on (TarFile.next 2771-2782), so the member after it is scanned.
// With the shipped profile (tar_bad_header_ends_silently = false) the bad header is also a reason,
// naming the header that was bad (the pax header at offset 0), and the member is still scanned.
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "mie/archive.hpp"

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
