// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
//
// End-to-end scan pipeline integration tests proving mie_elf executes inside mie::Engine
// (clean Linux ELF stays CLEAN with zero false positives; suspicious ELF with executable
// stack, RWX segment/section, and UPX high-entropy section emits transparent heuristic
// indicators; malformed ELF emits an anomaly; parity profile keeps ELF inspection off).
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "mie/elf_reader.hpp"
#include "mie/engine.hpp"
#include "mie/rules.hpp"
#include "mie/scoring.hpp"

namespace {

void append_u32_le(std::vector<std::uint8_t>& buf, std::uint32_t v) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        buf.push_back(static_cast<std::uint8_t>((v >> shift) & 0xFFu));
    }
}

void append_u64_le(std::vector<std::uint8_t>& buf, std::uint64_t v) {
    for (unsigned shift = 0; shift < 64; shift += 8) {
        buf.push_back(static_cast<std::uint8_t>((v >> shift) & 0xFFu));
    }
}

void write_u16_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint16_t v) {
    buf[off + 0] = static_cast<std::uint8_t>(v & 0xFFu);
    buf[off + 1] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
}

void write_u32_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) {
        buf[off + i] = static_cast<std::uint8_t>((v >> (i * 8u)) & 0xFFu);
    }
}

void write_u64_le(std::vector<std::uint8_t>& buf, std::size_t off, std::uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) {
        buf[off + i] = static_cast<std::uint8_t>((v >> (i * 8u)) & 0xFFu);
    }
}

struct PhdrSpec {
    std::uint32_t type = 0;
    std::uint32_t flags = 0;
    std::uint64_t offset = 0;
    std::uint64_t filesz = 0;
};

struct SectionSpec {
    std::string name;
    std::uint32_t type = mie::elf::kShtProgbits;
    std::uint64_t flags = 0;
    std::vector<std::uint8_t> payload;
};

std::vector<std::uint8_t> make_elf64(std::uint16_t e_type,
                                     const std::vector<PhdrSpec>& phdrs,
                                     const std::vector<SectionSpec>& user_sections) {
    std::vector<std::uint8_t> out(64, 0);
    out[0] = 0x7Fu;
    out[1] = 'E';
    out[2] = 'L';
    out[3] = 'F';
    out[4] = mie::elf::kClass64;
    out[5] = mie::elf::kDataLsb;
    out[6] = mie::elf::kVersionCurrent;
    write_u16_le(out, 16, e_type);
    write_u16_le(out, 18, mie::elf::kMachineX86_64);
    write_u32_le(out, 20, 1);
    write_u64_le(out, 24, 0x401000);
    write_u16_le(out, 52, 64);

    if (!phdrs.empty()) {
        const std::uint64_t phoff = out.size();
        write_u64_le(out, 32, phoff);
        write_u16_le(out, 54, 56);
        write_u16_le(out, 56, static_cast<std::uint16_t>(phdrs.size()));
        for (const PhdrSpec& ph : phdrs) {
            append_u32_le(out, ph.type);
            append_u32_le(out, ph.flags);
            append_u64_le(out, ph.offset);
            append_u64_le(out, 0x400000);
            append_u64_le(out, 0x400000);
            append_u64_le(out, ph.filesz);
            append_u64_le(out, ph.filesz);
            append_u64_le(out, 0x1000);
        }
    }

    struct BuiltSection {
        std::uint32_t name_off = 0;
        std::uint32_t type = 0;
        std::uint64_t flags = 0;
        std::uint64_t offset = 0;
        std::uint64_t size = 0;
    };
    std::vector<BuiltSection> built;
    built.push_back(BuiltSection{0, mie::elf::kShtNull, 0, 0, 0});

    std::vector<std::uint8_t> shstrtab{0};
    for (const SectionSpec& s : user_sections) {
        const std::uint32_t name_off = static_cast<std::uint32_t>(shstrtab.size());
        shstrtab.insert(shstrtab.end(), s.name.begin(), s.name.end());
        shstrtab.push_back(0);
        const std::uint64_t off = out.size();
        out.insert(out.end(), s.payload.begin(), s.payload.end());
        built.push_back(BuiltSection{name_off, s.type, s.flags, off, s.payload.size()});
    }

    const std::uint32_t shstrtab_name_off = static_cast<std::uint32_t>(shstrtab.size());
    const std::string_view shstrtab_name = ".shstrtab";
    shstrtab.insert(shstrtab.end(), shstrtab_name.begin(), shstrtab_name.end());
    shstrtab.push_back(0);

    const std::uint64_t shstrtab_off = out.size();
    out.insert(out.end(), shstrtab.begin(), shstrtab.end());
    const std::uint16_t shstrndx = static_cast<std::uint16_t>(built.size());
    built.push_back(BuiltSection{shstrtab_name_off, mie::elf::kShtStrtab, 0, shstrtab_off, shstrtab.size()});

    const std::uint64_t shoff = out.size();
    write_u64_le(out, 40, shoff);
    write_u16_le(out, 58, 64);
    write_u16_le(out, 60, static_cast<std::uint16_t>(built.size()));
    write_u16_le(out, 62, shstrndx);

    for (const BuiltSection& b : built) {
        append_u32_le(out, b.name_off);
        append_u32_le(out, b.type);
        append_u64_le(out, b.flags);
        append_u64_le(out, 0);
        append_u64_le(out, b.offset);
        append_u64_le(out, b.size);
        append_u32_le(out, 0);
        append_u32_le(out, 0);
        append_u64_le(out, 1);
        append_u64_le(out, 0);
    }
    return out;
}

mie::ScoringTable load_table(const char* path) {
    std::ifstream in(path, std::ios::binary);
    REQUIRE(in.good());
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    mie::ScoringTable table;
    std::string error;
    const bool ok = mie::load_scoring_table(text, table, error);
    INFO(error);
    REQUIRE(ok);
    return table;
}

mie::EngineOptions stage1_options_of(const mie::ScoringTable& table) {
    mie::EngineOptions opts;
    opts.never_clean_when_incomplete = table.switches.never_clean_when_incomplete;
    opts.d1_fixed_b64_executable = table.switches.d1_fixed_b64_executable;
    opts.d2_import_precision = table.switches.d2_import_precision;
    opts.d3_imports = table.switches.d3_imports;
    opts.d11_exact_api_positions = table.switches.d11_exact_api_positions;
    opts.d4_no_dll_zero_entry = table.switches.d4_no_dll_zero_entry;
    opts.d5_whole_file = table.switches.d5_whole_file;
    opts.d6_protected_eicar = table.switches.d6_protected_eicar;
    opts.d14_overlay = table.switches.d14_overlay;
    opts.d12_verified_certificate_only = table.switches.d12_verified_certificate_only;
    opts.elf_inspection = (table.profile != "parity");
    return opts;
}

}  // namespace

TEST_CASE("Engine scan pipeline inspects ELF binaries cleanly and flags suspicious indicators", "[elf][engine]") {
    const mie::ScoringTable table = load_table(MIE_STAGE1_TABLE_FILE);
    const auto rules = mie::rules::RuleSet::load(std::filesystem::path(MIE_STAGE1_RULES_DIR));
    REQUIRE(rules != nullptr);
    REQUIRE(rules->state() == mie::RulesState::On);

    const mie::Engine engine(table, *rules, R"({"malicious":{},"trusted":{}})", stage1_options_of(table));
    std::string why;
    REQUIRE(engine.usable(why));

    // 1. Clean synthetic ELF64 -> CLEAN (score 0, 0 findings).
    {
        const auto bytes = make_elf64(
            mie::elf::kTypeDyn,
            {PhdrSpec{mie::elf::kPtLoad, mie::elf::kPfR | mie::elf::kPfX, 0, 64},
             PhdrSpec{mie::elf::kPtGnuStack, mie::elf::kPfR | mie::elf::kPfW, 0, 0}},
            {SectionSpec{".text", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfExecInstr,
                         std::vector<std::uint8_t>(512, 0x90)}});
        mie::archive::Budget budget = engine.new_budget();
        const mie::ScanResult res = engine.scan_bytes(bytes, "clean_sample.elf", 0, budget);
        REQUIRE(res.state == mie::ScanState::Scanned);
        REQUIRE(res.score == 0);
        REQUIRE(res.verdict == "CLEAN");
        REQUIRE(res.findings.empty());
    }

#if defined(__linux__)
    // 2. Real system binary -> CLEAN with 0 false-positive findings.
    // Resolve canonical path because distros such as Ubuntu 26.04 symlink /usr/bin/env
    // (rust-coreutils), while mie::io::open_regular deliberately refuses symlinks.
    {
        std::filesystem::path real_elf;
        for (const char* candidate : {"/usr/bin/dash", "/usr/bin/sed", "/usr/bin/env"}) {
            std::error_code ec;
            const std::filesystem::path resolved = std::filesystem::canonical(candidate, ec);
            if (!ec && std::filesystem::symlink_status(resolved, ec).type() == std::filesystem::file_type::regular) {
                real_elf = resolved;
                break;
            }
        }
        if (!real_elf.empty()) {
            const mie::ScanResult res = engine.scan_file(real_elf);
            INFO("path=" << real_elf.string() << " reason=" << res.reason);
            REQUIRE(res.state == mie::ScanState::Scanned);
            REQUIRE(res.score == 0);
            REQUIRE(res.verdict == "CLEAN");
            REQUIRE(res.findings.empty());
        }
    }
#endif

    // 3. Synthetic suspicious ELF64 with executable stack, RWX segment, RWX section, and UPX1 high-entropy section.
    {
        std::vector<std::uint8_t> high_entropy_blob(512);
        for (std::size_t i = 0; i < high_entropy_blob.size(); ++i) {
            high_entropy_blob[i] = static_cast<std::uint8_t>(i & 0xFFu);
        }
        const auto bytes = make_elf64(
            mie::elf::kTypeExec,
            {PhdrSpec{mie::elf::kPtLoad, mie::elf::kPfR | mie::elf::kPfW | mie::elf::kPfX, 0, 64},
             PhdrSpec{mie::elf::kPtGnuStack, mie::elf::kPfR | mie::elf::kPfW | mie::elf::kPfX, 0, 0}},
            {SectionSpec{".rwx_stage", mie::elf::kShtProgbits,
                         mie::elf::kShfAlloc | mie::elf::kShfWrite | mie::elf::kShfExecInstr,
                         std::vector<std::uint8_t>(128, 0x90)},
             SectionSpec{"UPX1", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfExecInstr,
                         high_entropy_blob}});
        mie::archive::Budget budget = engine.new_budget();
        const mie::ScanResult res = engine.scan_bytes(bytes, "suspicious_packed.elf", 0, budget);
        REQUIRE(res.state == mie::ScanState::Scanned);
        REQUIRE(res.score == 45);
        REQUIRE(res.verdict == "SUSPICIOUS (MEDIUM)");
        const auto has_category = [&](std::string_view cat) {
            return std::any_of(res.findings.begin(), res.findings.end(),
                               [&](const mie::Finding& f) { return f.category == cat; });
        };
        REQUIRE(has_category("anomaly"));
        REQUIRE(has_category("wx_section"));
        REQUIRE(has_category("high_entropy"));
        REQUIRE(has_category("packer_detected"));
        REQUIRE_FALSE(has_category("critical_yara"));
    }

    // 4. Truncated/malformed ELF -> anomaly finding (score 10, SUSPICIOUS (LOW)).
    {
        const std::vector<std::uint8_t> broken{0x7Fu, 'E', 'L', 'F', mie::elf::kClass64, mie::elf::kDataLsb, 1};
        mie::archive::Budget budget = engine.new_budget();
        const mie::ScanResult res = engine.scan_bytes(broken, "broken.elf", 0, budget);
        REQUIRE(res.state == mie::ScanState::Scanned);
        REQUIRE(res.score == 10);
        REQUIRE(res.verdict == "SUSPICIOUS (LOW)");
        REQUIRE(res.findings.size() == 1);
        REQUIRE(res.findings[0].category == "anomaly");
    }

    // 5. Parity profile disables ELF inspection to preserve bit-for-bit reference parity.
    {
        const mie::ScoringTable parity_table = load_table(MIE_SCORING_TABLE_FILE);
        const mie::Engine parity_engine(parity_table, *rules, R"({"malicious":{},"trusted":{}})",
                                        stage1_options_of(parity_table));
        const auto bytes = make_elf64(
            mie::elf::kTypeExec,
            {PhdrSpec{mie::elf::kPtGnuStack, mie::elf::kPfR | mie::elf::kPfW | mie::elf::kPfX, 0, 0}},
            {SectionSpec{".text", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfExecInstr,
                         std::vector<std::uint8_t>(64, 0x90)}});
        mie::archive::Budget budget = parity_engine.new_budget();
        const mie::ScanResult res = parity_engine.scan_bytes(bytes, "exec_stack.elf", 0, budget);
        REQUIRE(res.state == mie::ScanState::Scanned);
        REQUIRE(res.score == 0);
        REQUIRE(res.verdict == "CLEAN");
    }
}
