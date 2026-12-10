// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
//
// Unit tests for mie::elf bounded static ELF64/ELF32 header and section inspection.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "mie/elf_reader.hpp"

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

void write_u16_be(std::vector<std::uint8_t>& buf, std::size_t off, std::uint16_t v) {
    buf[off + 0] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
    buf[off + 1] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u32_be(std::vector<std::uint8_t>& buf, std::size_t off, std::uint32_t v) {
    buf[off + 0] = static_cast<std::uint8_t>((v >> 24u) & 0xFFu);
    buf[off + 1] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
    buf[off + 2] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
    buf[off + 3] = static_cast<std::uint8_t>(v & 0xFFu);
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
    bool override_offset = false;
    std::uint64_t custom_offset = 0;
    std::uint64_t custom_size = 0;
};

// Builds a well-formed ELF64 little-endian binary from the given program headers and sections.
std::vector<std::uint8_t> build_elf64(std::uint16_t e_type,
                                      std::uint16_t e_machine,
                                      const std::vector<PhdrSpec>& phdrs,
                                      const std::vector<SectionSpec>& user_sections,
                                      std::string_view interp_text = {}) {
    std::vector<std::uint8_t> out(64, 0);
    out[0] = 0x7Fu;
    out[1] = 'E';
    out[2] = 'L';
    out[3] = 'F';
    out[4] = mie::elf::kClass64;
    out[5] = mie::elf::kDataLsb;
    out[6] = mie::elf::kVersionCurrent;
    out[7] = 0;  // SYSV

    write_u16_le(out, 16, e_type);
    write_u16_le(out, 18, e_machine);
    write_u32_le(out, 20, 1);         // e_version
    write_u64_le(out, 24, 0x401000);  // e_entry
    write_u16_le(out, 52, 64);        // e_ehsize

    std::vector<PhdrSpec> final_phdrs = phdrs;
    if (!interp_text.empty()) {
        const std::uint64_t interp_off = out.size();
        for (char c : interp_text) {
            out.push_back(static_cast<std::uint8_t>(c));
        }
        out.push_back(0);
        final_phdrs.push_back(PhdrSpec{
            mie::elf::kPtInterp,
            mie::elf::kPfR,
            interp_off,
            static_cast<std::uint64_t>(interp_text.size() + 1),
        });
    }

    if (!final_phdrs.empty()) {
        const std::uint64_t phoff = out.size();
        write_u64_le(out, 32, phoff);
        write_u16_le(out, 54, 56);
        write_u16_le(out, 56, static_cast<std::uint16_t>(final_phdrs.size()));
        for (const PhdrSpec& ph : final_phdrs) {
            append_u32_le(out, ph.type);
            append_u32_le(out, ph.flags);
            append_u64_le(out, ph.offset);
            append_u64_le(out, 0x400000);  // p_vaddr
            append_u64_le(out, 0x400000);  // p_paddr
            append_u64_le(out, ph.filesz);
            append_u64_le(out, ph.filesz);
            append_u64_le(out, 0x1000);    // p_align
        }
    }

    // Build .shstrtab + section payloads.
    struct BuiltSection {
        std::uint32_t name_off = 0;
        std::uint32_t type = 0;
        std::uint64_t flags = 0;
        std::uint64_t offset = 0;
        std::uint64_t size = 0;
    };

    std::vector<BuiltSection> built;
    built.push_back(BuiltSection{0, mie::elf::kShtNull, 0, 0, 0});  // Section 0: SHT_NULL

    std::vector<std::uint8_t> shstrtab;
    shstrtab.push_back(0);  // empty name at offset 0

    for (const SectionSpec& s : user_sections) {
        const std::uint32_t name_off = static_cast<std::uint32_t>(shstrtab.size());
        for (char c : s.name) {
            shstrtab.push_back(static_cast<std::uint8_t>(c));
        }
        shstrtab.push_back(0);

        std::uint64_t off = out.size();
        std::uint64_t sz = s.payload.size();
        if (s.override_offset) {
            off = s.custom_offset;
            sz = s.custom_size;
        } else {
            out.insert(out.end(), s.payload.begin(), s.payload.end());
        }
        built.push_back(BuiltSection{name_off, s.type, s.flags, off, sz});
    }

    const std::uint32_t shstrtab_name_off = static_cast<std::uint32_t>(shstrtab.size());
    const std::string_view shstrtab_name = ".shstrtab";
    for (char c : shstrtab_name) {
        shstrtab.push_back(static_cast<std::uint8_t>(c));
    }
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
        append_u64_le(out, 0);  // sh_addr
        append_u64_le(out, b.offset);
        append_u64_le(out, b.size);
        append_u32_le(out, 0);  // sh_link
        append_u32_le(out, 0);  // sh_info
        append_u64_le(out, 1);  // sh_addralign
        append_u64_le(out, 0);  // sh_entsize
    }

    return out;
}

}  // namespace

TEST_CASE("ELF64 valid binary with PT_INTERP, non-exec PT_GNU_STACK, and .text", "[elf]") {
    const std::vector<PhdrSpec> phdrs{
        PhdrSpec{mie::elf::kPtLoad, mie::elf::kPfR | mie::elf::kPfX, 0, 64},
        PhdrSpec{mie::elf::kPtGnuStack, mie::elf::kPfR | mie::elf::kPfW, 0, 0},
    };
    const std::vector<SectionSpec> sections{
        SectionSpec{".text", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfExecInstr,
                    std::vector<std::uint8_t>(512, 0x90), false, 0, 0},
        SectionSpec{".data", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfWrite,
                    std::vector<std::uint8_t>(256, 0x00), false, 0, 0},
    };
    const auto bytes = build_elf64(mie::elf::kTypeDyn, mie::elf::kMachineX86_64, phdrs, sections,
                                   "/lib64/ld-linux-x86-64.so.2");

    REQUIRE(mie::elf::is_elf_magic(bytes));
    const mie::elf::Image img = mie::elf::parse(bytes);
    INFO(img.error);
    REQUIRE(img.parsed);
    REQUIRE(img.is_64bit);
    REQUIRE(img.is_little_endian);
    REQUIRE(img.elf_class == mie::elf::kClass64);
    REQUIRE(img.data_encoding == mie::elf::kDataLsb);
    REQUIRE(img.type == mie::elf::kTypeDyn);
    REQUIRE(std::string_view(mie::elf::type_name(img.type)) == "ET_DYN");
    REQUIRE(img.machine == mie::elf::kMachineX86_64);
    REQUIRE(std::string_view(mie::elf::machine_name(img.machine)) == "EM_X86_64");
    REQUIRE(img.entry_point == 0x401000u);
    REQUIRE(img.program_headers.size() == 3);
    REQUIRE(img.has_interp);
    REQUIRE(img.interpreter == "/lib64/ld-linux-x86-64.so.2");
    REQUIRE(img.has_gnu_stack);
    REQUIRE_FALSE(img.has_executable_stack);
    REQUIRE_FALSE(img.has_gnu_relro);
    REQUIRE_FALSE(img.has_rwx_segment);
    REQUIRE(img.has_text_section);
    REQUIRE_FALSE(img.has_rwx_section);
    REQUIRE_FALSE(img.has_high_entropy_section);
    REQUIRE_FALSE(img.has_packer_section);
    REQUIRE_FALSE(img.has_out_of_bounds_sections);
}

TEST_CASE("ELF64 executable stack PT_GNU_STACK PF_X indicator is detected", "[elf]") {
    const std::vector<PhdrSpec> phdrs{
        PhdrSpec{mie::elf::kPtGnuStack, mie::elf::kPfR | mie::elf::kPfW | mie::elf::kPfX, 0, 0},
    };
    const std::vector<SectionSpec> sections{
        SectionSpec{".text", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfExecInstr,
                    std::vector<std::uint8_t>(64, 0xC3), false, 0, 0},
    };
    const auto bytes = build_elf64(mie::elf::kTypeExec, mie::elf::kMachineX86_64, phdrs, sections);

    const mie::elf::Image img = mie::elf::parse(bytes);
    INFO(img.error);
    REQUIRE(img.parsed);
    REQUIRE(img.type == mie::elf::kTypeExec);
    REQUIRE(img.has_gnu_stack);
    REQUIRE(img.has_executable_stack);
    REQUIRE((img.gnu_stack_flags & mie::elf::kPfX) != 0);
}

TEST_CASE("ELF64 RWX section (W^X violation), high-entropy, and UPX packer section are detected", "[elf]") {
    std::vector<std::uint8_t> high_entropy_blob(512);
    for (std::size_t i = 0; i < high_entropy_blob.size(); ++i) {
        high_entropy_blob[i] = static_cast<std::uint8_t>(i & 0xFFu);
    }

    const std::vector<PhdrSpec> phdrs{
        PhdrSpec{mie::elf::kPtLoad, mie::elf::kPfR | mie::elf::kPfW | mie::elf::kPfX, 0, 64},
    };
    const std::vector<SectionSpec> sections{
        SectionSpec{".rwx_stage", mie::elf::kShtProgbits,
                    mie::elf::kShfAlloc | mie::elf::kShfWrite | mie::elf::kShfExecInstr,
                    std::vector<std::uint8_t>(128, 0x90), false, 0, 0},
        SectionSpec{"UPX1", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfExecInstr,
                    high_entropy_blob, false, 0, 0},
    };
    const auto bytes = build_elf64(mie::elf::kTypeExec, mie::elf::kMachineAarch64, phdrs, sections);

    const mie::elf::Image img = mie::elf::parse(bytes);
    INFO(img.error);
    REQUIRE(img.parsed);
    REQUIRE(img.has_rwx_segment);
    REQUIRE(img.has_rwx_section);
    REQUIRE(img.rwx_sections.size() == 1);
    REQUIRE(img.rwx_sections[0] == ".rwx_stage");
    REQUIRE(img.has_high_entropy_section);
    REQUIRE(img.high_entropy_sections.size() == 1);
    REQUIRE(img.high_entropy_sections[0] == "UPX1");
    REQUIRE(img.has_packer_section);
    REQUIRE(img.packer_sections.size() == 1);
    REQUIRE(img.packer_sections[0] == "UPX1");
}

TEST_CASE("ELF32 big-endian header parses cleanly", "[elf]") {
    std::vector<std::uint8_t> buf(52, 0);
    buf[0] = 0x7Fu;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = mie::elf::kClass32;
    buf[5] = mie::elf::kDataMsb;
    buf[6] = mie::elf::kVersionCurrent;
    write_u16_be(buf, 16, mie::elf::kTypeRel);
    write_u16_be(buf, 18, mie::elf::kMachineArm);
    write_u32_be(buf, 20, 1);
    write_u32_be(buf, 24, 0x08048000u);
    write_u16_be(buf, 40, 52);

    const mie::elf::Image img = mie::elf::parse(buf);
    INFO(img.error);
    REQUIRE(img.parsed);
    REQUIRE_FALSE(img.is_64bit);
    REQUIRE_FALSE(img.is_little_endian);
    REQUIRE(img.type == mie::elf::kTypeRel);
    REQUIRE(img.machine == mie::elf::kMachineArm);
    REQUIRE(img.entry_point == 0x08048000u);
}

TEST_CASE("Truncated ELF headers are rejected without UB", "[elf]") {
    const std::vector<std::uint8_t> empty;
    REQUIRE_FALSE(mie::elf::is_elf_magic(empty));
    REQUIRE_FALSE(mie::elf::parse(empty).parsed);

    const std::vector<std::uint8_t> magic_only{0x7Fu, 'E', 'L', 'F'};
    REQUIRE(mie::elf::is_elf_magic(magic_only));
    REQUIRE_FALSE(mie::elf::parse(magic_only).parsed);

    // 63 bytes: one byte short of ELF64 header.
    std::vector<std::uint8_t> short64(63, 0);
    short64[0] = 0x7Fu;
    short64[1] = 'E';
    short64[2] = 'L';
    short64[3] = 'F';
    short64[4] = mie::elf::kClass64;
    short64[5] = mie::elf::kDataLsb;
    short64[6] = mie::elf::kVersionCurrent;
    REQUIRE_FALSE(mie::elf::parse(short64).parsed);

    // 51 bytes: one byte short of ELF32 header.
    std::vector<std::uint8_t> short32(51, 0);
    short32[0] = 0x7Fu;
    short32[1] = 'E';
    short32[2] = 'L';
    short32[3] = 'F';
    short32[4] = mie::elf::kClass32;
    short32[5] = mie::elf::kDataLsb;
    short32[6] = mie::elf::kVersionCurrent;
    REQUIRE_FALSE(mie::elf::parse(short32).parsed);
}

TEST_CASE("Invalid section table offsets and overflow inputs are rejected safely", "[elf]") {
    auto valid = build_elf64(mie::elf::kTypeDyn, mie::elf::kMachineX86_64, {}, {});

    // 1. e_shoff past EOF.
    {
        auto bad = valid;
        write_u64_le(bad, 40, bad.size() + 1024);
        const auto img = mie::elf::parse(bad);
        REQUIRE_FALSE(img.parsed);
        REQUIRE_FALSE(img.error.empty());
    }

    // 2. e_shoff near UINT64_MAX causing addition overflow.
    {
        auto bad = valid;
        write_u64_le(bad, 40, std::numeric_limits<std::uint64_t>::max() - 16);
        const auto img = mie::elf::parse(bad);
        REQUIRE_FALSE(img.parsed);
    }

    // 3. e_shnum exceeding kMaxSectionHeaders cap.
    {
        auto bad = valid;
        write_u16_le(bad, 60, static_cast<std::uint16_t>(mie::elf::kMaxSectionHeaders + 1));
        const auto img = mie::elf::parse(bad);
        REQUIRE_FALSE(img.parsed);
    }

    // 4. e_shoff == 0 while e_shnum > 0 (overlapping ELF header).
    {
        auto bad = valid;
        write_u64_le(bad, 40, 0);
        const auto img = mie::elf::parse(bad);
        REQUIRE_FALSE(img.parsed);
    }

    // 5. Individual section with sh_offset + sh_size past EOF is flagged without reading OOB.
    {
        const std::vector<SectionSpec> sections{
            SectionSpec{".corrupt", mie::elf::kShtProgbits, mie::elf::kShfAlloc, {}, true, 0xFFFF0000ull, 4096},
        };
        const auto bytes = build_elf64(mie::elf::kTypeDyn, mie::elf::kMachineX86_64, {}, sections);
        const auto img = mie::elf::parse(bytes);
        INFO(img.error);
        REQUIRE(img.parsed);
        REQUIRE(img.has_out_of_bounds_sections);
    }
}

TEST_CASE("Non-ELF inputs (PE, ZIP, scripts) are rejected cleanly", "[elf]") {
    const std::vector<std::uint8_t> pe_hdr{'M', 'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00};
    REQUIRE_FALSE(mie::elf::is_elf_magic(pe_hdr));
    const auto pe_res = mie::elf::parse(pe_hdr);
    REQUIRE_FALSE(pe_res.parsed);

    const std::vector<std::uint8_t> zip_hdr{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00};
    REQUIRE_FALSE(mie::elf::is_elf_magic(zip_hdr));
    REQUIRE_FALSE(mie::elf::parse(zip_hdr).parsed);

    const std::string_view script = "#!/bin/sh\necho hello\n";
    const std::vector<std::uint8_t> script_bytes(script.begin(), script.end());
    REQUIRE_FALSE(mie::elf::is_elf_magic(script_bytes));
    REQUIRE_FALSE(mie::elf::parse(script_bytes).parsed);
}

TEST_CASE("ELF heuristic analysis emits zero findings on clean ELF and transparent indicators on suspicious ELF",
          "[elf]") {
    // 1. Clean synthetic ELF64 -> zero findings.
    {
        const std::vector<PhdrSpec> phdrs{
            PhdrSpec{mie::elf::kPtLoad, mie::elf::kPfR | mie::elf::kPfX, 0, 64},
            PhdrSpec{mie::elf::kPtGnuStack, mie::elf::kPfR | mie::elf::kPfW, 0, 0},
        };
        const std::vector<SectionSpec> sections{
            SectionSpec{".text", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfExecInstr,
                        std::vector<std::uint8_t>(512, 0x90), false, 0, 0},
        };
        const auto bytes = build_elf64(mie::elf::kTypeDyn, mie::elf::kMachineX86_64, phdrs, sections,
                                       "/lib64/ld-linux-x86-64.so.2");
        const mie::elf::Image img = mie::elf::parse(bytes);
        REQUIRE(img.parsed);
        const mie::elf::Analysis analysis = mie::elf::analyze(img);
        REQUIRE(analysis.parsed);
        REQUIRE(analysis.findings.empty());
    }

#if defined(__linux__)
    // 2. Real system ELF binary (/usr/bin/env) -> parses cleanly with zero findings.
    {
        std::ifstream in("/usr/bin/env", std::ios::binary);
        if (in.good()) {
            const std::vector<std::uint8_t> env_bytes((std::istreambuf_iterator<char>(in)), {});
            REQUIRE(mie::elf::is_elf_magic(env_bytes));
            const mie::elf::Image img = mie::elf::parse(env_bytes);
            INFO(img.error);
            REQUIRE(img.parsed);
            const mie::elf::Analysis analysis = mie::elf::analyze(img);
            REQUIRE(analysis.parsed);
            REQUIRE(analysis.findings.empty());
        }
    }
#endif

    // 3. Synthetic suspicious ELF64: executable stack + RWX segment + RWX section + UPX1 high-entropy packer.
    {
        std::vector<std::uint8_t> high_entropy_blob(512);
        for (std::size_t i = 0; i < high_entropy_blob.size(); ++i) {
            high_entropy_blob[i] = static_cast<std::uint8_t>(i & 0xFFu);
        }
        const std::vector<PhdrSpec> phdrs{
            PhdrSpec{mie::elf::kPtLoad, mie::elf::kPfR | mie::elf::kPfW | mie::elf::kPfX, 0, 64},
            PhdrSpec{mie::elf::kPtGnuStack, mie::elf::kPfR | mie::elf::kPfW | mie::elf::kPfX, 0, 0},
        };
        const std::vector<SectionSpec> sections{
            SectionSpec{".rwx_stage", mie::elf::kShtProgbits,
                        mie::elf::kShfAlloc | mie::elf::kShfWrite | mie::elf::kShfExecInstr,
                        std::vector<std::uint8_t>(128, 0x90), false, 0, 0},
            SectionSpec{"UPX1", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfExecInstr,
                        high_entropy_blob, false, 0, 0},
        };
        const auto bytes = build_elf64(mie::elf::kTypeExec, mie::elf::kMachineX86_64, phdrs, sections);
        const mie::elf::Image img = mie::elf::parse(bytes);
        REQUIRE(img.parsed);

        const mie::elf::Analysis analysis = mie::elf::analyze(img);
        REQUIRE(analysis.parsed);
        const auto has_category = [&](std::string_view cat) {
            return std::any_of(analysis.findings.begin(), analysis.findings.end(),
                               [&](const mie::elf::FindingSpec& f) { return f.category == cat; });
        };
        REQUIRE(has_category("anomaly"));
        REQUIRE(has_category("wx_section"));
        REQUIRE(has_category("high_entropy"));
        REQUIRE(has_category("packer_detected"));
        // Heuristic ELF findings never emit critical_yara or reputation_malicious.
        REQUIRE_FALSE(has_category("critical_yara"));
        REQUIRE_FALSE(has_category("reputation_malicious"));
    }

    // 4. Malformed ELF (valid magic, truncated body) -> single anomaly finding.
    {
        const std::vector<std::uint8_t> broken{0x7Fu, 'E', 'L', 'F', mie::elf::kClass64, mie::elf::kDataLsb, 1};
        const mie::elf::Image img = mie::elf::parse(broken);
        REQUIRE_FALSE(img.parsed);
        const mie::elf::Analysis analysis = mie::elf::analyze(img);
        REQUIRE_FALSE(analysis.parsed);
        REQUIRE(analysis.findings.size() == 1);
        REQUIRE(analysis.findings[0].category == "anomaly");
    }
}

TEST_CASE("ELF64 and ELF32 PT_GNU_RELRO extraction", "[elf]") {
    // 1. ELF64 with PT_GNU_RELRO present -> has_gnu_relro == true, zero findings.
    {
        const std::vector<PhdrSpec> phdrs{
            PhdrSpec{mie::elf::kPtLoad, mie::elf::kPfR | mie::elf::kPfX, 0, 64},
            PhdrSpec{mie::elf::kPtGnuStack, mie::elf::kPfR | mie::elf::kPfW, 0, 0},
            PhdrSpec{mie::elf::kPtGnuRelro, mie::elf::kPfR, 0, 0},
        };
        const std::vector<SectionSpec> sections{
            SectionSpec{".text", mie::elf::kShtProgbits, mie::elf::kShfAlloc | mie::elf::kShfExecInstr,
                        std::vector<std::uint8_t>(128, 0x90), false, 0, 0},
        };
        const auto bytes = build_elf64(mie::elf::kTypeDyn, mie::elf::kMachineX86_64, phdrs, sections);
        const mie::elf::Image img = mie::elf::parse(bytes);
        INFO(img.error);
        REQUIRE(img.parsed);
        REQUIRE(img.has_gnu_relro);
        REQUIRE(mie::elf::analyze(img).findings.empty());
    }

    // 2. ELF32 little-endian with 1 PT_GNU_RELRO program header -> has_gnu_relro == true.
    {
        std::vector<std::uint8_t> buf(52 + 32, 0);
        buf[0] = 0x7Fu;
        buf[1] = 'E';
        buf[2] = 'L';
        buf[3] = 'F';
        buf[4] = mie::elf::kClass32;
        buf[5] = mie::elf::kDataLsb;
        buf[6] = mie::elf::kVersionCurrent;
        write_u16_le(buf, 16, mie::elf::kTypeDyn);
        write_u16_le(buf, 18, mie::elf::kMachine386);
        write_u32_le(buf, 20, 1);
        write_u32_le(buf, 28, 52);  // e_phoff
        write_u16_le(buf, 40, 52);  // e_ehsize
        write_u16_le(buf, 42, 32);  // e_phentsize
        write_u16_le(buf, 44, 1);   // e_phnum
        // Elf32_Phdr at offset 52: p_type = PT_GNU_RELRO, p_flags = PF_R
        write_u32_le(buf, 52 + 0, mie::elf::kPtGnuRelro);
        write_u32_le(buf, 52 + 24, mie::elf::kPfR);

        const mie::elf::Image img = mie::elf::parse(buf);
        INFO(img.error);
        REQUIRE(img.parsed);
        REQUIRE_FALSE(img.is_64bit);
        REQUIRE(img.has_gnu_relro);
        REQUIRE(mie::elf::analyze(img).findings.empty());
    }
}

TEST_CASE("elf_reader rejects SHT_NULL out-of-bounds shstrtab without OOB read (r-01 F-6)", "[elf]") {
    // 1. Exact r-01 F-6 reproducer: 64-byte ELF64 header + 2 section headers where section 1
    //    has sh_type == SHT_NULL, sh_offset == 0xFFFFFFF0, sh_size == 16, and e_shstrndx == 1.
    //    Previously line 403 marked kShtNull data_in_bounds=true without bounds check, and
    //    line 419 formed data.subspan(0xFFFFFFF0, 16) -> OOB read / UB.
    {
        std::vector<std::uint8_t> buf(64 + 2 * 64, 0);
        buf[0] = 0x7Fu;
        buf[1] = 'E';
        buf[2] = 'L';
        buf[3] = 'F';
        buf[4] = mie::elf::kClass64;
        buf[5] = mie::elf::kDataLsb;
        buf[6] = mie::elf::kVersionCurrent;
        write_u16_le(buf, 16, mie::elf::kTypeDyn);
        write_u16_le(buf, 18, mie::elf::kMachineX86_64);
        write_u32_le(buf, 20, 1);
        write_u64_le(buf, 40, 64);  // e_shoff
        write_u16_le(buf, 52, 64);  // e_ehsize
        write_u16_le(buf, 58, 64);  // e_shentsize
        write_u16_le(buf, 60, 2);   // e_shnum
        write_u16_le(buf, 62, 1);   // e_shstrndx = 1

        // Section 1 at offset 64 + 64 = 128: sh_name=0, sh_type=SHT_NULL(0), sh_offset=0xFFFFFFF0, sh_size=16
        const std::size_t sh1 = 64 + 64;
        write_u32_le(buf, sh1 + 0, 0);              // sh_name
        write_u32_le(buf, sh1 + 4, mie::elf::kShtNull);
        write_u64_le(buf, sh1 + 24, 0xFFFFFFF0ull); // sh_offset (out of bounds)
        write_u64_le(buf, sh1 + 32, 16ull);         // sh_size > 0

        const mie::elf::Image img = mie::elf::parse(buf);
        INFO(img.error);
        REQUIRE(img.parsed);
        REQUIRE(img.sections.size() == 2);
        REQUIRE_FALSE(img.sections[1].data_in_bounds);
        REQUIRE(img.has_out_of_bounds_sections);
        REQUIRE(img.sections[1].name.empty());
        const mie::elf::Analysis analysis = mie::elf::analyze(img);
        REQUIRE(analysis.parsed);
    }

    // 2. ELF32 equivalent: SHT_NULL section 1 with out-of-bounds offset and size > 0 as e_shstrndx.
    {
        std::vector<std::uint8_t> buf(52 + 2 * 40, 0);
        buf[0] = 0x7Fu;
        buf[1] = 'E';
        buf[2] = 'L';
        buf[3] = 'F';
        buf[4] = mie::elf::kClass32;
        buf[5] = mie::elf::kDataLsb;
        buf[6] = mie::elf::kVersionCurrent;
        write_u16_le(buf, 16, mie::elf::kTypeExec);
        write_u16_le(buf, 18, mie::elf::kMachine386);
        write_u32_le(buf, 20, 1);
        write_u32_le(buf, 32, 52);  // e_shoff
        write_u16_le(buf, 40, 52);  // e_ehsize
        write_u16_le(buf, 46, 40);  // e_shentsize
        write_u16_le(buf, 48, 2);   // e_shnum
        write_u16_le(buf, 50, 1);   // e_shstrndx = 1

        const std::size_t sh1 = 52 + 40;
        write_u32_le(buf, sh1 + 4, mie::elf::kShtNull);
        write_u32_le(buf, sh1 + 16, 0xFFFF0000u);   // sh_offset (out of bounds)
        write_u32_le(buf, sh1 + 20, 32u);           // sh_size > 0

        const mie::elf::Image img = mie::elf::parse(buf);
        INFO(img.error);
        REQUIRE(img.parsed);
        REQUIRE(img.sections.size() == 2);
        REQUIRE_FALSE(img.sections[1].data_in_bounds);
        REQUIRE(img.has_out_of_bounds_sections);
        REQUIRE(img.sections[1].name.empty());
    }

    // 3. Even when an SHT_NULL section happens to have an in-bounds offset/size, it must never
    //    be treated as a valid string table for section names.
    {
        std::vector<std::uint8_t> buf(64 + 2 * 64 + 16, 0);
        buf[0] = 0x7Fu;
        buf[1] = 'E';
        buf[2] = 'L';
        buf[3] = 'F';
        buf[4] = mie::elf::kClass64;
        buf[5] = mie::elf::kDataLsb;
        buf[6] = mie::elf::kVersionCurrent;
        write_u16_le(buf, 16, mie::elf::kTypeDyn);
        write_u16_le(buf, 18, mie::elf::kMachineX86_64);
        write_u32_le(buf, 20, 1);
        write_u64_le(buf, 40, 64);
        write_u16_le(buf, 52, 64);
        write_u16_le(buf, 58, 64);
        write_u16_le(buf, 60, 2);
        write_u16_le(buf, 62, 1);

        const std::size_t str_off = 64 + 2 * 64;
        const char fake[] = ".UPX0";
        for (std::size_t i = 0; i < sizeof(fake); ++i) buf[str_off + i] = static_cast<std::uint8_t>(fake[i]);

        const std::size_t sh1 = 64 + 64;
        write_u32_le(buf, sh1 + 0, 0);
        write_u32_le(buf, sh1 + 4, mie::elf::kShtNull);
        write_u64_le(buf, sh1 + 24, str_off);
        write_u64_le(buf, sh1 + 32, 16ull);

        const mie::elf::Image img = mie::elf::parse(buf);
        REQUIRE(img.parsed);
        REQUIRE(img.sections[1].name.empty());
        REQUIRE_FALSE(img.has_packer_section);
    }
}
