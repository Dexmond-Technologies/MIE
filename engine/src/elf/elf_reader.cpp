// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
#include "mie/elf_reader.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

#include "mie/entropy.hpp"
#include "mie/internal_literal.hpp"

namespace mie::elf {

namespace {

constexpr std::uint64_t kEhdrSize32 = 52;
constexpr std::uint64_t kEhdrSize64 = 64;
constexpr std::uint64_t kPhdrSize32 = 32;
constexpr std::uint64_t kPhdrSize64 = 56;
constexpr std::uint64_t kShdrSize32 = 40;
constexpr std::uint64_t kShdrSize64 = 64;

bool checked_add(std::uint64_t a, std::uint64_t b, std::uint64_t& out) {
    if (a > std::numeric_limits<std::uint64_t>::max() - b) {
        return false;
    }
    out = a + b;
    return true;
}

bool checked_mul(std::uint64_t a, std::uint64_t b, std::uint64_t& out) {
    if (a != 0 && b > std::numeric_limits<std::uint64_t>::max() / a) {
        return false;
    }
    out = a * b;
    return true;
}

bool range_in_bounds(std::uint64_t offset, std::uint64_t size, std::uint64_t limit) {
    std::uint64_t end = 0;
    return checked_add(offset, size, end) && end <= limit;
}

struct ByteView {
    std::span<const std::uint8_t> data;
    bool little_endian = true;

    bool read_u8(std::uint64_t offset, std::uint8_t& out) const {
        if (offset >= data.size()) {
            return false;
        }
        out = data[static_cast<std::size_t>(offset)];
        return true;
    }

    bool read_u16(std::uint64_t offset, std::uint16_t& out) const {
        if (!range_in_bounds(offset, 2, data.size())) {
            return false;
        }
        const std::size_t i = static_cast<std::size_t>(offset);
        if (little_endian) {
            out = static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[i]) |
                                             (static_cast<std::uint16_t>(data[i + 1]) << 8u));
        } else {
            out = static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[i]) << 8u) |
                                             static_cast<std::uint16_t>(data[i + 1]));
        }
        return true;
    }

    bool read_u32(std::uint64_t offset, std::uint32_t& out) const {
        if (!range_in_bounds(offset, 4, data.size())) {
            return false;
        }
        const std::size_t i = static_cast<std::size_t>(offset);
        if (little_endian) {
            out = static_cast<std::uint32_t>(data[i]) |
                  (static_cast<std::uint32_t>(data[i + 1]) << 8u) |
                  (static_cast<std::uint32_t>(data[i + 2]) << 16u) |
                  (static_cast<std::uint32_t>(data[i + 3]) << 24u);
        } else {
            out = (static_cast<std::uint32_t>(data[i]) << 24u) |
                  (static_cast<std::uint32_t>(data[i + 1]) << 16u) |
                  (static_cast<std::uint32_t>(data[i + 2]) << 8u) |
                  static_cast<std::uint32_t>(data[i + 3]);
        }
        return true;
    }

    bool read_u64(std::uint64_t offset, std::uint64_t& out) const {
        if (!range_in_bounds(offset, 8, data.size())) {
            return false;
        }
        const std::size_t i = static_cast<std::size_t>(offset);
        if (little_endian) {
            out = static_cast<std::uint64_t>(data[i]) |
                  (static_cast<std::uint64_t>(data[i + 1]) << 8u) |
                  (static_cast<std::uint64_t>(data[i + 2]) << 16u) |
                  (static_cast<std::uint64_t>(data[i + 3]) << 24u) |
                  (static_cast<std::uint64_t>(data[i + 4]) << 32u) |
                  (static_cast<std::uint64_t>(data[i + 5]) << 40u) |
                  (static_cast<std::uint64_t>(data[i + 6]) << 48u) |
                  (static_cast<std::uint64_t>(data[i + 7]) << 56u);
        } else {
            out = (static_cast<std::uint64_t>(data[i]) << 56u) |
                  (static_cast<std::uint64_t>(data[i + 1]) << 48u) |
                  (static_cast<std::uint64_t>(data[i + 2]) << 40u) |
                  (static_cast<std::uint64_t>(data[i + 3]) << 32u) |
                  (static_cast<std::uint64_t>(data[i + 4]) << 24u) |
                  (static_cast<std::uint64_t>(data[i + 5]) << 16u) |
                  (static_cast<std::uint64_t>(data[i + 6]) << 8u) |
                  static_cast<std::uint64_t>(data[i + 7]);
        }
        return true;
    }

    bool read_word(std::uint64_t offset, bool is_64bit, std::uint64_t& out) const {
        if (is_64bit) {
            return read_u64(offset, out);
        }
        std::uint32_t v32 = 0;
        if (!read_u32(offset, v32)) {
            return false;
        }
        out = v32;
        return true;
    }
};

std::string sanitize_ascii_cstring(std::span<const std::uint8_t> slice, std::size_t max_len) {
    std::string out;
    const std::size_t limit = std::min(slice.size(), max_len);
    out.reserve(limit);
    for (std::size_t i = 0; i < limit; ++i) {
        const std::uint8_t c = slice[i];
        if (c == 0) {
            break;
        }
        if (c >= 0x20u && c <= 0x7Eu) {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string lower_ascii(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (char ch : text) {
        if (ch >= 'A' && ch <= 'Z') {
            out.push_back(static_cast<char>(ch - 'A' + 'a'));
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

// Stored via MIE_INTERNAL_STR so MIE's own binaries never embed plaintext packer tokens.
const std::array<std::string_view, 9>& elf_packer_section_names() {
    static const std::array<std::string_view, 9> kNames{
        MIE_INTERNAL_STR("upx0"),     MIE_INTERNAL_STR("upx1"),     MIE_INTERNAL_STR("upx2"),
        MIE_INTERNAL_STR(".upx"),     MIE_INTERNAL_STR("upx!"),     MIE_INTERNAL_STR(".upx0"),
        MIE_INTERNAL_STR(".upx1"),    MIE_INTERNAL_STR(".upx2"),    MIE_INTERNAL_STR(".packed"),
    };
    return kNames;
}

bool is_known_packer_section(std::string_view section_name) {
    if (section_name.empty()) {
        return false;
    }
    const std::string low = lower_ascii(section_name);
    for (const std::string_view known : elf_packer_section_names()) {
        if (low == known) {
            return true;
        }
    }
    const std::string_view upx_prefix = MIE_INTERNAL_STR("upx");
    const std::string_view dot_upx_prefix = MIE_INTERNAL_STR(".upx");
    if (low.rfind(upx_prefix, 0) == 0 || low.rfind(dot_upx_prefix, 0) == 0) {
        return true;
    }
    return false;
}

Image fail(std::string message) {
    Image img;
    img.parsed = false;
    img.error = std::move(message);
    return img;
}

}  // namespace

bool is_elf_magic(std::span<const std::uint8_t> data) {
    return data.size() >= 4 && data[0] == 0x7Fu && data[1] == 'E' && data[2] == 'L' && data[3] == 'F';
}

Image parse(std::span<const std::uint8_t> data) {
    if (!is_elf_magic(data)) {
        return fail("not an ELF file (missing 0x7fELF magic)");
    }
    if (data.size() < 16) {
        return fail("truncated ELF identification header");
    }

    const std::uint8_t elf_class = data[4];
    const std::uint8_t data_encoding = data[5];
    const std::uint8_t ident_version = data[6];

    if (elf_class != kClass32 && elf_class != kClass64) {
        return fail("unsupported ELF class");
    }
    if (data_encoding != kDataLsb && data_encoding != kDataMsb) {
        return fail("unsupported ELF endianness");
    }
    if (ident_version != kVersionCurrent) {
        return fail("unsupported ELF identification version");
    }

    const bool is_64bit = (elf_class == kClass64);
    const std::uint64_t min_ehdr = is_64bit ? kEhdrSize64 : kEhdrSize32;
    if (data.size() < min_ehdr) {
        return fail("truncated ELF header");
    }

    Image img;
    img.elf_class = elf_class;
    img.data_encoding = data_encoding;
    img.os_abi = data[7];
    img.abi_version = data[8];
    img.is_64bit = is_64bit;
    img.is_little_endian = (data_encoding == kDataLsb);

    const ByteView view{data, img.is_little_endian};

    bool ok = true;
    ok = ok && view.read_u16(16, img.type);
    ok = ok && view.read_u16(18, img.machine);
    ok = ok && view.read_u32(20, img.version);
    if (is_64bit) {
        ok = ok && view.read_u64(24, img.entry_point);
        ok = ok && view.read_u64(32, img.phoff);
        ok = ok && view.read_u64(40, img.shoff);
        ok = ok && view.read_u32(48, img.flags);
        ok = ok && view.read_u16(52, img.ehsize);
        ok = ok && view.read_u16(54, img.phentsize);
        ok = ok && view.read_u16(56, img.phnum);
        ok = ok && view.read_u16(58, img.shentsize);
        ok = ok && view.read_u16(60, img.shnum);
        ok = ok && view.read_u16(62, img.shstrndx);
    } else {
        ok = ok && view.read_word(24, false, img.entry_point);
        ok = ok && view.read_word(28, false, img.phoff);
        ok = ok && view.read_word(32, false, img.shoff);
        ok = ok && view.read_u32(36, img.flags);
        ok = ok && view.read_u16(40, img.ehsize);
        ok = ok && view.read_u16(42, img.phentsize);
        ok = ok && view.read_u16(44, img.phnum);
        ok = ok && view.read_u16(46, img.shentsize);
        ok = ok && view.read_u16(48, img.shnum);
        ok = ok && view.read_u16(50, img.shstrndx);
    }
    if (!ok) {
        return fail("truncated ELF header fields");
    }
    if (img.ehsize != 0 && img.ehsize < min_ehdr) {
        return fail("invalid ELF header size");
    }

    // ---- Program headers ------------------------------------------------------------
    if (img.phnum > 0) {
        const std::uint64_t min_phent = is_64bit ? kPhdrSize64 : kPhdrSize32;
        if (img.phnum > kMaxProgramHeaders) {
            return fail("program header count exceeds cap");
        }
        if (img.phentsize < min_phent) {
            return fail("invalid program header entry size");
        }
        if (img.phoff < min_ehdr) {
            return fail("invalid program header table offset");
        }
        std::uint64_t ph_table_bytes = 0;
        if (!checked_mul(img.phnum, img.phentsize, ph_table_bytes) ||
            !range_in_bounds(img.phoff, ph_table_bytes, data.size())) {
            return fail("program header table exceeds file bounds");
        }

        img.program_headers.reserve(img.phnum);
        for (std::uint16_t i = 0; i < img.phnum; ++i) {
            const std::uint64_t entry_off = img.phoff + static_cast<std::uint64_t>(i) * img.phentsize;
            ProgramHeader ph;
            bool ph_ok = true;
            if (is_64bit) {
                ph_ok = ph_ok && view.read_u32(entry_off + 0, ph.type);
                ph_ok = ph_ok && view.read_u32(entry_off + 4, ph.flags);
                ph_ok = ph_ok && view.read_u64(entry_off + 8, ph.offset);
                ph_ok = ph_ok && view.read_u64(entry_off + 16, ph.vaddr);
                ph_ok = ph_ok && view.read_u64(entry_off + 24, ph.paddr);
                ph_ok = ph_ok && view.read_u64(entry_off + 32, ph.filesz);
                ph_ok = ph_ok && view.read_u64(entry_off + 40, ph.memsz);
                ph_ok = ph_ok && view.read_u64(entry_off + 48, ph.align);
            } else {
                ph_ok = ph_ok && view.read_u32(entry_off + 0, ph.type);
                ph_ok = ph_ok && view.read_word(entry_off + 4, false, ph.offset);
                ph_ok = ph_ok && view.read_word(entry_off + 8, false, ph.vaddr);
                ph_ok = ph_ok && view.read_word(entry_off + 12, false, ph.paddr);
                ph_ok = ph_ok && view.read_word(entry_off + 16, false, ph.filesz);
                ph_ok = ph_ok && view.read_word(entry_off + 20, false, ph.memsz);
                ph_ok = ph_ok && view.read_u32(entry_off + 24, ph.flags);
                ph_ok = ph_ok && view.read_word(entry_off + 28, false, ph.align);
            }
            if (!ph_ok) {
                return fail("truncated program header entry");
            }
            ph.data_in_bounds = range_in_bounds(ph.offset, ph.filesz, data.size());

            if (ph.type == kPtInterp) {
                img.has_interp = true;
                if (ph.data_in_bounds && ph.filesz > 0) {
                    const std::size_t off = static_cast<std::size_t>(ph.offset);
                    const std::size_t len = static_cast<std::size_t>(
                        std::min<std::uint64_t>(ph.filesz, kMaxInterpLength));
                    img.interpreter = sanitize_ascii_cstring(data.subspan(off, len), kMaxInterpLength);
                }
            } else if (ph.type == kPtGnuStack) {
                img.has_gnu_stack = true;
                img.gnu_stack_flags = ph.flags;
                if ((ph.flags & kPfX) != 0) {
                    img.has_executable_stack = true;
                }
            } else if (ph.type == kPtGnuRelro) {
                img.has_gnu_relro = true;
            } else if (ph.type == kPtLoad) {
                if ((ph.flags & (kPfW | kPfX)) == (kPfW | kPfX)) {
                    img.has_rwx_segment = true;
                }
            }

            img.program_headers.push_back(std::move(ph));
        }
    }

    // ---- Section headers ------------------------------------------------------------
    if (img.shnum > 0) {
        const std::uint64_t min_shent = is_64bit ? kShdrSize64 : kShdrSize32;
        if (img.shnum > kMaxSectionHeaders) {
            return fail("section header count exceeds cap");
        }
        if (img.shentsize < min_shent) {
            return fail("invalid section header entry size");
        }
        if (img.shoff < min_ehdr) {
            return fail("invalid section header table offset");
        }
        std::uint64_t sh_table_bytes = 0;
        if (!checked_mul(img.shnum, img.shentsize, sh_table_bytes) ||
            !range_in_bounds(img.shoff, sh_table_bytes, data.size())) {
            return fail("section header table exceeds file bounds");
        }

        img.sections.reserve(img.shnum);
        for (std::uint16_t i = 0; i < img.shnum; ++i) {
            const std::uint64_t entry_off = img.shoff + static_cast<std::uint64_t>(i) * img.shentsize;
            SectionHeader sh;
            bool sh_ok = true;
            if (is_64bit) {
                sh_ok = sh_ok && view.read_u32(entry_off + 0, sh.name_offset);
                sh_ok = sh_ok && view.read_u32(entry_off + 4, sh.type);
                sh_ok = sh_ok && view.read_u64(entry_off + 8, sh.flags);
                sh_ok = sh_ok && view.read_u64(entry_off + 16, sh.addr);
                sh_ok = sh_ok && view.read_u64(entry_off + 24, sh.offset);
                sh_ok = sh_ok && view.read_u64(entry_off + 32, sh.size);
                sh_ok = sh_ok && view.read_u32(entry_off + 40, sh.link);
                sh_ok = sh_ok && view.read_u32(entry_off + 44, sh.info);
                sh_ok = sh_ok && view.read_u64(entry_off + 48, sh.addralign);
                sh_ok = sh_ok && view.read_u64(entry_off + 56, sh.entsize);
            } else {
                sh_ok = sh_ok && view.read_u32(entry_off + 0, sh.name_offset);
                sh_ok = sh_ok && view.read_u32(entry_off + 4, sh.type);
                sh_ok = sh_ok && view.read_word(entry_off + 8, false, sh.flags);
                sh_ok = sh_ok && view.read_word(entry_off + 12, false, sh.addr);
                sh_ok = sh_ok && view.read_word(entry_off + 16, false, sh.offset);
                sh_ok = sh_ok && view.read_word(entry_off + 20, false, sh.size);
                sh_ok = sh_ok && view.read_u32(entry_off + 24, sh.link);
                sh_ok = sh_ok && view.read_u32(entry_off + 28, sh.info);
                sh_ok = sh_ok && view.read_word(entry_off + 32, false, sh.addralign);
                sh_ok = sh_ok && view.read_word(entry_off + 36, false, sh.entsize);
            }
            if (!sh_ok) {
                return fail("truncated section header entry");
            }

            sh.is_writable = (sh.flags & kShfWrite) != 0;
            sh.is_alloc = (sh.flags & kShfAlloc) != 0;
            sh.is_executable = (sh.flags & kShfExecInstr) != 0;
            sh.is_rwx = sh.is_writable && sh.is_executable;

            if (sh.type == kShtNobits || sh.size == 0) {
                sh.data_in_bounds = true;
            } else {
                sh.data_in_bounds = range_in_bounds(sh.offset, sh.size, data.size());
                if (!sh.data_in_bounds) {
                    img.has_out_of_bounds_sections = true;
                }
            }

            img.sections.push_back(std::move(sh));
        }

        // Resolve section names from .shstrtab if valid and in bounds.
        // Never accept SHT_NULL or SHT_NOBITS as a string table, and re-verify range bounds
        // before forming a subspan (r-01 F-6).
        std::span<const std::uint8_t> shstrtab;
        if (img.shstrndx > 0 && img.shstrndx < img.sections.size()) {
            const SectionHeader& str_sec = img.sections[img.shstrndx];
            if (str_sec.type != kShtNobits && str_sec.type != kShtNull &&
                str_sec.data_in_bounds && str_sec.size > 0 &&
                range_in_bounds(str_sec.offset, str_sec.size, data.size())) {
                shstrtab = data.subspan(static_cast<std::size_t>(str_sec.offset),
                                        static_cast<std::size_t>(str_sec.size));
            }
        }

        for (std::size_t idx = 0; idx < img.sections.size(); ++idx) {
            SectionHeader& sh = img.sections[idx];
            if (!shstrtab.empty() && sh.name_offset < shstrtab.size()) {
                sh.name = sanitize_ascii_cstring(shstrtab.subspan(sh.name_offset), kMaxSectionNameLength);
            }

            const std::string display_name =
                sh.name.empty() ? ("<section#" + std::to_string(idx) + ">") : sh.name;

            if (sh.name == ".text") {
                img.has_text_section = true;
            }
            if (sh.is_rwx) {
                img.has_rwx_section = true;
                img.rwx_sections.push_back(display_name);
            }
            if (is_known_packer_section(sh.name)) {
                sh.is_packer_section = true;
                img.has_packer_section = true;
                img.packer_sections.push_back(display_name);
            }

            // Bounded Shannon entropy computation over in-bounds non-NOBITS sections.
            if (sh.type != kShtNull && sh.type != kShtNobits && sh.data_in_bounds && sh.size > 0) {
                const std::size_t sample_len = static_cast<std::size_t>(
                    std::min<std::uint64_t>(sh.size, kMaxSectionEntropyBytes));
                const std::span<const std::uint8_t> sec_bytes =
                    data.subspan(static_cast<std::size_t>(sh.offset), sample_len);
                sh.entropy = mie::round4(mie::shannon_entropy(sec_bytes));
                if (sh.size >= kMinEntropySectionBytes && sh.entropy > kHighEntropyThreshold) {
                    sh.is_high_entropy = true;
                    img.has_high_entropy_section = true;
                    img.high_entropy_sections.push_back(display_name);
                }
            }
        }
    }

    img.parsed = true;
    return img;
}

Analysis analyze(const Image& image, const std::vector<std::string>& packer_rules) {
    Analysis out;
    out.parsed = image.parsed;
    out.error = image.error;

    if (!image.parsed) {
        out.findings.push_back(FindingSpec{
            "anomaly",
            "File has an ELF signature but does not parse as ELF (" + image.error + ")",
            "",
        });
        return out;
    }

    const auto join_names = [](const std::vector<std::string>& names) {
        std::string joined;
        for (std::size_t i = 0; i < names.size(); ++i) {
            if (i != 0) {
                joined += ", ";
            }
            joined += names[i];
        }
        return joined;
    };

    const auto contains_name = [](const std::vector<std::string>& list, const std::string& target) {
        return std::find(list.begin(), list.end(), target) != list.end();
    };

    std::vector<std::string> packer_evidence = image.packer_sections;
    for (const std::string& rule : packer_rules) {
        if (!contains_name(packer_evidence, rule)) {
            packer_evidence.push_back(rule);
        }
    }
    const bool packer_confirmed = !packer_evidence.empty();
    const auto packing_family = [](bool in_packer) {
        return in_packer ? std::string("packing") : std::string();
    };

    // High-entropy sections: sections belonging to a confirmed packer share the capped
    // 'packing' family; standalone high-entropy sections score in the 'entropy' family.
    for (const std::string& sec_name : image.high_entropy_sections) {
        const bool in_packer = packer_confirmed && contains_name(image.packer_sections, sec_name);
        out.findings.push_back(FindingSpec{
            "high_entropy",
            "ELF section " + sec_name + " has very high entropy (packed/encrypted?)",
            packing_family(in_packer),
        });
    }

    // RWX sections (SHF_WRITE | SHF_EXECINSTR): partitioned by packer ownership just like PE.
    if (image.has_rwx_section) {
        for (const bool in_packer : {true, false}) {
            std::vector<std::string> names;
            for (const std::string& sec_name : image.rwx_sections) {
                const bool owned_by_packer = packer_confirmed && contains_name(image.packer_sections, sec_name);
                if (owned_by_packer == in_packer) {
                    names.push_back(sec_name);
                }
            }
            if (!names.empty()) {
                out.findings.push_back(FindingSpec{
                    "wx_section",
                    "ELF writable and executable section(s): " + join_names(names),
                    packing_family(in_packer),
                });
            }
        }
    }

    // RWX PT_LOAD segment (PF_W | PF_X).
    if (image.has_rwx_segment) {
        out.findings.push_back(FindingSpec{
            "wx_section",
            "ELF writable and executable PT_LOAD segment (PF_W | PF_X)",
            packing_family(packer_confirmed),
        });
    }

    // Executable stack (PT_GNU_STACK with PF_X).
    if (image.has_executable_stack) {
        out.findings.push_back(FindingSpec{
            "anomaly",
            "ELF executable stack (PT_GNU_STACK with PF_X)",
            "",
        });
    }

    // Section headers pointing outside file bounds.
    if (image.has_out_of_bounds_sections) {
        out.findings.push_back(FindingSpec{
            "anomaly",
            "ELF section header(s) extend past end of file",
            "",
        });
    }

    // Packer sections or packer YARA rules.
    if (!packer_evidence.empty()) {
        out.findings.push_back(FindingSpec{
            "packer_detected",
            "ELF packer detected: " + join_names(packer_evidence),
            "",
        });
    }

    return out;
}

const char* type_name(std::uint16_t e_type) {
    switch (e_type) {
        case kTypeNone: return "ET_NONE";
        case kTypeRel: return "ET_REL";
        case kTypeExec: return "ET_EXEC";
        case kTypeDyn: return "ET_DYN";
        case kTypeCore: return "ET_CORE";
        default: return "ET_UNKNOWN";
    }
}

const char* machine_name(std::uint16_t e_machine) {
    switch (e_machine) {
        case kMachineNone: return "EM_NONE";
        case kMachine386: return "EM_386";
        case kMachineArm: return "EM_ARM";
        case kMachineX86_64: return "EM_X86_64";
        case kMachineAarch64: return "EM_AARCH64";
        case kMachineRiscv: return "EM_RISCV";
        default: return "EM_UNKNOWN";
    }
}

}  // namespace mie::elf
