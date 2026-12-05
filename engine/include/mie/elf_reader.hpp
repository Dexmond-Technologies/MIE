// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
//
// Bounded static header and section inspector for Linux ELF (ELF32 and ELF64) binaries.
// Every read goes through bounds-checked offset helpers widened to 64 bits with overflow
// checks and strict entry caps; malformed, truncated, or non-ELF inputs return
// parsed == false with an explicit reason and never invoke undefined behavior.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace mie::elf {

// Hard caps to prevent unbounded work or allocation on adversarial inputs.
inline constexpr std::uint32_t kMaxProgramHeaders = 1024;
inline constexpr std::uint32_t kMaxSectionHeaders = 2048;
inline constexpr std::size_t kMaxSectionNameLength = 256;
inline constexpr std::size_t kMaxInterpLength = 512;
inline constexpr std::uint64_t kMaxSectionEntropyBytes = 32ull * 1024 * 1024;
inline constexpr std::uint64_t kMinEntropySectionBytes = 256;
inline constexpr double kHighEntropyThreshold = 7.2;

// ELF identification constants (platform-independent, no <elf.h> macro leakage).
inline constexpr std::uint8_t kClass32 = 1;
inline constexpr std::uint8_t kClass64 = 2;

inline constexpr std::uint8_t kDataLsb = 1;  // Little-endian
inline constexpr std::uint8_t kDataMsb = 2;  // Big-endian

inline constexpr std::uint8_t kVersionCurrent = 1;

// e_type values.
inline constexpr std::uint16_t kTypeNone = 0;
inline constexpr std::uint16_t kTypeRel = 1;
inline constexpr std::uint16_t kTypeExec = 2;
inline constexpr std::uint16_t kTypeDyn = 3;
inline constexpr std::uint16_t kTypeCore = 4;

// Common e_machine values.
inline constexpr std::uint16_t kMachineNone = 0;
inline constexpr std::uint16_t kMachine386 = 3;
inline constexpr std::uint16_t kMachineArm = 40;
inline constexpr std::uint16_t kMachineX86_64 = 62;
inline constexpr std::uint16_t kMachineAarch64 = 183;
inline constexpr std::uint16_t kMachineRiscv = 243;

// Program header p_type values.
inline constexpr std::uint32_t kPtNull = 0;
inline constexpr std::uint32_t kPtLoad = 1;
inline constexpr std::uint32_t kPtDynamic = 2;
inline constexpr std::uint32_t kPtInterp = 3;
inline constexpr std::uint32_t kPtNote = 4;
inline constexpr std::uint32_t kPtPhdr = 6;
inline constexpr std::uint32_t kPtGnuStack = 0x6474e551u;
inline constexpr std::uint32_t kPtGnuRelro = 0x6474e552u;

// Program header p_flags bits.
inline constexpr std::uint32_t kPfX = 0x1u;
inline constexpr std::uint32_t kPfW = 0x2u;
inline constexpr std::uint32_t kPfR = 0x4u;

// Section header sh_type values.
inline constexpr std::uint32_t kShtNull = 0;
inline constexpr std::uint32_t kShtProgbits = 1;
inline constexpr std::uint32_t kShtSymtab = 2;
inline constexpr std::uint32_t kShtStrtab = 3;
inline constexpr std::uint32_t kShtNobits = 8;

// Section header sh_flags bits.
inline constexpr std::uint64_t kShfWrite = 0x1ull;
inline constexpr std::uint64_t kShfAlloc = 0x2ull;
inline constexpr std::uint64_t kShfExecInstr = 0x4ull;

struct ProgramHeader {
    std::uint32_t type = 0;
    std::uint32_t flags = 0;
    std::uint64_t offset = 0;
    std::uint64_t vaddr = 0;
    std::uint64_t paddr = 0;
    std::uint64_t filesz = 0;
    std::uint64_t memsz = 0;
    std::uint64_t align = 0;
    bool data_in_bounds = true;
};

struct SectionHeader {
    std::uint32_t name_offset = 0;
    std::string name;
    std::uint32_t type = 0;
    std::uint64_t flags = 0;
    std::uint64_t addr = 0;
    std::uint64_t offset = 0;
    std::uint64_t size = 0;
    std::uint32_t link = 0;
    std::uint32_t info = 0;
    std::uint64_t addralign = 0;
    std::uint64_t entsize = 0;

    bool data_in_bounds = true;
    bool is_writable = false;
    bool is_alloc = false;
    bool is_executable = false;
    bool is_rwx = false;  // W^X indicator: SHF_WRITE | SHF_EXECINSTR
    double entropy = 0.0;
    bool is_high_entropy = false;
    bool is_packer_section = false;
};

struct Image {
    bool parsed = false;
    std::string error;  // Populated when parsed == false

    std::uint8_t elf_class = 0;      // kClass32 or kClass64
    std::uint8_t data_encoding = 0;  // kDataLsb or kDataMsb
    std::uint8_t os_abi = 0;
    std::uint8_t abi_version = 0;
    bool is_64bit = false;
    bool is_little_endian = true;

    std::uint16_t type = 0;
    std::uint16_t machine = 0;
    std::uint32_t version = 0;
    std::uint64_t entry_point = 0;
    std::uint64_t phoff = 0;
    std::uint64_t shoff = 0;
    std::uint32_t flags = 0;
    std::uint16_t ehsize = 0;
    std::uint16_t phentsize = 0;
    std::uint16_t phnum = 0;
    std::uint16_t shentsize = 0;
    std::uint16_t shnum = 0;
    std::uint16_t shstrndx = 0;

    std::vector<ProgramHeader> program_headers;
    std::vector<SectionHeader> sections;

    // Static structural and security indicators.
    bool has_interp = false;
    std::string interpreter;

    bool has_gnu_stack = false;
    std::uint32_t gnu_stack_flags = 0;
    bool has_executable_stack = false;  // PT_GNU_STACK with PF_X

    bool has_gnu_relro = false;  // PT_GNU_RELRO present

    bool has_rwx_segment = false;  // PT_LOAD with PF_W | PF_X

    bool has_text_section = false;
    bool has_rwx_section = false;  // Any section with SHF_WRITE | SHF_EXECINSTR
    std::vector<std::string> rwx_sections;

    bool has_high_entropy_section = false;
    std::vector<std::string> high_entropy_sections;

    bool has_packer_section = false;
    std::vector<std::string> packer_sections;

    bool has_out_of_bounds_sections = false;
};

struct FindingSpec {
    std::string category;     // Scoring table category (e.g., "wx_section", "high_entropy", "packer_detected", "anomaly")
    std::string description;  // Human-readable indicator explanation
    std::string family;       // Optional family override (empty = category's default family)
};

struct Analysis {
    bool parsed = false;
    std::string error;
    std::vector<FindingSpec> findings;
};

// Fast prefix check for the 4-byte ELF magic (\x7fELF).
bool is_elf_magic(std::span<const std::uint8_t> data);

// Parses ELF32 or ELF64 bytes with strict bounds checking. Never throws.
Image parse(std::span<const std::uint8_t> data);

// Translates a parsed (or failed) ELF image plus any matched packer YARA rule names
// into structured heuristic findings using the scoring table's categories and families.
// Clean ELF binaries emit zero findings.
Analysis analyze(const Image& image, const std::vector<std::string>& packer_rules = {});

// Human-readable ELF type / machine labels.
const char* type_name(std::uint16_t e_type);
const char* machine_name(std::uint16_t e_machine);

}  // namespace mie::elf
