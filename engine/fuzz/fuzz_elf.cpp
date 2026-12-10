// libFuzzer target: the ELF static inspector must never crash, hang, or read out of bounds
// on any byte sequence, and what it reports must satisfy all structural bounds invariants (r-01 F-5).
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>

#include "mie/elf_reader.hpp"

#define REQUIRE(condition) require_at((condition), __LINE__)

namespace {

void require_at(bool condition, int line) {
    if (!condition) {
        std::fprintf(stderr, "fuzz_elf: the rule at line %d of fuzz_elf.cpp does not hold\n", line);
        std::abort();
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace mie::elf;
    const std::span<const std::uint8_t> buf(data, size);
    const Image image = parse(buf);
    if (!image.parsed) {
        REQUIRE(!image.error.empty());
        REQUIRE(image.program_headers.empty() && image.sections.empty());
        const Analysis failed = analyze(image);
        REQUIRE(!failed.parsed);
        return 0;
    }

    REQUIRE(image.error.empty());
    REQUIRE(image.program_headers.size() <= kMaxProgramHeaders);
    REQUIRE(image.sections.size() <= kMaxSectionHeaders);
    REQUIRE(image.interpreter.size() <= kMaxInterpLength);
    REQUIRE(image.has_interp || image.interpreter.empty());
    REQUIRE(!image.has_executable_stack || image.has_gnu_stack);

    for (const SectionHeader& sh : image.sections) {
        REQUIRE(sh.name.size() <= kMaxSectionNameLength);
        if (sh.type != kShtNobits && sh.size > 0 && sh.data_in_bounds) {
            REQUIRE(sh.offset <= size && sh.size <= size - sh.offset);
        }
    }

    const Analysis analysis = analyze(image);
    REQUIRE(analysis.parsed);
    REQUIRE(analysis.error.empty());
    for (const FindingSpec& f : analysis.findings) {
        REQUIRE(!f.category.empty());
        REQUIRE(!f.description.empty());
    }
    return 0;
}
