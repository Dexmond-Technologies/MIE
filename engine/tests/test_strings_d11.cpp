// D-11 (design F-13; the fix branch's _api_names_outside_spans, FA-1 + R-6): a suspicious-API
// string match whose exact position is an import-name span is dropped, also inside a longer ASCII
// run. The parity profile drops only a run that is exactly a span.
#include <cstdint>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "mie/strings.hpp"

namespace {

std::vector<std::uint8_t> bytes_of(const std::string& s) { return {s.begin(), s.end()}; }

mie::strings::ScanOptions parity() { return {}; }

mie::strings::ScanOptions stage1() {
    mie::strings::ScanOptions o;
    o.exact_api_positions = true;
    return o;
}

}  // namespace

TEST_CASE("D-11: the matches, as the reference's pattern finds them", "[strings]") {
    const std::string text = "xVirtualAllocvirtualallocREFLECTIVELOADERy";
    const auto found = mie::strings::suspicious_api_matches({text.data(), text.size()});
    REQUIRE(found == std::vector<mie::strings::Span>{{1, 13}, {13, 25}, {25, 41}});
}

TEST_CASE("D-11: an API name at an import-name span inside a longer run is dropped in stage 1 only", "[strings]") {
    const std::string text = std::string("\x01\x02", 2) + "abc VirtualAlloc def" + std::string("\x00", 1);
    const std::uint64_t at = text.find("VirtualAlloc");
    const std::vector<mie::strings::Span> spans{{at, at + 12}};
    const auto data = bytes_of(text);
    REQUIRE(mie::strings::scan(data, spans, parity()).suspicious_api);   // the run is not exactly the span
    REQUIRE_FALSE(mie::strings::scan(data, spans, stage1()).suspicious_api);
}

TEST_CASE("D-11: another API name in the same run still counts", "[strings]") {
    const std::string text = "abc VirtualAlloc ReflectiveLoader def";
    const std::uint64_t at = text.find("VirtualAlloc");
    const std::vector<mie::strings::Span> spans{{at, at + 12}};
    REQUIRE(mie::strings::scan(bytes_of(text), spans, stage1()).suspicious_api);
}

TEST_CASE("D-11: a run that is exactly a span, and no spans at all, behave as in parity", "[strings]") {
    const std::string name = "VirtualAlloc";
    const std::string text = std::string("\x00", 1) + name + std::string("\x00", 1);
    const std::vector<mie::strings::Span> exact{{1, 13}};
    REQUIRE_FALSE(mie::strings::scan(bytes_of(text), exact, parity()).suspicious_api);
    REQUIRE_FALSE(mie::strings::scan(bytes_of(text), exact, stage1()).suspicious_api);
    const std::string plain = "abc VirtualAlloc def";
    REQUIRE(mie::strings::scan(bytes_of(plain), {}, parity()).suspicious_api);
    REQUIRE(mie::strings::scan(bytes_of(plain), {}, stage1()).suspicious_api);
}
