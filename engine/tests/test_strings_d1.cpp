// D-1 (design F-1, R-1): the base64 marker of an executable header. The reference looks for the
// typo prefix "TVqQAAMAAAA4A"; the stage 1 profile looks for the three real prefixes followed by at
// least 24 base64 characters. Both matchers, and the switch in strings::scan.
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "mie/strings.hpp"

namespace {

std::span<const char> text_of(const std::string& s) { return {s.data(), s.size()}; }

std::vector<std::uint8_t> bytes_of(const std::string& s) { return {s.begin(), s.end()}; }

const std::string kTwentyFour = "ABCDEFGHIJKLMNOPQRSTUVWX";  // 24 base64 characters

}  // namespace

TEST_CASE("D-1: each real prefix followed by 24 base64 characters matches; 23 do not", "[strings]") {
    for (const std::string prefix : {"TVqQAAMAAAAEAAAA", "TVpQAAIAA", "TVoAAAAAA"}) {
        INFO(prefix);
        REQUIRE(mie::strings::has_b64_executable_fixed(text_of("x " + prefix + kTwentyFour + " y")));
        REQUIRE_FALSE(mie::strings::has_b64_executable_fixed(text_of("x " + prefix + kTwentyFour.substr(0, 23) + " y")));
        REQUIRE_FALSE(mie::strings::has_b64_executable_fixed(text_of(prefix + kTwentyFour.substr(0, 23))));
    }
}

TEST_CASE("D-1: the reference's typo prefix matches only the reference's matcher", "[strings]") {
    const std::string typo = "TVqQAAMAAAA4A" + kTwentyFour;
    REQUIRE(mie::strings::has_b64_executable(text_of(typo)));
    REQUIRE_FALSE(mie::strings::has_b64_executable_fixed(text_of(typo)));
    const std::string real = "TVqQAAMAAAAEAAAA" + kTwentyFour;
    REQUIRE_FALSE(mie::strings::has_b64_executable(text_of(real)));  // the reference misses it (R-1)
    REQUIRE(mie::strings::has_b64_executable_fixed(text_of(real)));
}

TEST_CASE("D-1: strings::scan uses the matcher the profile chooses", "[strings]") {
    const auto typo = bytes_of("data TVqQAAMAAAA4A" + kTwentyFour + " end");
    const auto real = bytes_of("data TVpQAAIAA" + kTwentyFour + " end");
    mie::strings::ScanOptions parity;
    mie::strings::ScanOptions stage1;
    stage1.fixed_b64_executable = true;
    REQUIRE(mie::strings::scan(typo, {}, parity).b64_executable);
    REQUIRE_FALSE(mie::strings::scan(typo, {}, stage1).b64_executable);
    REQUIRE_FALSE(mie::strings::scan(real, {}, parity).b64_executable);
    REQUIRE(mie::strings::scan(real, {}, stage1).b64_executable);
}
