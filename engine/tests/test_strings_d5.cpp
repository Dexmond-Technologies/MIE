// D-5 (design F-2; the fix branch's utils.py at 79561d1): the powershell token
//   (?:(?<![\w-])--?|(?<=\s)/)enc(?:o(?:d(...)?)?)?(?![\w/-])
// "/enc" after white space counts; a token followed by '/' does not.
#include <span>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "mie/strings.hpp"

namespace {

bool ps(const std::string& text, bool stage1) { return mie::strings::has_powershell({text.data(), text.size()}, stage1); }

}  // namespace

TEST_CASE("D-5 F-2: /enc after white space counts in stage 1 only", "[strings]") {
    REQUIRE_FALSE(ps("cmd /enc SQBFAFgA", false));
    REQUIRE(ps("cmd /enc SQBFAFgA", true));
    REQUIRE(ps("cmd /EncodedCommand SQBFAFgA", true));
    REQUIRE_FALSE(ps("path/enc file", true));     // no white space before the slash
    REQUIRE_FALSE(ps("cmd /encrypt x", true));    // "encr..." is not a prefix of encodedcommand
}

TEST_CASE("D-5 F-2: a token followed by '/' no longer counts in stage 1", "[strings]") {
    REQUIRE(ps("run -enc/x", false));
    REQUIRE_FALSE(ps("run -enc/x", true));
    REQUIRE(ps("run -enc x", true));              // the ordinary token still counts
    REQUIRE(ps("run --EncodedCommand x", true));
}
