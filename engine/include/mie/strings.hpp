// String runs and the four scored string indicators, written to agree with the Python
// reference (dexmond_mie/utils.py, StringExtractor, and core.py, _api_names_outside_spans).
//
// The reference finds printable ASCII runs and UTF-16LE runs of at least five characters
// and applies regular expressions to each run. Only four of its patterns feed the score:
// powershell, suspicious_api, b64_executable and obfuscated_script. They are implemented
// here as explicit matchers, not through a regular-expression library: the patterns are
// fixed, the matchers run in linear time on hostile input, and CI compares them with the
// reference's own regular expressions on generated cases (tests/strings_parity.py).
//
// The reference's other patterns (addresses, URLs, e-mail, base64 runs) are report-only
// and are not part of this module.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace mie::strings {

inline constexpr std::size_t kMinRunLength = 5;

struct Indicators {
    bool powershell = false;         // "powershell", "pwsh", or an -enc ... -EncodedCommand token
    bool suspicious_api = false;     // one of five API names, outside the given import-name spans
    bool b64_executable = false;     // the reference's base64 marker of an executable header
    bool obfuscated_script = false;  // one of five script-obfuscation markers
    std::size_t string_count = 0;    // ASCII runs plus UTF-16 runs (the reference's string_count)
    bool operator==(const Indicators&) const = default;
};

// A half-open range of file offsets [first, second).
using Span = std::pair<std::uint64_t, std::uint64_t>;

// Scans `data`. `skip_api_spans`: ASCII runs whose offsets are exactly one of these spans do
// not count for suspicious_api (the name entries of imports the import analysis has already
// scored); UTF-16 runs always count. The vector need not be sorted.
// The profile's choices for the indicators (design 7b; the parity profile: all false).
struct ScanOptions {
    // D-1 (design F-1, R-1): the base64 marker of an executable is one of the three real header
    // prefixes followed by at least 24 base64 characters, instead of the reference's typo.
    bool fixed_b64_executable = false;
    // D-11 (design F-13, the fix branch's FA-1 + R-6): inside an ASCII run that is not itself an
    // import-name span, each suspicious-API MATCH whose exact position is such a span is dropped
    // (the reference drops only a run that is exactly a span).
    bool exact_api_positions = false;
    // D-5 (F-2): the powershell token also as "/enc..." after white space, and no token ends in '/'.
    bool slash_enc = false;
};

Indicators scan(std::span<const std::uint8_t> data, const std::vector<Span>& skip_api_spans = {},
                const ScanOptions& options = ScanOptions{});

// The matchers on one run of text, exposed for tests.
bool has_powershell(std::span<const char> text, bool slash_enc = false);
bool has_suspicious_api(std::span<const char> text);
// D-11: the suspicious-API matches of `text` as Python's finditer gives them for the reference's
// pattern (leftmost, case-insensitive, non-overlapping), as (offset, offset + length) in `text`.
std::vector<Span> suspicious_api_matches(std::span<const char> text);
bool has_b64_executable(std::span<const char> text);
bool has_b64_executable_fixed(std::span<const char> text);  // D-1
bool has_obfuscated_script(std::span<const char> text);

}  // namespace mie::strings
