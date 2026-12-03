#include "mie/strings.hpp"

#include <algorithm>
#include <array>
#include <string_view>

#include "mie/internal_literal.hpp"

namespace mie::strings {

namespace {

bool printable(std::uint8_t c) { return c >= 0x20 && c <= 0x7E; }

char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

// \w for ASCII text: letters, digits, underscore.
bool word(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

bool base64_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
}

// True if `text` continues with `needle` at `at`, ignoring ASCII case. `needle` is lower-case.
bool at_nocase(std::span<const char> text, std::size_t at, std::string_view needle) {
    if (at > text.size() || text.size() - at < needle.size()) {
        return false;
    }
    for (std::size_t i = 0; i < needle.size(); ++i) {
        if (lower(text[at + i]) != needle[i]) {
            return false;
        }
    }
    return true;
}

bool contains_nocase(std::span<const char> text, std::string_view needle) {
    if (needle.empty() || text.size() < needle.size()) {
        return false;
    }
    for (std::size_t i = 0; i + needle.size() <= text.size(); ++i) {
        if (at_nocase(text, i, needle)) {
            return true;
        }
    }
    return false;
}

// The -enc ... -EncodedCommand token of the reference:
//   (?<![\w-])--?enc(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?(?![\w-])
// One or two dashes not preceded by a word character or a dash; "enc" followed by any
// prefix of "odedcommand"; then not a word character and not a dash. Only the longest
// matching prefix can satisfy the last condition (a shorter one is followed by a letter).
// D-5 (F-2, the fix branch's utils.py at 79561d1):
//   (?:(?<![\w-])--?|(?<=\s)/)enc(?:o(?:d(...)?)?)?(?![\w/-])
// adds "/enc..." after white space, and '/' ends no token.
bool enc_token_at(std::span<const char> text, std::size_t after_dashes, bool slash_enc) {
    const std::string_view rest = MIE_INTERNAL_STR("odedcommand");
    if (!at_nocase(text, after_dashes, MIE_INTERNAL_STR("enc"))) {
        return false;
    }
    std::size_t pos = after_dashes + 3;
    std::size_t k = 0;
    while (k < rest.size() && pos < text.size() && lower(text[pos]) == rest[k]) {
        ++pos;
        ++k;
    }
    return pos == text.size() || !(word(text[pos]) || text[pos] == '-' || (slash_enc && text[pos] == '/'));
}

bool white(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }

bool has_enc_token(std::span<const char> text, bool slash_enc) {
    for (std::size_t s = 0; s < text.size(); ++s) {
        if (slash_enc && text[s] == '/' && s > 0 && white(text[s - 1]) && enc_token_at(text, s + 1, true)) {
            return true;
        }
        if (text[s] != '-') {
            continue;
        }
        if (s > 0 && (word(text[s - 1]) || text[s - 1] == '-')) {
            continue;
        }
        // "--?": two dashes first, then one.
        if (s + 1 < text.size() && text[s + 1] == '-' && enc_token_at(text, s + 2, slash_enc)) {
            return true;
        }
        if (enc_token_at(text, s + 1, slash_enc)) {
            return true;
        }
    }
    return false;
}

}  // namespace

bool has_powershell(std::span<const char> text, bool slash_enc) {
    return contains_nocase(text, MIE_INTERNAL_STR("powershell")) ||
           contains_nocase(text, MIE_INTERNAL_STR("pwsh")) || has_enc_token(text, slash_enc);
}

bool has_suspicious_api(std::span<const char> text) {
    return contains_nocase(text, MIE_INTERNAL_STR("virtualalloc")) ||
           contains_nocase(text, MIE_INTERNAL_STR("createremotethread")) ||
           contains_nocase(text, MIE_INTERNAL_STR("writeprocessmemory")) ||
           contains_nocase(text, MIE_INTERNAL_STR("ldrloaddll")) ||
           contains_nocase(text, MIE_INTERNAL_STR("reflectiveloader"));
}

std::vector<Span> suspicious_api_matches(std::span<const char> text) {
    // (VirtualAlloc|CreateRemoteThread|WriteProcessMemory|LdrLoadDll|ReflectiveLoader), ignoring
    // case. No name is a prefix of another, so the first that fits at a position is the match.
    const std::array<std::string_view, 5> names{
        MIE_INTERNAL_STR("virtualalloc"), MIE_INTERNAL_STR("createremotethread"),
        MIE_INTERNAL_STR("writeprocessmemory"), MIE_INTERNAL_STR("ldrloaddll"),
        MIE_INTERNAL_STR("reflectiveloader")};
    std::vector<Span> out;
    std::size_t at = 0;
    while (at < text.size()) {
        std::size_t length = 0;
        for (const std::string_view name : names) {
            if (at_nocase(text, at, name)) {
                length = name.size();
                break;
            }
        }
        if (length == 0) {
            ++at;
            continue;
        }
        out.emplace_back(at, at + length);
        at += length;
    }
    return out;
}

bool has_b64_executable(std::span<const char> text) {
    // TVqQAAMAAAA4A[A-Za-z0-9+/=]+ : case-sensitive, at least one base64 character after it.
    const std::string_view marker = MIE_INTERNAL_STR("TVqQAAMAAAA4A");
    if (text.size() <= marker.size()) {
        return false;
    }
    for (std::size_t i = 0; i + marker.size() < text.size(); ++i) {
        if (std::equal(marker.begin(), marker.end(), text.begin() + static_cast<std::ptrdiff_t>(i)) &&
            base64_char(text[i + marker.size()])) {
            return true;
        }
    }
    return false;
}

bool has_obfuscated_script(std::span<const char> text) {
    // (\[char\[\]\]|Invoke-Expression|iex\s*\(|FromBase64String|Bypass\s+-noprofile), ignoring case.
    // Inside a run the only white-space character is the space.
    if (contains_nocase(text, MIE_INTERNAL_STR("[char[]]")) ||
        contains_nocase(text, MIE_INTERNAL_STR("invoke-expression")) ||
        contains_nocase(text, MIE_INTERNAL_STR("frombase64string"))) {
        return true;
    }
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (at_nocase(text, i, MIE_INTERNAL_STR("iex"))) {
            std::size_t pos = i + 3;
            while (pos < text.size() && text[pos] == ' ') {
                ++pos;
            }
            if (pos < text.size() && text[pos] == '(') {
                return true;
            }
        }
        if (at_nocase(text, i, MIE_INTERNAL_STR("bypass"))) {
            std::size_t pos = i + 6;
            std::size_t spaces = 0;
            while (pos < text.size() && text[pos] == ' ') {
                ++pos;
                ++spaces;
            }
            if (spaces > 0 && at_nocase(text, pos, MIE_INTERNAL_STR("-noprofile"))) {
                return true;
            }
        }
    }
    return false;
}

bool has_b64_executable_fixed(std::span<const char> text) {
    // D-1 (F-1): TVqQAAMAAAAEAAAA, TVpQAAIAA or TVoAAAAAA (the base64 of the real "MZ" header forms),
    // case-sensitive, followed by at least 24 base64 characters. The reference's typo prefix
    // "TVqQAAMAAAA4A" no longer counts on its own.
    const std::array<std::string_view, 3> prefixes{MIE_INTERNAL_STR("TVqQAAMAAAAEAAAA"),
                                                   MIE_INTERNAL_STR("TVpQAAIAA"),
                                                   MIE_INTERNAL_STR("TVoAAAAAA")};
    constexpr std::size_t kFollowing = 24;
    for (const std::string_view prefix : prefixes) {
        if (text.size() < prefix.size() + kFollowing) continue;
        for (std::size_t i = 0; i + prefix.size() + kFollowing <= text.size(); ++i) {
            if (!std::equal(prefix.begin(), prefix.end(), text.begin() + static_cast<std::ptrdiff_t>(i))) continue;
            std::size_t run = 0;
            while (run < kFollowing && base64_char(text[i + prefix.size() + run])) ++run;
            if (run == kFollowing) return true;
        }
    }
    return false;
}

Indicators scan(std::span<const std::uint8_t> data, const std::vector<Span>& skip_api_spans, const ScanOptions& options) {
    Indicators found;
    std::vector<Span> skip(skip_api_spans);
    std::sort(skip.begin(), skip.end());

    const auto apply = [&](std::span<const char> text, bool counts_for_api) {
        ++found.string_count;
        if (!found.powershell && has_powershell(text, options.slash_enc)) found.powershell = true;
        if (!found.b64_executable &&
            (options.fixed_b64_executable ? has_b64_executable_fixed(text) : has_b64_executable(text))) {
            found.b64_executable = true;
        }
        if (!found.obfuscated_script && has_obfuscated_script(text)) found.obfuscated_script = true;
        if (counts_for_api && !found.suspicious_api && has_suspicious_api(text)) found.suspicious_api = true;
    };

    // ASCII runs: maximal runs of printable bytes, at least kMinRunLength long.
    const std::size_t size = data.size();
    std::size_t i = 0;
    while (i < size) {
        if (!printable(data[i])) {
            ++i;
            continue;
        }
        std::size_t end = i;
        while (end < size && printable(data[end])) {
            ++end;
        }
        if (end - i >= kMinRunLength) {
            const bool skipped = std::binary_search(skip.begin(), skip.end(), Span{i, end});
            const std::span<const char> run(reinterpret_cast<const char*>(data.data()) + i, end - i);
            if (options.exact_api_positions && !skipped && !skip.empty()) {
                // D-11: the other indicators as always; suspicious_api only from matches whose
                // exact position is not an import-name span.
                apply(run, false);
                if (!found.suspicious_api) {
                    for (const Span& match : suspicious_api_matches(run)) {
                        if (!std::binary_search(skip.begin(), skip.end(), Span{i + match.first, i + match.second})) {
                            found.suspicious_api = true;
                            break;
                        }
                    }
                }
            } else {
                apply(run, !skipped);
            }
        }
        i = end;
    }

    // UTF-16LE runs, as the reference's (?:[ -~]\x00){5,} finds them: from the left, at any
    // byte offset, as many (printable byte, zero byte) pairs as possible; a match of at least
    // kMinRunLength pairs is taken and the search goes on after it, otherwise one byte further.
    std::vector<char> text;
    i = 0;
    while (i + 1 < size) {
        std::size_t pairs = 0;
        while (i + 2 * pairs + 1 < size && printable(data[i + 2 * pairs]) && data[i + 2 * pairs + 1] == 0) {
            ++pairs;
        }
        if (pairs >= kMinRunLength) {
            text.resize(pairs);
            for (std::size_t p = 0; p < pairs; ++p) {
                text[p] = static_cast<char>(data[i + 2 * p]);
            }
            apply(std::span<const char>(text.data(), text.size()), true);
            i += 2 * pairs;
        } else {
            ++i;
        }
    }
    return found;
}

}  // namespace mie::strings
