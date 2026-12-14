// libFuzzer target: MIE's rules engine scanning untrusted bytes, with the release's pinned rule files and
// a libyara instrumented like this target (engine/tools/build_libyara.sh fuzz: ASan, UBSan, libFuzzer
// coverage, YARA's asserts live). Reviewer's ruling 5 and its conditions, 2026-12-14.
//
// Once, at start: the shipped rule folder (engine/data/rules-stage1) is read with collect_rule_sources and
// compiled with RuleSet::load_sources, the path the worker takes with the text its parent hands it. The
// set must be ON, hold every pinned rule file and nothing else, and each file's SHA-256 must equal the
// release's own pin (mie::data::pinned_sha256). The set's hash is printed for the record.
//
// For each input: the scan the worker does (engine.cpp, Engine::scan_data and scan_oversize): the whole
// input when it is at most MAX_SCAN_BYTES, otherwise the head and tail windows of OVERSIZE_WINDOW_BYTES,
// both values from the shipped scoring table. Every scan goes through RuleSet::scan, the worker's own
// call (SCAN_FLAGS_REPORT_RULES_MATCHING, kScanTimeoutSeconds = 60). A scan that returns false, for any
// reason including running out of time, stops the run: it is a finding to explain.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "mie/data_pins.hpp"
#include "mie/rule_sources.hpp"
#include "mie/rules.hpp"

#if !defined(MIE_FUZZ_RULES_DIR) || !defined(MIE_FUZZ_YARA_VERSION) || !defined(MIE_FUZZ_MAX_SCAN_BYTES) || \
    !defined(MIE_FUZZ_OVERSIZE_WINDOW_BYTES)
#error "engine/CMakeLists.txt passes the rule folder, the YARA version and the two limits"
#endif

#define REQUIRE(condition) require_at((condition), __LINE__)

namespace {

constexpr std::size_t kExpectedRuleFiles = 5;  // the release's rule files (engine/data/rules-stage1)
constexpr std::uint64_t kMaxScanBytes = MIE_FUZZ_MAX_SCAN_BYTES;
constexpr std::uint64_t kWindowBytes =
    MIE_FUZZ_OVERSIZE_WINDOW_BYTES < MIE_FUZZ_MAX_SCAN_BYTES ? MIE_FUZZ_OVERSIZE_WINDOW_BYTES : MIE_FUZZ_MAX_SCAN_BYTES;

std::unique_ptr<mie::rules::RuleSet> g_rules;
std::set<std::string> g_name_spaces;

void require_at(bool condition, int line) {
    if (!condition) {
        std::fprintf(stderr, "fuzz_rules_scan: the rule at line %d of fuzz_rules_scan.cpp does not hold\n", line);
        std::abort();
    }
}

void scan_window(std::span<const std::uint8_t> data) {
    std::vector<mie::rules::RuleMatch> matches;
    std::string error;
    if (!g_rules->scan(data, matches, error)) {
        std::fprintf(stderr, "fuzz_rules_scan: the scan of %zu bytes returned false: %s\n", data.size(), error.c_str());
        std::abort();
    }
    for (const mie::rules::RuleMatch& match : matches) {
        REQUIRE(!match.rule.empty());
        REQUIRE(g_name_spaces.count(match.name_space) == 1);
    }
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
    const std::vector<mie::rules::RuleSource> sources = mie::rules::collect_rule_sources(std::filesystem::path(MIE_FUZZ_RULES_DIR));
    for (const mie::rules::RuleSource& source : sources) {
        REQUIRE(source.readable);
        g_name_spaces.insert(source.name_space);
    }
    g_rules = mie::rules::RuleSet::load_sources(sources);
    REQUIRE(g_rules->state() == mie::RulesState::On);
    REQUIRE(g_rules->errors().empty());

    std::size_t pinned_rule_files = 0;
    for (const mie::data::Pin& pin : mie::data::pins()) {
        if (pin.path.substr(0, 6) == "rules/") {
            ++pinned_rule_files;
        }
    }
    REQUIRE(pinned_rule_files == kExpectedRuleFiles);
    REQUIRE(g_rules->files_loaded() == kExpectedRuleFiles);
    REQUIRE(g_rules->file_hashes().size() == kExpectedRuleFiles);
    for (const auto& [file, digest] : g_rules->file_hashes()) {
        const std::string_view pinned = mie::data::pinned_sha256("rules/" + file);
        std::fprintf(stderr, "fuzz_rules_scan: rule file %s sha256 %s, pinned %.*s\n", file.c_str(), digest.c_str(),
                     static_cast<int>(pinned.size()), pinned.data());
        REQUIRE(!pinned.empty() && digest == pinned);
    }
    REQUIRE(mie::rules::RuleSet::library_version() == MIE_FUZZ_YARA_VERSION);
    std::fprintf(stderr,
                 "fuzz_rules_scan: YARA %s; %zu rule files ON; rule set sha256 %s (printed, not asserted); "
                 "MAX_SCAN_BYTES %llu, window %llu\n",
                 mie::rules::RuleSet::library_version().c_str(), g_rules->files_loaded(), g_rules->sha256().c_str(),
                 static_cast<unsigned long long>(kMaxScanBytes), static_cast<unsigned long long>(kWindowBytes));
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> input(data, size);
    if (size <= kMaxScanBytes) {
        scan_window(input);  // the worker scans the whole data, empty data included
        return 0;
    }
    // Oversize: the two windows, cut exactly as Engine::scan_data cuts them; an empty window is not scanned.
    const std::span<const std::uint8_t> head = input.first(static_cast<std::size_t>(kWindowBytes < size ? kWindowBytes : size));
    const std::uint64_t tail_offset = std::max<std::uint64_t>(size > kWindowBytes ? size - kWindowBytes : 0, head.size());
    if (!head.empty()) {
        scan_window(head);
    }
    if (tail_offset < size) {
        const std::uint64_t tail_size = std::min<std::uint64_t>(kWindowBytes, size - tail_offset);
        scan_window(input.subspan(static_cast<std::size_t>(tail_offset), static_cast<std::size_t>(tail_size)));
    }
    return 0;
}
