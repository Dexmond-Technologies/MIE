// The scorer: turns findings into a score and a verdict, with exactly the arithmetic of
// the Python reference (dexmond_mie/scoring.py). The numbers are not in this code: they
// are read from a scoring table (engine/data/scoring.reference.json for the parity
// profile), which CI compares with the reference source on every push.
//
// Gates set by the reviewer (board B-3588), in this order: the direct comparison on the
// scoring vectors, then parity set S, then the corpus sets.
#pragma once

#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "mie/result.hpp"

namespace mie {

// The profile's switches (design 7b; reviewer's P0 condition 3): a CLOSED object in the table.
// Every key must be present with a boolean value and no other key may appear, so a typo can never
// leave a difference switched off unnoticed. The parity table holds the reference's behaviour.
struct SignatureSwitches {            // mie::signature::Options, field by field
    bool verify_every_entry = false;  // D-13
    bool accept_unread_fields = true;  // D-17 (true = the reference's leniency)
    bool signer_by_second_lookup = true;  // D-19
    bool accept_long_lengths = true;      // D-20
    bool accept_md5 = true;               // D-21
    bool accept_malformed_page_hashes = true;  // D-22
    bool accept_leftovers = true;              // D-23
    bool require_second_check = false;         // the shipped cap's second check (MIE-R1)
    bool operator==(const SignatureSwitches&) const = default;
};
struct ProfileSwitches {
    bool never_clean_when_incomplete = false;  // P2-1: an incomplete result is never shown CLEAN
    bool d1_fixed_b64_executable = false;      // D-1 (F-1)
    bool d2_import_precision = false;          // D-2: keylog chain requires key-capture API; minor-only imports cap 25
    bool d3_imports = false;                   // D-3 (F-7, F-8, F-9)
    bool d11_exact_api_positions = false;      // D-11 (F-13)
    bool d4_no_dll_zero_entry = false;         // D-4 (F-10)
    bool d5_whole_file = false;                // D-5 (R-5 and its fix-branch rows, P2-1)
    bool d6_protected_eicar = false;           // D-6 (F-14)
    bool d14_overlay = false;                  // D-14 (real overlay detection)
    bool d12_verified_certificate_only = false;  // D-12 (N-1)
    SignatureSwitches signature;
    bool operator==(const ProfileSwitches&) const = default;
};

struct ScoringTable {
    std::string profile;                               // "parity" or "stage1"
    ProfileSwitches switches;
    std::map<std::string, int> weights;                // category -> weight
    int default_weight = 0;                            // weight of a category not in `weights`
    std::map<std::string, std::string> families;       // category -> family (others: own family)
    std::map<std::string, int> rule_severity_weights;  // rule severity -> weight
    std::map<std::string, int> family_caps;            // family -> most it can contribute
    std::set<std::string> uncappable_families;         // never lowered by a trusted signature
    int signed_cap = 0;                                // heuristic ceiling under a trusted signature
    int score_max = 0;
    int clean_score = 0;
    int medium_from = 0;
    int malicious_from = 0;
    std::string label_clean;
    std::string label_low;
    std::string label_medium;
    std::string label_malicious;
    std::string label_partial;
    std::map<std::string, double> limits;              // the engine's limits, by the reference's names
    int alert_threshold = 0;
};

// Strict: every field must be present with the right type; unknown top-level fields are
// refused. Returns false and sets `error` otherwise.
bool load_scoring_table(std::string_view json_text, ScoringTable& out, std::string& error);

class Scorer {
public:
    explicit Scorer(const ScoringTable& table);

    // Adds a finding. Without `weight_override` the category's weight from the table is used
    // (the default weight for an unknown category). A non-empty `family` replaces the
    // category's default family.
    void add_finding(const std::string& category, const std::string& description,
                     std::optional<int> weight_override = std::nullopt, const std::string& family = {});

    // Records a finding that raises the score to at least `floor` instead of adding to it
    // (an archive takes its worst member's score).
    void add_floor_finding(const std::string& category, const std::string& description, int floor);

    // Sets a minimum score (a known-bad hash). The highest floor wins.
    void set_floor(int floor);

    // A valid signature from a trusted publisher: the heuristic families together count at
    // most `cap` (the table's signed cap when no value is given). Uncappable families and
    // floors are not affected.
    void cap_heuristics(std::optional<int> cap = std::nullopt);

    // Score per family after the family caps; floor findings are not included.
    std::map<std::string, int> family_scores() const;

    int score() const;             // final score: caps, heuristic cap, floor, then the maximum
    // The final score as it would be without cap_heuristics() (for the record of a capped result).
    int score_without_heuristic_cap() const;
    bool heuristics_capped() const { return heuristic_cap_.has_value(); }
    std::string verdict() const;   // the table's label for score()
    const std::vector<Finding>& findings() const { return findings_; }

private:
    std::string family_of(const Finding& finding) const;

    const ScoringTable& table_;
    std::vector<Finding> findings_;
    int floor_ = 0;
    std::optional<int> heuristic_cap_;
};

}  // namespace mie
