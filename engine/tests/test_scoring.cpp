// Unit tests of the scorer against the parity table. The expected numbers here are worked
// out by hand from the reference's rules (dexmond_mie/scoring.py); the full comparison with
// the reference scorer itself is the scoring_vectors test.
#include <fstream>
#include <iterator>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include "mie/scoring.hpp"

namespace {

std::string table_text() {
    std::ifstream in(MIE_SCORING_TABLE_FILE, std::ios::binary);
    REQUIRE(in.good());
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

mie::ScoringTable table() {
    mie::ScoringTable t;
    std::string error;
    const bool ok = mie::load_scoring_table(table_text(), t, error);
    INFO(error);
    REQUIRE(ok);
    return t;
}

}  // namespace

TEST_CASE("the parity table loads with all its parts", "[scoring]") {
    const mie::ScoringTable t = table();
    REQUIRE(t.profile == "parity");
    REQUIRE(t.weights.size() == 21);
    REQUIRE(t.weights.at("api_chain") == 35);
    REQUIRE(t.default_weight == 5);
    REQUIRE(t.family_caps.size() == 4);
    REQUIRE(t.family_caps.at("imports") == 35);
    REQUIRE(t.uncappable_families.count("critical_yara") == 1);
    REQUIRE(t.signed_cap == 29);
    REQUIRE(t.score_max == 100);
    REQUIRE(t.medium_from == 30);
    REQUIRE(t.malicious_from == 70);
    REQUIRE(t.label_partial == "SUSPICIOUS (LOW): oversize, partially scanned");
    REQUIRE(t.limits.at("MAX_ARCHIVE_DEPTH") == 3.0);
    REQUIRE(t.limits.at("SLIDING_HIGH_SHARE") == 0.25);
}

TEST_CASE("a broken table is refused", "[scoring]") {
    mie::ScoringTable t;
    std::string error;
    REQUIRE_FALSE(mie::load_scoring_table("", t, error));
    REQUIRE_FALSE(mie::load_scoring_table("[]", t, error));
    REQUIRE_FALSE(mie::load_scoring_table("{}", t, error));

    std::string text = table_text();
    text.insert(1, "\"surprise\": 1,");
    REQUIRE_FALSE(mie::load_scoring_table(text, t, error));
    REQUIRE(error == "scoring table: unknown field: surprise");

    text = table_text();
    const std::string needle = "\"signed_cap\": 29";
    const std::size_t at = text.find(needle);
    REQUIRE(at != std::string::npos);
    text.replace(at, needle.size(), "\"signed_cap\": \"29\"");
    REQUIRE_FALSE(mie::load_scoring_table(text, t, error));
}

TEST_CASE("no findings is score 0 and CLEAN", "[scoring]") {
    const mie::ScoringTable t = table();
    const mie::Scorer scorer(t);
    REQUIRE(scorer.score() == 0);
    REQUIRE(scorer.verdict() == "CLEAN");
    REQUIRE(scorer.family_scores().empty());
}

TEST_CASE("verdict lines: 29 is LOW, 30 is MEDIUM, 69 is MEDIUM, 70 is MALICIOUS", "[scoring]") {
    const mie::ScoringTable t = table();
    const auto verdict_at = [&](int points) {
        mie::Scorer scorer(t);
        scorer.add_finding("obfuscated_script", "x", points);
        REQUIRE(scorer.score() == points);
        return scorer.verdict();
    };
    REQUIRE(verdict_at(1) == "SUSPICIOUS (LOW)");
    REQUIRE(verdict_at(29) == "SUSPICIOUS (LOW)");
    REQUIRE(verdict_at(30) == "SUSPICIOUS (MEDIUM)");
    REQUIRE(verdict_at(69) == "SUSPICIOUS (MEDIUM)");
    REQUIRE(verdict_at(70) == "MALICIOUS");
    REQUIRE(verdict_at(100) == "MALICIOUS");
}

TEST_CASE("an unknown category gets the default weight", "[scoring]") {
    const mie::ScoringTable t = table();
    mie::Scorer scorer(t);
    scorer.add_finding("never_heard_of_it", "x");
    REQUIRE(scorer.score() == 5);
    REQUIRE(scorer.family_scores().at("never_heard_of_it") == 5);
}

TEST_CASE("a family cap holds at the cap and above it, not below", "[scoring]") {
    const mie::ScoringTable t = table();
    {
        mie::Scorer scorer(t);  // imports: 15 + 10 = 25, below the cap of 35
        scorer.add_finding("api_chain_minor", "x");
        scorer.add_finding("suspicious_import", "x");
        REQUIRE(scorer.score() == 25);
    }
    {
        mie::Scorer scorer(t);  // imports: exactly 35
        scorer.add_finding("api_chain", "x");
        REQUIRE(scorer.score() == 35);
    }
    {
        mie::Scorer scorer(t);  // imports: 35 + 10 + 15 = 60, capped at 35
        scorer.add_finding("api_chain", "x");
        scorer.add_finding("suspicious_import", "x");
        scorer.add_finding("dynamic_resolution_chain", "x");
        REQUIRE(scorer.score() == 35);
        REQUIRE(scorer.family_scores().at("imports") == 35);
    }
    {
        mie::Scorer scorer(t);  // three rule matches of 20: yara family capped at 40
        scorer.add_finding("yara_match", "x", 20);
        scorer.add_finding("yara_match", "x", 20);
        scorer.add_finding("yara_match", "x", 20);
        REQUIRE(scorer.score() == 40);
    }
}

TEST_CASE("a family given with the finding replaces the category's family", "[scoring]") {
    const mie::ScoringTable t = table();
    mie::Scorer scorer(t);
    scorer.add_finding("high_entropy", "x", std::nullopt, "packing");  // 15
    scorer.add_finding("wx_section", "x", std::nullopt, "packing");    // 10
    scorer.add_finding("packer_detected", "x");                         // 15, packing by default
    REQUIRE(scorer.family_scores().at("packing") == 25);                // 40 capped at 25
    REQUIRE(scorer.family_scores().count("entropy") == 0);
    REQUIRE(scorer.score() == 25);
}

TEST_CASE("the signature cap limits heuristics to 29 but not hard evidence", "[scoring]") {
    const mie::ScoringTable t = table();
    {
        mie::Scorer scorer(t);
        scorer.add_finding("api_chain", "x");          // 35
        scorer.add_finding("b64_executable", "x");     // 30
        scorer.cap_heuristics();
        REQUIRE(scorer.score() == 29);
        REQUIRE(scorer.verdict() == "SUSPICIOUS (LOW)");
    }
    {
        mie::Scorer scorer(t);
        scorer.add_finding("api_chain", "x");          // heuristic, capped to 29 with the rest
        scorer.add_finding("critical_yara", "x");      // 70, uncappable
        scorer.cap_heuristics();
        REQUIRE(scorer.score() == 99);
    }
    {
        mie::Scorer scorer(t);
        scorer.add_finding("suspicious_string", "x");  // 5: below the cap, unchanged
        scorer.cap_heuristics();
        REQUIRE(scorer.score() == 5);
    }
    {
        mie::Scorer scorer(t);
        scorer.add_finding("api_chain", "x");
        scorer.cap_heuristics(0);                       // an explicit cap of 0 is a cap, not "none"
        REQUIRE(scorer.score() == 0);
        REQUIRE(scorer.verdict() == "CLEAN");
    }
}

TEST_CASE("a floor raises the score and never lowers it", "[scoring]") {
    const mie::ScoringTable t = table();
    {
        mie::Scorer scorer(t);
        scorer.add_finding("suspicious_string", "x");          // 5
        scorer.add_floor_finding("archive_member", "x", 70);    // floor 70, not added
        REQUIRE(scorer.score() == 70);
        REQUIRE(scorer.verdict() == "MALICIOUS");
        REQUIRE(scorer.family_scores().count("archive_member") == 0);
        REQUIRE(scorer.findings().size() == 2);
        REQUIRE(scorer.findings().back().floor);
    }
    {
        mie::Scorer scorer(t);
        scorer.add_finding("critical_yara", "x");               // 70
        scorer.add_finding("b64_executable", "x");              // 30 -> 100
        scorer.set_floor(30);
        REQUIRE(scorer.score() == 100);
    }
    {
        mie::Scorer scorer(t);
        scorer.set_floor(70);
        scorer.set_floor(30);                                    // the highest floor wins
        scorer.cap_heuristics();                                 // a floor is not lowered by the signature cap
        REQUIRE(scorer.score() == 70);
    }
}

TEST_CASE("the score never exceeds the maximum", "[scoring]") {
    const mie::ScoringTable t = table();
    mie::Scorer scorer(t);
    scorer.add_finding("critical_yara", "x");
    scorer.add_finding("critical_yara", "x");
    scorer.add_finding("reputation_malicious", "x");
    scorer.add_floor_finding("archive_member", "x", 130);
    REQUIRE(scorer.score() == 100);
    REQUIRE(scorer.verdict() == "MALICIOUS");
}

// ---- the profile switches (design 7b; reviewer's P0 condition 3: a closed object) ----------------

namespace {

std::string stage1_table_text() {
    std::ifstream in(MIE_STAGE1_TABLE_FILE, std::ios::binary);
    REQUIRE(in.good());
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// The parity table's text with one change made to its "switches" object by `change`.
std::string with_switches(void (*change)(nlohmann::json&)) {
    nlohmann::json j = nlohmann::json::parse(table_text());
    change(j["switches"]);
    return j.dump();
}

void refused(const std::string& text, const std::string& expected) {
    mie::ScoringTable t;
    std::string error;
    REQUIRE_FALSE(mie::load_scoring_table(text, t, error));
    REQUIRE(error == expected);
}

}  // namespace

TEST_CASE("the parity table's switches are the reference's behaviour", "[scoring]") {
    const mie::ScoringTable t = table();
    REQUIRE(t.switches == mie::ProfileSwitches{});  // the defaults are the reference's behaviour
    REQUIRE_FALSE(t.switches.never_clean_when_incomplete);
    REQUIRE_FALSE(t.switches.signature.verify_every_entry);
    REQUIRE(t.switches.signature.accept_unread_fields);
    REQUIRE_FALSE(t.switches.signature.require_second_check);
}

TEST_CASE("the stage 1 table: profile stage1, the cap's shipped checks on, D-1 on, the rest as parity", "[scoring]") {
    mie::ScoringTable s;
    std::string error;
    const bool ok = mie::load_scoring_table(stage1_table_text(), s, error);
    INFO(error);
    REQUIRE(ok);
    REQUIRE(s.profile == "stage1");
    REQUIRE(s.switches.never_clean_when_incomplete);            // P2-1: its own step, after D-5
    REQUIRE(s.switches.d1_fixed_b64_executable);                // D-1: switched on (its step)
    REQUIRE(s.switches.d2_import_precision);                    // D-2: import precision switched on
    REQUIRE(s.switches.d3_imports);                             // D-3: switched on (its step)
    REQUIRE(s.switches.d11_exact_api_positions);                // D-11: switched on (its step)
    REQUIRE(s.switches.d4_no_dll_zero_entry);                   // D-4: switched on (its step)
    REQUIRE(s.switches.d5_whole_file);                          // D-5: switched on (its step)
    REQUIRE(s.switches.d6_protected_eicar);                     // D-6: switched on (its step)
    REQUIRE(s.switches.d14_overlay);                            // D-14: switched on (its step)
    REQUIRE(s.switches.d12_verified_certificate_only);          // D-12: switched on (its step)
    REQUIRE(s.switches.signature.verify_every_entry);           // D-13: switched on (its step)
    REQUIRE_FALSE(s.switches.signature.accept_unread_fields);   // D-17..D-23: the shipped cap's strict checks
    REQUIRE_FALSE(s.switches.signature.signer_by_second_lookup);
    REQUIRE_FALSE(s.switches.signature.accept_long_lengths);
    REQUIRE_FALSE(s.switches.signature.accept_md5);
    REQUIRE_FALSE(s.switches.signature.accept_malformed_page_hashes);
    REQUIRE_FALSE(s.switches.signature.accept_leftovers);
    REQUIRE(s.switches.signature.require_second_check);         // MIE-R1
    // Every number equals the parity table's until a D-step changes it.
    const mie::ScoringTable p = table();
    REQUIRE(s.weights == p.weights);
    REQUIRE(s.families == p.families);
    REQUIRE(s.family_caps == p.family_caps);
    REQUIRE(s.signed_cap == p.signed_cap);
    REQUIRE(s.limits == p.limits);
}

TEST_CASE("the switches object is closed: unknown, missing or non-boolean switches are refused", "[scoring]") {
    refused(with_switches([](nlohmann::json& s) { s["never_clean_when_incomplet"] = true; }),
            "scoring table: unknown switch: switches.never_clean_when_incomplet");
    refused(with_switches([](nlohmann::json& s) { s.erase("never_clean_when_incomplete"); }),
            "scoring table: missing switch: switches.never_clean_when_incomplete");
    refused(with_switches([](nlohmann::json& s) { s["never_clean_when_incomplete"] = 1; }),
            "scoring table: switch is not true or false: switches.never_clean_when_incomplete");
    refused(with_switches([](nlohmann::json& s) { s.erase("signature"); }),
            "scoring table: missing switch: switches.signature");
    refused(with_switches([](nlohmann::json& s) { s["signature"]["verify_every_entri"] = true; }),
            "scoring table: unknown switch: switches.signature.verify_every_entri");
    refused(with_switches([](nlohmann::json& s) { s["signature"].erase("require_second_check"); }),
            "scoring table: missing switch: switches.signature.require_second_check");
    refused(with_switches([](nlohmann::json& s) { s["signature"]["accept_md5"] = "false"; }),
            "scoring table: switch is not true or false: switches.signature.accept_md5");
    refused(with_switches([](nlohmann::json& s) { s["signature"] = true; }),
            "scoring table: not an object: switches.signature");
    {
        nlohmann::json j = nlohmann::json::parse(table_text());
        j.erase("switches");
        refused(j.dump(), "scoring table: missing or not an object: switches");
    }
}

TEST_CASE("D-2 import precision caps minor-only imports at 25 in stage 1 while keeping major chains at 35", "[scoring]") {
    mie::ScoringTable s;
    std::string error;
    REQUIRE(mie::load_scoring_table(stage1_table_text(), s, error));
    {
        mie::Scorer scorer(s);
        scorer.add_finding("api_chain_minor", "Persistence");
        scorer.add_finding("api_chain_minor", "Privilege");
        scorer.add_finding("dynamic_resolution_chain", "Dynamic");
        scorer.add_finding("suspicious_import", "AdjustTokenPrivileges");
        REQUIRE(scorer.family_scores().at("imports") == 25);
        REQUIRE(scorer.score() == 25);
        REQUIRE(scorer.verdict() == "SUSPICIOUS (LOW)");
    }
    {
        mie::Scorer scorer(s);
        scorer.add_finding("api_chain", "Process Injection");
        scorer.add_finding("suspicious_import", "VirtualAllocEx");
        REQUIRE(scorer.family_scores().at("imports") == 35);
        REQUIRE(scorer.score() == 35);
        REQUIRE(scorer.verdict() == "SUSPICIOUS (MEDIUM)");
    }
    {
        mie::Scorer scorer(s);
        scorer.add_finding("yara_match", "Process_Injection_APIs", 20, "imports");
        scorer.add_finding("suspicious_import", "VirtualAllocEx");
        REQUIRE(scorer.family_scores().at("imports") == 30);
        REQUIRE(scorer.score() == 30);
        REQUIRE(scorer.verdict() == "SUSPICIOUS (MEDIUM)");
    }
}
