// The shipped data pins (mie/data_pins.hpp): the repository's data files pass, and any
// difference is refused. The reputation list is the one the owner approved for v1
// (reputation option A, B-4588): data/reputation.json unchanged, 233 bytes, two EICAR
// hashes, no trusted hash.
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "mie/data_pins.hpp"
#include "mie/rule_sources.hpp"

namespace {

const std::filesystem::path kRepo = MIE_REPO_ROOT_DIR;

std::string read_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    REQUIRE(in.good());
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// What the service would read from a staged data/ folder, built from the repository. The rule
// files are chosen by the rules engine's own collector (S3-C1), not by a second listing here.
std::map<std::string, std::string> repository_data() {
    std::map<std::string, std::string> files;
    files["scoring.json"] = read_file(kRepo / "engine" / "data" / "scoring.stage1.json");  // what ships (7b)
    files["reputation.json"] = read_file(kRepo / "data" / "reputation.json");
    files["trusted_publishers.json"] = read_file(kRepo / "config" / "trusted_publishers.json");
    files["trust/authenticode_roots.pem"] = read_file(kRepo / "trust" / "authenticode_roots.pem");
    for (const mie::rules::RuleSource& rule :
         mie::rules::collect_rule_sources(kRepo / "engine" / "data" / "rules-stage1")) {
        INFO(rule.file);
        REQUIRE(rule.readable);
        files["rules/" + rule.file] = rule.text;
    }
    return files;
}

}  // namespace

TEST_CASE("the reputation list pinned is the one the owner approved", "[data]") {
    REQUIRE(mie::data::pinned_sha256("reputation.json") ==
            "9bc5eb4e0f46bde371483ef3499fd082e3ab17b928f77eb41d68ca047f782a49");
    REQUIRE(read_file(kRepo / "data" / "reputation.json").size() == 233);
}

TEST_CASE("the cap's trust data pinned is the one the owner approved", "[data]") {
    // B-4721: the reference's trusted-publisher list unchanged; the shipped root store (both
    // hashes measured by the reviewer at 8fe5f73).
    REQUIRE(mie::data::pinned_sha256("trusted_publishers.json") ==
            "b87eb40d20994664ba3e1e183cc2b887a6796c939880dac6e7e3e744bc49146d");
    REQUIRE(read_file(kRepo / "config" / "trusted_publishers.json").size() == 2417);
    REQUIRE(mie::data::pinned_sha256("trust/authenticode_roots.pem") ==
            "40c07c7ab0184abd9e41b20cc467eb095d1486112c3fa2c6073011475c06e340");
    REQUIRE(read_file(kRepo / "trust" / "authenticode_roots.pem").size() == 9268);
}

TEST_CASE("the pins cover the scoring table, the reputation list and every rule file", "[data]") {
    const std::map<std::string, std::string> files = repository_data();
    REQUIRE(files.size() >= 3);
    REQUIRE(mie::data::pins().size() == files.size());
    for (const auto& entry : files) {
        INFO(entry.first);
        REQUIRE(mie::data::pinned_sha256(entry.first).size() == 64);
    }
}

TEST_CASE("the repository's data passes, and any difference is refused", "[data]") {
    std::string error;
    const std::map<std::string, std::string> good = repository_data();
    {
        const bool ok = mie::data::check(good, error);
        INFO(error);
        REQUIRE(ok);
    }
    {
        // one trusted hash added: the change the pin exists to stop (a trusted hash makes a file CLEAN)
        std::map<std::string, std::string> changed = good;
        std::string& text = changed["reputation.json"];
        const std::size_t at = text.find("\"trusted\": {}");
        REQUIRE(at != std::string::npos);
        text.replace(at, 13, "\"trusted\": {\"" + std::string(64, '0') + "\": \"x\"}");
        REQUIRE_FALSE(mie::data::check(changed, error));
        REQUIRE(error.rfind("data file changed: reputation.json (sha256 ", 0) == 0);
    }
    {
        std::map<std::string, std::string> changed = good;
        changed["scoring.json"].push_back('\n');
        REQUIRE_FALSE(mie::data::check(changed, error));
        REQUIRE(error.rfind("data file changed: scoring.json", 0) == 0);
    }
    {
        std::map<std::string, std::string> missing = good;
        missing.erase("reputation.json");
        REQUIRE_FALSE(mie::data::check(missing, error));
        REQUIRE(error == "data file missing: reputation.json");
    }
    {
        std::map<std::string, std::string> extra = good;
        extra["rules/extra.yar"] = "rule extra { condition: true }\n";
        REQUIRE_FALSE(mie::data::check(extra, error));
        REQUIRE(error == "data file not part of this release: rules/extra.yar");
    }
}
