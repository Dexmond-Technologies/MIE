// mie::worker::load_release_config over a staged data folder (S3-C2): it passes on the
// repository's data and keeps exactly the bytes it checked; it refuses a changed file, a missing
// file, a further rule file at the top level or below it, and (where the system allows) an
// unreadable rule file. The service starts only through this loader.
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <system_error>

#include <catch2/catch_test_macros.hpp>

#include "mie/worker.hpp"

namespace {

namespace fs = std::filesystem;

const fs::path kRepo = MIE_REPO_ROOT_DIR;

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    REQUIRE(in.good());
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void write_file(const fs::path& path, const std::string& bytes) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    REQUIRE(out.good());
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    REQUIRE(out.good());
}

// A data/ folder laid out as stage.py lays it out, in a fresh temporary folder.
struct Staged {
    fs::path root;
    fs::path data;
    Staged() {
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        root = fs::temp_directory_path() / ("mie-release-config-" + std::to_string(stamp));
        data = root / "data";
        write_file(data / "scoring.json", read_file(kRepo / "engine" / "data" / "scoring.stage1.json"));
        write_file(data / "reputation.json", read_file(kRepo / "data" / "reputation.json"));
        write_file(data / "trusted_publishers.json", read_file(kRepo / "config" / "trusted_publishers.json"));
        write_file(data / "trust" / "authenticode_roots.pem", read_file(kRepo / "trust" / "authenticode_roots.pem"));
        for (const auto& entry : fs::directory_iterator(kRepo / "engine" / "data" / "rules-stage1")) {
            const std::string extension = entry.path().extension().string();
            if (entry.is_regular_file() && (extension == ".yar" || extension == ".yara")) {
                write_file(data / "rules" / entry.path().filename(), read_file(entry.path()));
            }
        }
    }
    ~Staged() {
        // A file without read rights is still removed: only its folder's rights count.
        std::error_code ec;
        fs::remove_all(root, ec);
    }
    Staged(const Staged&) = delete;
    Staged& operator=(const Staged&) = delete;
};

bool loads(const Staged& staged, mie::worker::Config& config, std::string& error) {
    error.clear();
    return mie::worker::load_release_config(staged.data, config, error);
}

}  // namespace

TEST_CASE("the release loader accepts the staged data and keeps the bytes it checked", "[data]") {
    Staged staged;
    mie::worker::Config config;
    std::string error;
    const bool ok = loads(staged, config, error);
    INFO(error);
    REQUIRE(ok);
    REQUIRE(config.scoring_json == read_file(staged.data / "scoring.json"));
    REQUIRE(config.reputation_json == read_file(staged.data / "reputation.json"));
    REQUIRE(config.trusted_publishers_json == read_file(staged.data / "trusted_publishers.json"));
    REQUIRE(config.roots_pem == read_file(staged.data / "trust" / "authenticode_roots.pem"));
    REQUIRE_FALSE(config.rules.empty());
    for (const auto& rule : config.rules) {
        INFO(rule.file);
        REQUIRE(rule.readable);
        REQUIRE(rule.text == read_file(staged.data / "rules" / fs::path(rule.file)));
    }
}

TEST_CASE("the release loader refuses any difference from the pinned data", "[data]") {
    mie::worker::Config config;
    std::string error;
    {
        Staged staged;
        std::string text = read_file(staged.data / "reputation.json");
        const std::size_t at = text.find("\"trusted\": {}");
        REQUIRE(at != std::string::npos);
        text.replace(at, 13, "\"trusted\": {\"" + std::string(64, '0') + "\": \"x\"}");
        write_file(staged.data / "reputation.json", text);
        REQUIRE_FALSE(loads(staged, config, error));
        REQUIRE(error.rfind("data file changed: reputation.json (sha256 ", 0) == 0);
    }
    {
        Staged staged;
        fs::remove(staged.data / "reputation.json");
        REQUIRE_FALSE(loads(staged, config, error));
        REQUIRE(error == "the reputation list cannot be read");
    }
    {
        // Design 7b: the parity profile never ships. Its table is refused with its own message.
        Staged staged;
        write_file(staged.data / "scoring.json", read_file(kRepo / "engine" / "data" / "scoring.reference.json"));
        REQUIRE_FALSE(loads(staged, config, error));
        REQUIRE(error == "the scoring table's profile is \"parity\": only the stage 1 profile is shipped (design 7b)");
    }
    {
        Staged staged;
        fs::remove(staged.data / "trust" / "authenticode_roots.pem");
        REQUIRE_FALSE(loads(staged, config, error));
        REQUIRE(error == "the signature root store cannot be read");
    }
    {
        Staged staged;
        std::string text = read_file(staged.data / "trusted_publishers.json");
        text.push_back('\n');
        write_file(staged.data / "trusted_publishers.json", text);
        REQUIRE_FALSE(loads(staged, config, error));
        REQUIRE(error.rfind("data file changed: trusted_publishers.json (sha256 ", 0) == 0);
    }
    {
        Staged staged;
        fs::remove(staged.data / "rules" / "eicar.yar");
        REQUIRE_FALSE(loads(staged, config, error));
        REQUIRE(error == "data file missing: rules/eicar.yar");
    }
    {
        Staged staged;
        write_file(staged.data / "rules" / "extra.yar", "rule extra { condition: false }\n");
        REQUIRE_FALSE(loads(staged, config, error));
        REQUIRE(error == "data file not part of this release: rules/extra.yar");
    }
    {
        Staged staged;
        write_file(staged.data / "rules" / "sub" / "x.yar", "rule nested { condition: false }\n");
        REQUIRE_FALSE(loads(staged, config, error));
        REQUIRE(error == "data file not part of this release: rules/sub/x.yar");
    }
    {
        // not loaded by the rules engine, so not part of the check either
        Staged staged;
        write_file(staged.data / "rules" / "proposed" / "y.yar", "rule proposed { condition: false }\n");
        const bool ok = loads(staged, config, error);
        INFO(error);
        REQUIRE(ok);
    }
}

#ifndef _WIN32
TEST_CASE("the release loader refuses an unreadable rule file", "[data]") {
    Staged staged;
    const fs::path rule = staged.data / "rules" / "eicar.yar";
    fs::permissions(rule, fs::perms::none, fs::perm_options::replace);
    std::ifstream probe(rule, std::ios::binary);
    if (probe.good()) {
        // running with rights that read it anyway (root): the case cannot be made here
        WARN("NOT RUN: an unreadable file cannot be made with these rights");
        return;
    }
    mie::worker::Config config;
    std::string error;
    REQUIRE_FALSE(loads(staged, config, error));
    REQUIRE(error == "data file cannot be read: rules/eicar.yar");
}
#endif
