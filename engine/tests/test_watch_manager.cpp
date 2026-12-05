// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
//
// Unit tests for mie::service::WatchManager (strictly default-OFF guarantee,
// bounded <=16 watched directory cap, symlink refusal, and clean opt-in lifecycle).
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "mie/watch_manager.hpp"

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace {

namespace fs = std::filesystem;

struct WatchTestDir {
    fs::path path;

    explicit WatchTestDir(const std::string& tag) {
        static std::atomic<int> counter{0};
        const int id = ++counter;
#ifdef _WIN32
        const long pid = static_cast<long>(_getpid());
#else
        const long pid = static_cast<long>(::getpid());
#endif
        path = fs::temp_directory_path() /
               ("mie-watchmgr-test-" + std::to_string(pid) + "-" + std::to_string(id) + "-" + tag);
        std::error_code ec;
        fs::remove_all(path, ec);
        REQUIRE(fs::create_directories(path, ec));
    }

    ~WatchTestDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

}  // namespace

TEST_CASE("WatchManager is strictly OFF by default with zero watched folders", "[watcher][service]") {
    mie::service::WatchConfig default_cfg;
    REQUIRE_FALSE(default_cfg.enabled);
    REQUIRE(default_cfg.directories.empty());

    mie::service::WatchManager mgr;
    REQUIRE_FALSE(mgr.monitoring());
    const mie::service::WatchStatus st = mgr.status();
    REQUIRE_FALSE(st.enabled);
    REQUIRE_FALSE(st.monitoring);
    REQUIRE(st.watched_folders.empty());
    REQUIRE(st.pending_events == 0);
    REQUIRE(st.events_observed == 0);
    REQUIRE(st.scans_dispatched == 0);

    // Passing directories while enabled == false is refused cleanly.
    WatchTestDir dir("disabled-refuse");
    mie::service::WatchConfig bad_cfg;
    bad_cfg.enabled = false;
    bad_cfg.directories.push_back(dir.path);
    std::string error;
    REQUIRE_FALSE(mgr.apply(bad_cfg, error));
    REQUIRE_FALSE(error.empty());
    REQUIRE_FALSE(mgr.monitoring());
    REQUIRE(mgr.status().watched_folders.empty());
}

TEST_CASE("WatchManager enforces empty-list refusal, <=16 directory cap, and symlink refusal", "[watcher][service]") {
    mie::service::WatchManager mgr;
    std::string error;

    // 1. enabled == true with empty directory list is refused.
    {
        mie::service::WatchConfig cfg;
        cfg.enabled = true;
        REQUIRE_FALSE(mgr.apply(cfg, error));
        REQUIRE_FALSE(error.empty());
        REQUIRE_FALSE(mgr.monitoring());
    }

    // 2. More than kMaxWatchedDirectories (16) directories is refused.
    {
        WatchTestDir root("overcap");
        mie::service::WatchConfig cfg;
        cfg.enabled = true;
        for (std::size_t i = 0; i <= mie::service::kMaxWatchedDirectories; ++i) {
            const fs::path sub = root.path / ("dir_" + std::to_string(i));
            REQUIRE(fs::create_directory(sub));
            cfg.directories.push_back(sub);
        }
        error.clear();
        REQUIRE_FALSE(mgr.apply(cfg, error));
        REQUIRE_FALSE(error.empty());
        REQUIRE_FALSE(mgr.monitoring());
    }

#if defined(__linux__)
    // 3. Symlink directory is refused.
    {
        WatchTestDir root("symlink");
        const fs::path real_dir = root.path / "real";
        const fs::path link_dir = root.path / "link";
        REQUIRE(fs::create_directory(real_dir));
        fs::create_directory_symlink(real_dir, link_dir);

        mie::service::WatchConfig cfg;
        cfg.enabled = true;
        cfg.directories.push_back(link_dir);
        error.clear();
        REQUIRE_FALSE(mgr.apply(cfg, error));
        REQUIRE_FALSE(error.empty());
        REQUIRE_FALSE(mgr.monitoring());
    }
#endif
}

#if defined(__linux__) || defined(_WIN32)
TEST_CASE("WatchManager opt-in lifecycle: enable, enqueue/drain debounced events, ignore symlinks, disable cleanly",
          "[watcher][service]") {
    WatchTestDir watched("optin-live");
    WatchTestDir external("external");
    const fs::path external_file = external.path / "outside.txt";
    {
        std::ofstream out(external_file, std::ios::binary);
        out << "outside";
    }

    mie::service::WatchManager mgr;
    REQUIRE_FALSE(mgr.monitoring());

    // Opt in explicitly.
    mie::service::WatchConfig cfg;
    cfg.enabled = true;
    cfg.debounce_window = std::chrono::milliseconds(60);
    cfg.directories.push_back(watched.path);

    std::string error;
    REQUIRE(mgr.apply(cfg, error));
    INFO(error);
    REQUIRE(mgr.monitoring());
    {
        const mie::service::WatchStatus st = mgr.status();
        REQUIRE(st.enabled);
        REQUIRE(st.monitoring);
        REQUIRE(st.watched_folders.size() == 1);
    }

    // Create a regular file inside the opted-in folder.
    const fs::path sample = watched.path / "dropped.bin";
    {
        std::ofstream out(sample, std::ios::binary | std::ios::trunc);
        out << "hello watch manager";
        out.flush();
    }

    // Poll drain_pending (as mie-service's main thread does) until the debounced event arrives.
    std::vector<mie::service::WatchEvent> drained;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (drained.empty() && std::chrono::steady_clock::now() < deadline) {
        mgr.drain_pending(drained, 4);
        if (drained.empty()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    }
    REQUIRE(drained.size() == 1);
    REQUIRE(fs::path(drained[0].absolute_path).filename() == "dropped.bin");
    mgr.record_scan_dispatched();
    REQUIRE(mgr.status().scans_dispatched == 1);
    REQUIRE(mgr.status().events_observed >= 1);

#if defined(__linux__)
    // Creating a symlink inside the watched folder must never enqueue an event.
    fs::create_symlink(external_file, watched.path / "symlink_ignored.txt");
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    std::vector<mie::service::WatchEvent> should_be_empty;
    REQUIRE(mgr.drain_pending(should_be_empty, 4) == 0);
#endif

    // Opt back out via apply(enabled = false): stops watcher thread and clears watched folders.
    mie::service::WatchConfig off_cfg;
    off_cfg.enabled = false;
    REQUIRE(mgr.apply(off_cfg, error));
    REQUIRE_FALSE(mgr.monitoring());
    {
        const mie::service::WatchStatus st = mgr.status();
        REQUIRE_FALSE(st.enabled);
        REQUIRE_FALSE(st.monitoring);
        REQUIRE(st.watched_folders.empty());
        REQUIRE(st.pending_events == 0);
    }

    // Writes after disabling produce zero queued events.
    {
        std::ofstream out(watched.path / "after_disable.bin", std::ios::binary);
        out << "ignored";
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    std::vector<mie::service::WatchEvent> post_disable;
    REQUIRE(mgr.drain_pending(post_disable, 4) == 0);
}
#endif

TEST_CASE("WatchManager refuses quarantine and MIE internal excluded directories", "[watcher][service]") {
    WatchTestDir root("exclusions");
    const fs::path quarantine_dir = root.path / "quarantine";
    const fs::path quarantine_sub = quarantine_dir / "blobs";
    const fs::path sibling_dir = root.path / "quarantine_other";
    const fs::path own_bin_dir = root.path / "mie_bin";
    const fs::path own_data_dir = root.path / "mie_data";
    const fs::path user_dir = root.path / "downloads";

    REQUIRE(fs::create_directories(quarantine_sub));
    REQUIRE(fs::create_directories(sibling_dir));
    REQUIRE(fs::create_directories(own_bin_dir));
    REQUIRE(fs::create_directories(own_data_dir));
    REQUIRE(fs::create_directories(user_dir));

    mie::service::WatchManager mgr;
    mgr.set_excluded_directories({own_bin_dir, own_data_dir, quarantine_dir});

    std::string error;

    // 1. Exact quarantine directory is refused.
    {
        mie::service::WatchConfig cfg;
        cfg.enabled = true;
        cfg.directories.push_back(quarantine_dir);
        REQUIRE_FALSE(mgr.apply(cfg, error));
        REQUIRE_FALSE(error.empty());
        REQUIRE_FALSE(mgr.monitoring());
    }

    // 2. Nested subdirectory inside quarantine directory is refused.
    {
        mie::service::WatchConfig cfg;
        cfg.enabled = true;
        cfg.directories.push_back(quarantine_sub);
        error.clear();
        REQUIRE_FALSE(mgr.apply(cfg, error));
        REQUIRE_FALSE(error.empty());
        REQUIRE_FALSE(mgr.monitoring());
    }

    // 3. MIE own binary and data directories are refused.
    for (const fs::path& own : {own_bin_dir, own_data_dir}) {
        mie::service::WatchConfig cfg;
        cfg.enabled = true;
        cfg.directories.push_back(own);
        error.clear();
        REQUIRE_FALSE(mgr.apply(cfg, error));
        REQUIRE_FALSE(error.empty());
        REQUIRE_FALSE(mgr.monitoring());
    }

#if defined(__linux__) || defined(_WIN32)
    // 4. Sibling directory sharing a string prefix ("quarantine_other") and normal user dir are allowed.
    {
        mie::service::WatchConfig cfg;
        cfg.enabled = true;
        cfg.directories.push_back(user_dir);
        cfg.directories.push_back(sibling_dir);
        error.clear();
        REQUIRE(mgr.apply(cfg, error));
        INFO(error);
        REQUIRE(mgr.monitoring());
        REQUIRE(mgr.status().watched_folders.size() == 2);
    }

    // 5. Rejected excluded-directory update preserves the existing active watch state unchanged.
    {
        mie::service::WatchConfig cfg;
        cfg.enabled = true;
        cfg.directories.push_back(user_dir);
        cfg.directories.push_back(quarantine_dir);
        error.clear();
        REQUIRE_FALSE(mgr.apply(cfg, error));
        REQUIRE_FALSE(error.empty());
        REQUIRE(mgr.monitoring());
        REQUIRE(mgr.status().watched_folders.size() == 2);
    }

    mgr.stop();
    REQUIRE_FALSE(mgr.monitoring());
#endif
}
