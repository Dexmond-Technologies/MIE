// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
//
// Unit tests for mie::service::FolderWatcher (opt-in enforcement, directory cap,
// symlink refusal, create/modify detection, rapid-write debouncing, and clean stop).
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "mie/folder_watcher.hpp"

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace {

namespace fs = std::filesystem;

struct TempDir {
    fs::path path;

    explicit TempDir(const std::string& tag) {
        static std::atomic<int> counter{0};
        const int id = ++counter;
#ifdef _WIN32
        const long pid = static_cast<long>(_getpid());
#else
        const long pid = static_cast<long>(::getpid());
#endif
        path = fs::temp_directory_path() /
               ("mie-watcher-test-" + std::to_string(pid) + "-" + std::to_string(id) + "-" + tag);
        std::error_code ec;
        fs::remove_all(path, ec);
        REQUIRE(fs::create_directories(path, ec));
    }

    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

}  // namespace

TEST_CASE("FolderWatcher is strictly opt-in (disabled by default)", "[watcher]") {
    TempDir dir("optin");
    mie::service::FolderWatcher watcher;  // default options: enabled == false
    REQUIRE_FALSE(watcher.enabled());
    REQUIRE_FALSE(watcher.running());

    std::string error;
    REQUIRE(watcher.add_directory(dir.path, error));
    REQUIRE(watcher.watched_directory_count() == 1);

    error.clear();
    REQUIRE_FALSE(watcher.start([](const mie::service::WatchEvent&) {}, error));
    REQUIRE_FALSE(error.empty());
    REQUIRE_FALSE(watcher.running());
}

TEST_CASE("FolderWatcher enforces bounded directory cap and deduplicates paths", "[watcher]") {
    TempDir root("cap");
    const fs::path d1 = root.path / "d1";
    const fs::path d2 = root.path / "d2";
    const fs::path d3 = root.path / "d3";
    REQUIRE(fs::create_directory(d1));
    REQUIRE(fs::create_directory(d2));
    REQUIRE(fs::create_directory(d3));

    mie::service::FolderWatcherOptions opts;
    opts.enabled = true;
    opts.max_directories = 2;
    mie::service::FolderWatcher watcher(opts);

    std::string error;
    REQUIRE(watcher.add_directory(d1, error));
    REQUIRE(watcher.add_directory(d1, error));  // duplicate is deduplicated
    REQUIRE(watcher.watched_directory_count() == 1);
    REQUIRE(watcher.add_directory(d2, error));
    REQUIRE(watcher.watched_directory_count() == 2);

    error.clear();
    REQUIRE_FALSE(watcher.add_directory(d3, error));
    REQUIRE_FALSE(error.empty());
    REQUIRE(watcher.watched_directory_count() == 2);
}

#if defined(__linux__)
TEST_CASE("FolderWatcher refuses symlink watched directories on Linux", "[watcher]") {
    TempDir root("symlink-dir");
    const fs::path real_dir = root.path / "real";
    const fs::path link_dir = root.path / "link";
    REQUIRE(fs::create_directory(real_dir));
    fs::create_directory_symlink(real_dir, link_dir);

    mie::service::FolderWatcherOptions opts;
    opts.enabled = true;
    mie::service::FolderWatcher watcher(opts);

    std::string error;
    REQUIRE_FALSE(watcher.add_directory(link_dir, error));
    REQUIRE_FALSE(error.empty());
    REQUIRE(watcher.watched_directory_count() == 0);
}
#endif

#if defined(__linux__) || defined(_WIN32)
TEST_CASE("FolderWatcher detects create, deduplicates rapid writes, detects modify, ignores symlinks, and stops cleanly",
          "[watcher]") {
    TempDir dir("live");
    TempDir external("external");

    // Pre-create an external file that we will point a symlink at inside the watched folder.
    const fs::path external_file = external.path / "outside.txt";
    {
        std::ofstream out(external_file, std::ios::binary);
        out << "outside";
    }

    mie::service::FolderWatcherOptions opts;
    opts.enabled = true;
    // Windows default timer resolution is ~15.6 ms, so 8x 5 ms sleeps take ~125 ms
    // wall time; use a 300 ms debounce window so rapid writes always collapse into one event.
    opts.debounce_window = std::chrono::milliseconds(300);
    mie::service::FolderWatcher watcher(opts);

    std::string error;
    REQUIRE(watcher.add_directory(dir.path, error));

    std::mutex events_mu;
    std::condition_variable events_cv;
    std::vector<mie::service::WatchEvent> events;

    REQUIRE(watcher.start(
        [&](const mie::service::WatchEvent& ev) {
            {
                std::lock_guard<std::mutex> lock(events_mu);
                events.push_back(ev);
            }
            events_cv.notify_all();
        },
        error));
    INFO(error);
    REQUIRE(watcher.running());

    // 1. Create a file and perform a rapid burst of writes within the debounce window.
    const fs::path sample = dir.path / "sample.bin";
    {
        std::ofstream out(sample, std::ios::binary | std::ios::trunc);
        for (int i = 0; i < 8; ++i) {
            out << "chunk-" << i << "\n";
            out.flush();
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    // Wait for the debounced event to arrive.
    {
        std::unique_lock<std::mutex> lock(events_mu);
        const bool got = events_cv.wait_for(lock, std::chrono::seconds(3), [&] { return !events.empty(); });
        REQUIRE(got);
    }
    // Wait one extra debounce window to prove the 8 rapid writes collapsed into a single event.
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    {
        std::lock_guard<std::mutex> lock(events_mu);
        REQUIRE(events.size() == 1);
        const fs::path emitted(events[0].absolute_path);
        REQUIRE(emitted.is_absolute());
        REQUIRE(emitted.filename() == "sample.bin");
        REQUIRE(events[0].kind == mie::service::WatchEventKind::Created);
    }

#if defined(__linux__)
    // 2. Creating a symlink inside the watched directory must NEVER emit an event.
    fs::create_symlink(external_file, dir.path / "sneaky_link.txt");
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    {
        std::lock_guard<std::mutex> lock(events_mu);
        REQUIRE(events.size() == 1);
    }
#endif

    // 3. Modify the existing regular file and confirm a Modified event arrives.
    {
        std::ofstream out(sample, std::ios::binary | std::ios::app);
        out << "second-wave-update\n";
        out.flush();
    }
    {
        std::unique_lock<std::mutex> lock(events_mu);
        const bool got = events_cv.wait_for(lock, std::chrono::seconds(3), [&] { return events.size() >= 2; });
        REQUIRE(got);
        REQUIRE(events.size() == 2);
        const fs::path emitted(events[1].absolute_path);
        REQUIRE(emitted.is_absolute());
        REQUIRE(emitted.filename() == "sample.bin");
        REQUIRE(events[1].kind == mie::service::WatchEventKind::Modified);
    }

    // 4. Clean stop (and idempotent second stop): no events emitted afterwards.
    watcher.stop();
    REQUIRE_FALSE(watcher.running());
    watcher.stop();  // idempotent

    {
        std::ofstream out(dir.path / "after_stop.bin", std::ios::binary);
        out << "ignored";
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    {
        std::lock_guard<std::mutex> lock(events_mu);
        REQUIRE(events.size() == 2);
    }
}
#endif
