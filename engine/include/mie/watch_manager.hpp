// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
//
// Service-side opt-in folder watch coordinator for mie-service.
//
// Design invariants:
// - Strictly opt-in: WatchConfig::enabled defaults to false; a default-constructed
//   WatchManager starts zero threads, opens zero OS watch handles, and reports
//   monitoring == false with an empty watched_folders list.
// - Bounded scope: enforces kMaxWatchedDirectories (16) and delegates non-symlink,
//   O_NOFOLLOW / non-reparse-point directory validation to FolderWatcher.
// - Main-thread scan dispatch: FolderWatcher's background thread only enqueues
//   debounced WatchEvents into a bounded, deduplicated FIFO queue; mie-service's
//   main thread drains events via drain_pending() so worker processes remain bound
//   to the main thread (PR_SET_PDEATHSIG on Linux).
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "mie/folder_watcher.hpp"

namespace mie::service {

struct WatchConfig {
    // Strictly opt-in: must be explicitly set to true to enable background folder watching.
    bool enabled = false;
    // Non-symlink directories to watch when enabled == true (at most kMaxWatchedDirectories).
    std::vector<std::filesystem::path> directories;
    // Debounce quiet window for coalescing rapid file writes.
    std::chrono::milliseconds debounce_window = kDefaultDebounceWindow;
};

struct WatchStatus {
    bool enabled = false;
    bool monitoring = false;
    std::vector<std::string> watched_folders;
    std::size_t pending_events = 0;
    std::uint64_t events_observed = 0;
    std::uint64_t scans_dispatched = 0;
};

class WatchManager {
public:
    WatchManager();
    ~WatchManager();

    WatchManager(const WatchManager&) = delete;
    WatchManager& operator=(const WatchManager&) = delete;
    WatchManager(WatchManager&&) = delete;
    WatchManager& operator=(WatchManager&&) = delete;

    // Registers directories that must never be watched (e.g., MIE's quarantine store,
    // binary folder, and pinned data folder). Any apply() request containing a directory
    // equal to or inside an excluded directory is refused without altering active watches.
    void set_excluded_directories(std::vector<std::filesystem::path> excluded);

    // Validates and applies `config`. On validation error, returns false with a diagnostic
    // message and leaves the previous watching state unchanged.
    bool apply(const WatchConfig& config, std::string& error);

    // Stops any running watcher, joins its thread, and clears pending events. Idempotent.
    void stop();

    // Main-thread consumer: pops up to `max_count` pending debounced watch events into `out`.
    std::size_t drain_pending(std::vector<WatchEvent>& out, std::size_t max_count);

    // Records that mie-service dispatched a queued watch event to a confined worker.
    void record_scan_dispatched();

    bool monitoring() const;
    WatchStatus status() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace mie::service
