// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
//
// Cross-platform opt-in folder watcher interface for mie-service dispatch.
//
// Design invariants:
// - Strictly opt-in: FolderWatcherOptions::enabled defaults to false; start() refuses to run
//   unless explicitly opted in by the caller.
// - Bounded watch scope: at most kMaxWatchedDirectories directories, non-recursive.
// - Never follows symlinks or directory junctions (neither for watched directories nor for
//   emitted child files).
// - Deduplicates rapid writes via a configurable debounce window before emitting events.
// - Emits normalized absolute UTF-8 file paths of regular files only.
#pragma once

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace mie::service {

inline constexpr std::size_t kMaxWatchedDirectories = 16;
inline constexpr std::size_t kMaxPendingEvents = 4096;
inline constexpr std::chrono::milliseconds kDefaultDebounceWindow{250};
inline constexpr std::chrono::milliseconds kMinDebounceWindow{10};
inline constexpr std::chrono::milliseconds kMaxDebounceWindow{60000};

enum class WatchEventKind {
    Created,
    Modified,
};

const char* to_string(WatchEventKind kind);

struct WatchEvent {
    std::string absolute_path;  // UTF-8 normalized absolute path of a regular file
    WatchEventKind kind = WatchEventKind::Modified;
    std::chrono::steady_clock::time_point observed_at{};
};

struct FolderWatcherOptions {
    // Strictly opt-in: must be explicitly set to true to start watching.
    bool enabled = false;
    // Maximum number of directories allowed (capped at kMaxWatchedDirectories).
    std::size_t max_directories = kMaxWatchedDirectories;
    // Quiet period used to coalesce bursts of rapid writes to the same file.
    std::chrono::milliseconds debounce_window = kDefaultDebounceWindow;
};

using WatchCallback = std::function<void(const WatchEvent&)>;

class FolderWatcher {
public:
    explicit FolderWatcher(FolderWatcherOptions options = {});
    ~FolderWatcher();

    FolderWatcher(const FolderWatcher&) = delete;
    FolderWatcher& operator=(const FolderWatcher&) = delete;
    FolderWatcher(FolderWatcher&&) = delete;
    FolderWatcher& operator=(FolderWatcher&&) = delete;

    // Registers an existing, non-symlink directory to watch before start().
    // Returns false with a diagnostic message on error (symlink, missing dir, cap exceeded, or running).
    bool add_directory(const std::filesystem::path& directory, std::string& error);

    // Starts the watcher thread if options.enabled is true and at least one directory is registered.
    // Returns false without starting any thread if disabled or on OS error.
    bool start(WatchCallback callback, std::string& error);

    // Stops watching cleanly, joins the background thread, and releases OS handles. Idempotent.
    void stop();

    bool enabled() const;
    bool running() const;
    std::size_t watched_directory_count() const;
    std::vector<std::string> watched_directories() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace mie::service
