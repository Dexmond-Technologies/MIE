// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
#include "mie/watch_manager.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace mie::service {

struct WatchManager::Impl {
    mutable std::mutex control_mutex;
    bool enabled = false;
    std::unique_ptr<FolderWatcher> watcher;

    mutable std::mutex queue_mutex;
    std::deque<WatchEvent> pending_queue;
    std::unordered_map<std::string, std::size_t> pending_index;
    std::atomic<std::uint64_t> events_observed{0};
    std::atomic<std::uint64_t> scans_dispatched{0};

    void clear_pending_locked() {
        pending_queue.clear();
        pending_index.clear();
    }

    void enqueue(const WatchEvent& ev) {
        if (ev.absolute_path.empty()) {
            return;
        }
        std::lock_guard<std::mutex> lock(queue_mutex);
        events_observed.fetch_add(1, std::memory_order_relaxed);
        const auto it = pending_index.find(ev.absolute_path);
        if (it != pending_index.end()) {
            // Update timestamp and preserve Created over Modified while queued.
            WatchEvent& existing = pending_queue[it->second];
            existing.observed_at = ev.observed_at;
            if (existing.kind != WatchEventKind::Created) {
                existing.kind = ev.kind;
            }
            return;
        }
        if (pending_queue.size() >= kMaxPendingEvents) {
            return;
        }
        const std::size_t idx = pending_queue.size();
        pending_queue.push_back(ev);
        pending_index.emplace(ev.absolute_path, idx);
    }

    void rebuild_index_locked() {
        pending_index.clear();
        for (std::size_t i = 0; i < pending_queue.size(); ++i) {
            pending_index.emplace(pending_queue[i].absolute_path, i);
        }
    }
};

WatchManager::WatchManager() : impl_(std::make_unique<Impl>()) {}

WatchManager::~WatchManager() {
    stop();
}

bool WatchManager::apply(const WatchConfig& config, std::string& error) {
    if (config.debounce_window < kMinDebounceWindow || config.debounce_window > kMaxDebounceWindow) {
        error = "watch debounce window must be between " + std::to_string(kMinDebounceWindow.count()) + " and " +
                std::to_string(kMaxDebounceWindow.count()) + " ms";
        return false;
    }

    if (!config.enabled) {
        if (!config.directories.empty()) {
            error = "folder watching is disabled by default; opt in with enabled=true to watch directories";
            return false;
        }
        std::unique_ptr<FolderWatcher> previous;
        {
            std::lock_guard<std::mutex> lock(impl_->control_mutex);
            previous = std::move(impl_->watcher);
            impl_->enabled = false;
        }
        if (previous) {
            previous->stop();
        }
        {
            std::lock_guard<std::mutex> qlock(impl_->queue_mutex);
            impl_->clear_pending_locked();
        }
        error.clear();
        return true;
    }

    if (config.directories.empty()) {
        error = "cannot enable folder watching without at least one watched directory";
        return false;
    }
    if (config.directories.size() > kMaxWatchedDirectories) {
        error = "watched directory cap exceeded (maximum " + std::to_string(kMaxWatchedDirectories) + ")";
        return false;
    }

    // Validate all directories on a fresh candidate BEFORE touching any currently running watcher.
    FolderWatcherOptions opts;
    opts.enabled = true;
    opts.max_directories = kMaxWatchedDirectories;
    opts.debounce_window = config.debounce_window;
    auto candidate = std::make_unique<FolderWatcher>(opts);
    for (const std::filesystem::path& dir : config.directories) {
        if (!candidate->add_directory(dir, error)) {
            return false;
        }
    }

    // Stop any previous watcher before starting the replacement so OS watch descriptors are
    // released cleanly and no stale callback races with the new queue.
    std::unique_ptr<FolderWatcher> previous;
    {
        std::lock_guard<std::mutex> lock(impl_->control_mutex);
        previous = std::move(impl_->watcher);
        impl_->enabled = false;
    }
    if (previous) {
        previous->stop();
    }
    {
        std::lock_guard<std::mutex> qlock(impl_->queue_mutex);
        impl_->clear_pending_locked();
    }

    Impl* raw_impl = impl_.get();
    if (!candidate->start([raw_impl](const WatchEvent& ev) { raw_impl->enqueue(ev); }, error)) {
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(impl_->control_mutex);
        impl_->watcher = std::move(candidate);
        impl_->enabled = true;
    }
    error.clear();
    return true;
}

void WatchManager::stop() {
    if (!impl_) {
        return;
    }
    std::unique_ptr<FolderWatcher> previous;
    {
        std::lock_guard<std::mutex> lock(impl_->control_mutex);
        previous = std::move(impl_->watcher);
        impl_->enabled = false;
    }
    if (previous) {
        previous->stop();
    }
    {
        std::lock_guard<std::mutex> qlock(impl_->queue_mutex);
        impl_->clear_pending_locked();
    }
}

std::size_t WatchManager::drain_pending(std::vector<WatchEvent>& out, std::size_t max_count) {
    if (max_count == 0) {
        return 0;
    }
    std::lock_guard<std::mutex> lock(impl_->queue_mutex);
    const std::size_t count = std::min(max_count, impl_->pending_queue.size());
    if (count == 0) {
        return 0;
    }
    out.reserve(out.size() + count);
    for (std::size_t i = 0; i < count; ++i) {
        out.push_back(std::move(impl_->pending_queue.front()));
        impl_->pending_queue.pop_front();
    }
    impl_->rebuild_index_locked();
    return count;
}

void WatchManager::record_scan_dispatched() {
    impl_->scans_dispatched.fetch_add(1, std::memory_order_relaxed);
}

bool WatchManager::monitoring() const {
    std::lock_guard<std::mutex> lock(impl_->control_mutex);
    return impl_->enabled && impl_->watcher != nullptr && impl_->watcher->running();
}

WatchStatus WatchManager::status() const {
    WatchStatus st;
    {
        std::lock_guard<std::mutex> lock(impl_->control_mutex);
        st.enabled = impl_->enabled;
        if (impl_->watcher != nullptr) {
            st.monitoring = impl_->enabled && impl_->watcher->running();
            st.watched_folders = impl_->watcher->watched_directories();
        }
    }
    {
        std::lock_guard<std::mutex> qlock(impl_->queue_mutex);
        st.pending_events = impl_->pending_queue.size();
    }
    st.events_observed = impl_->events_observed.load(std::memory_order_relaxed);
    st.scans_dispatched = impl_->scans_dispatched.load(std::memory_order_relaxed);
    return st;
}

}  // namespace mie::service
