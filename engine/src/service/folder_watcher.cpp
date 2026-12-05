// Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
#include "mie/folder_watcher.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>
#elif defined(_WIN32)
#include <windows.h>
#endif

namespace mie::service {

const char* to_string(WatchEventKind kind) {
    switch (kind) {
        case WatchEventKind::Created: return "created";
        case WatchEventKind::Modified: return "modified";
    }
    return "modified";
}

namespace {

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

std::string utf8_of(const fs::path& path) {
    const std::u8string text = path.u8string();
    return std::string(text.begin(), text.end());
}

fs::path path_of_utf8(std::string_view text) {
    std::u8string utf8;
    utf8.reserve(text.size());
    for (const char c : text) {
        utf8.push_back(static_cast<char8_t>(c));
    }
    return fs::path(utf8);
}

// Strips trailing directory separators (preserving root paths like "/" or "C:\\") so POSIX
// lstat/open(..., O_NOFOLLOW) checks the target itself rather than dereferencing a symlink.
fs::path strip_trailing_separators(const fs::path& path) {
    fs::path normalized = path.lexically_normal();
    std::string raw = utf8_of(normalized);
    while (raw.size() > 1 && (raw.back() == '/' || raw.back() == '\\')) {
#ifdef _WIN32
        if (raw.size() == 3 && raw[1] == ':') {
            break;
        }
#endif
        raw.pop_back();
    }
    return path_of_utf8(raw);
}

bool is_valid_child_filename(std::string_view name) {
    if (name.empty() || name == "." || name == "..") {
        return false;
    }
    for (char c : name) {
        if (c == '/' || c == '\\' || c == '\0') {
            return false;
        }
    }
    return true;
}

bool is_regular_non_symlink(const fs::path& path) {
    if (!path.is_absolute()) {
        return false;
    }
    std::error_code ec;
    const fs::file_status st = fs::symlink_status(path, ec);
    if (ec) {
        return false;
    }
    if (st.type() != fs::file_type::regular) {
        return false;
    }
#ifdef _WIN32
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
#endif
    return true;
}

bool validate_watch_directory(const fs::path& input, fs::path& normalized_out, std::string& error) {
    if (input.empty()) {
        error = "watch directory path is empty";
        return false;
    }
    std::error_code ec;
    fs::path abs = input.is_absolute() ? input : fs::absolute(input, ec);
    if (ec) {
        error = "cannot resolve watch directory path: " + ec.message();
        return false;
    }
    abs = strip_trailing_separators(abs);
    if (!abs.is_absolute()) {
        error = "watch directory path must be absolute";
        return false;
    }

    const fs::file_status st = fs::symlink_status(abs, ec);
    if (ec) {
        error = "cannot inspect watch directory: " + ec.message();
        return false;
    }
    if (st.type() == fs::file_type::symlink) {
        error = "refusing to watch symlink directory";
        return false;
    }
    if (st.type() != fs::file_type::directory) {
        error = "watch target is not a directory";
        return false;
    }

#if defined(__linux__)
    const int fd = ::open(abs.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        error = std::string("cannot open watch directory without following symlinks: ") + std::strerror(errno);
        return false;
    }
    ::close(fd);
#elif defined(_WIN32)
    const DWORD attrs = ::GetFileAttributesW(abs.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        error = "GetFileAttributesW failed (" + std::to_string(::GetLastError()) + ")";
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        error = "refusing to watch symlink or junction directory";
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        error = "watch target is not a directory";
        return false;
    }
#endif

    normalized_out = std::move(abs);
    return true;
}

// Platform-independent debounce queue shared by the Linux and Windows backends.
class DebounceQueue {
public:
    explicit DebounceQueue(std::chrono::milliseconds window) : window_(window) {}

    void record(const fs::path& full_path, WatchEventKind kind, Clock::time_point now) {
        if (!full_path.is_absolute()) {
            return;
        }
        const std::string key = utf8_of(full_path);
        auto it = pending_.find(key);
        if (it != pending_.end()) {
            it->second.last_seen = now;
            // Preserve Created if the file was created and then written within the same debounce window.
            if (it->second.kind != WatchEventKind::Created) {
                it->second.kind = kind;
            }
            return;
        }
        if (pending_.size() >= kMaxPendingEvents) {
            return;
        }
        pending_.emplace(key, Entry{full_path, kind, now});
    }

    bool empty() const { return pending_.empty(); }

    int next_wait_ms(Clock::time_point now) const {
        if (pending_.empty()) {
            return 50;
        }
        auto earliest_ready = Clock::time_point::max();
        for (const auto& [key, entry] : pending_) {
            (void)key;
            const auto ready_at = entry.last_seen + window_;
            if (ready_at < earliest_ready) {
                earliest_ready = ready_at;
            }
        }
        if (earliest_ready <= now) {
            return 1;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(earliest_ready - now).count();
        return static_cast<int>(std::clamp<long long>(remaining, 1, 25));
    }

    void flush_ready(Clock::time_point now, const WatchCallback& callback) {
        std::vector<std::string> ready_keys;
        ready_keys.reserve(pending_.size());
        for (const auto& [key, entry] : pending_) {
            if (now - entry.last_seen >= window_) {
                ready_keys.push_back(key);
            }
        }
        for (const std::string& key : ready_keys) {
            auto it = pending_.find(key);
            if (it == pending_.end()) {
                continue;
            }
            const Entry entry = std::move(it->second);
            pending_.erase(it);

            // Re-verify right before emission so transient temp files or symlink swaps are never emitted.
            if (!is_regular_non_symlink(entry.path)) {
                continue;
            }
            if (callback) {
                WatchEvent ev;
                ev.absolute_path = key;
                ev.kind = entry.kind;
                ev.observed_at = now;
                callback(ev);
            }
        }
    }

private:
    struct Entry {
        fs::path path;
        WatchEventKind kind = WatchEventKind::Modified;
        Clock::time_point last_seen{};
    };

    std::chrono::milliseconds window_;
    std::unordered_map<std::string, Entry> pending_;
};

#if defined(__linux__)
bool set_fd_nonblock_cloexec(int fd) {
    const int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        return false;
    }
    const int fdfl = ::fcntl(fd, F_GETFD, 0);
    if (fdfl < 0 || ::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC) < 0) {
        return false;
    }
    return true;
}
#endif

}  // namespace

struct FolderWatcher::Impl {
    FolderWatcherOptions options;
    mutable std::mutex mutex;
    std::vector<fs::path> directories;
    WatchCallback callback;
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> running{false};
    std::thread worker;

#if defined(__linux__)
    int inotify_fd = -1;
    int wake_read_fd = -1;
    int wake_write_fd = -1;
    std::unordered_map<int, fs::path> wd_to_dir;

    void close_linux_fds() {
        if (inotify_fd >= 0) {
            ::close(inotify_fd);
            inotify_fd = -1;
        }
        if (wake_read_fd >= 0) {
            ::close(wake_read_fd);
            wake_read_fd = -1;
        }
        if (wake_write_fd >= 0) {
            ::close(wake_write_fd);
            wake_write_fd = -1;
        }
        wd_to_dir.clear();
    }

    void run_linux() {
        DebounceQueue queue(options.debounce_window);
        alignas(struct inotify_event) std::uint8_t buffer[8192];

        while (!stop_requested.load(std::memory_order_acquire)) {
            struct pollfd pfds[2]{};
            pfds[0].fd = wake_read_fd;
            pfds[0].events = POLLIN;
            pfds[1].fd = inotify_fd;
            pfds[1].events = POLLIN;

            const int timeout_ms = queue.next_wait_ms(Clock::now());
            const int rc = ::poll(pfds, 2, timeout_ms);
            if (rc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }

            if (stop_requested.load(std::memory_order_acquire) || (pfds[0].revents & POLLIN) != 0) {
                break;
            }

            if ((pfds[1].revents & POLLIN) != 0) {
                for (;;) {
                    const ssize_t bytes_read = ::read(inotify_fd, buffer, sizeof(buffer));
                    if (bytes_read <= 0) {
                        if (bytes_read < 0 && errno == EINTR) {
                            continue;
                        }
                        break;
                    }
                    const auto now = Clock::now();
                    std::size_t offset = 0;
                    const std::size_t total = static_cast<std::size_t>(bytes_read);
                    while (offset + sizeof(struct inotify_event) <= total) {
                        struct inotify_event ev{};
                        std::memcpy(&ev, buffer + offset, sizeof(ev));
                        offset += sizeof(ev);
                        if (ev.len > total - offset) {
                            break;
                        }
                        const char* raw_name = reinterpret_cast<const char*>(buffer + offset);
                        const std::size_t name_len = ::strnlen(raw_name, ev.len);
                        offset += ev.len;

                        if ((ev.mask & IN_ISDIR) != 0 || name_len == 0) {
                            continue;
                        }
                        const std::string_view name(raw_name, name_len);
                        if (!is_valid_child_filename(name)) {
                            continue;
                        }
                        const auto dir_it = wd_to_dir.find(ev.wd);
                        if (dir_it == wd_to_dir.end()) {
                            continue;
                        }
                        const fs::path full_path = dir_it->second / path_of_utf8(name);
                        if (!is_regular_non_symlink(full_path)) {
                            continue;
                        }
                        const WatchEventKind kind =
                            ((ev.mask & (IN_CREATE | IN_MOVED_TO)) != 0) ? WatchEventKind::Created
                                                                         : WatchEventKind::Modified;
                        queue.record(full_path, kind, now);
                    }
                }
            }

            queue.flush_ready(Clock::now(), callback);
        }

        running.store(false, std::memory_order_release);
    }
#elif defined(_WIN32)
    struct WinWatch {
        fs::path dir;
        HANDLE dir_handle = INVALID_HANDLE_VALUE;
        HANDLE event_handle = nullptr;
        OVERLAPPED overlapped{};
        std::vector<DWORD> buffer;
        bool armed = false;
    };

    HANDLE stop_event = nullptr;
    std::vector<WinWatch> win_watches;

    void close_win_handles() {
        for (WinWatch& w : win_watches) {
            if (w.dir_handle != INVALID_HANDLE_VALUE) {
                ::CancelIoEx(w.dir_handle, &w.overlapped);
                ::CloseHandle(w.dir_handle);
                w.dir_handle = INVALID_HANDLE_VALUE;
            }
            if (w.event_handle != nullptr) {
                ::CloseHandle(w.event_handle);
                w.event_handle = nullptr;
            }
        }
        win_watches.clear();
        if (stop_event != nullptr) {
            ::CloseHandle(stop_event);
            stop_event = nullptr;
        }
    }

    static bool arm_win_watch(WinWatch& w) {
        ::ResetEvent(w.event_handle);
        w.overlapped = OVERLAPPED{};
        w.overlapped.hEvent = w.event_handle;
        const DWORD filter =
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
        const DWORD buffer_bytes = static_cast<DWORD>(w.buffer.size() * sizeof(DWORD));
        const BOOL ok = ::ReadDirectoryChangesW(w.dir_handle, w.buffer.data(), buffer_bytes,
                                                FALSE, filter, nullptr, &w.overlapped, nullptr);
        w.armed = (ok != 0);
        return w.armed;
    }

    void run_win() {
        DebounceQueue queue(options.debounce_window);

        std::vector<HANDLE> wait_handles;
        wait_handles.reserve(1 + win_watches.size());
        wait_handles.push_back(stop_event);
        for (const WinWatch& w : win_watches) {
            wait_handles.push_back(w.event_handle);
        }

        while (!stop_requested.load(std::memory_order_acquire)) {
            const DWORD timeout_ms = static_cast<DWORD>(queue.next_wait_ms(Clock::now()));
            const DWORD wait_rc = ::WaitForMultipleObjects(static_cast<DWORD>(wait_handles.size()),
                                                           wait_handles.data(), FALSE, timeout_ms);
            if (wait_rc == WAIT_OBJECT_0 || stop_requested.load(std::memory_order_acquire)) {
                break;
            }
            if (wait_rc > WAIT_OBJECT_0 && wait_rc < WAIT_OBJECT_0 + wait_handles.size()) {
                const std::size_t idx = static_cast<std::size_t>(wait_rc - WAIT_OBJECT_0 - 1);
                WinWatch& w = win_watches[idx];
                DWORD bytes_transferred = 0;
                if (::GetOverlappedResult(w.dir_handle, &w.overlapped, &bytes_transferred, FALSE) &&
                    bytes_transferred > 0) {
                    const auto now = Clock::now();
                    const auto* raw_bytes = reinterpret_cast<const std::uint8_t*>(w.buffer.data());
                    std::size_t offset = 0;
                    while (offset + sizeof(FILE_NOTIFY_INFORMATION) <= bytes_transferred) {
                        FILE_NOTIFY_INFORMATION info{};
                        std::memcpy(&info, raw_bytes + offset, sizeof(info));
                        const std::size_t name_off = offset + offsetof(FILE_NOTIFY_INFORMATION, FileName);
                        if (info.FileNameLength <= bytes_transferred - name_off &&
                            (info.FileNameLength % sizeof(wchar_t)) == 0) {
                            const std::size_t wchars = info.FileNameLength / sizeof(wchar_t);
                            std::wstring wname(wchars, L'\0');
                            if (wchars > 0) {
                                std::memcpy(wname.data(), raw_bytes + name_off, info.FileNameLength);
                            }
                            const fs::path rel_path(wname);
                            const std::string name_utf8 = utf8_of(rel_path);
                            if (is_valid_child_filename(name_utf8)) {
                                const fs::path full_path = w.dir / rel_path;
                                if (is_regular_non_symlink(full_path)) {
                                    if (info.Action == FILE_ACTION_ADDED ||
                                        info.Action == FILE_ACTION_RENAMED_NEW_NAME) {
                                        queue.record(full_path, WatchEventKind::Created, now);
                                    } else if (info.Action == FILE_ACTION_MODIFIED) {
                                        queue.record(full_path, WatchEventKind::Modified, now);
                                    }
                                }
                            }
                        }
                        if (info.NextEntryOffset == 0 || info.NextEntryOffset > bytes_transferred - offset) {
                            break;
                        }
                        offset += info.NextEntryOffset;
                    }
                }
                arm_win_watch(w);
            }
            queue.flush_ready(Clock::now(), callback);
        }

        running.store(false, std::memory_order_release);
    }
#endif
};

FolderWatcher::FolderWatcher(FolderWatcherOptions options) : impl_(std::make_unique<Impl>()) {
    if (options.max_directories == 0 || options.max_directories > kMaxWatchedDirectories) {
        options.max_directories = kMaxWatchedDirectories;
    }
    if (options.debounce_window < kMinDebounceWindow) {
        options.debounce_window = kMinDebounceWindow;
    } else if (options.debounce_window > kMaxDebounceWindow) {
        options.debounce_window = kMaxDebounceWindow;
    }
    impl_->options = options;
}

FolderWatcher::~FolderWatcher() { stop(); }

bool FolderWatcher::add_directory(const fs::path& directory, std::string& error) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->running.load(std::memory_order_acquire)) {
        error = "cannot add directories while folder watcher is running";
        return false;
    }
    fs::path normalized;
    if (!validate_watch_directory(directory, normalized, error)) {
        return false;
    }
    const std::string normalized_utf8 = utf8_of(normalized);
    for (const fs::path& existing : impl_->directories) {
        if (utf8_of(existing) == normalized_utf8) {
            return true;  // Already registered; deduplicate cleanly.
        }
    }
    if (impl_->directories.size() >= impl_->options.max_directories) {
        error = "watched directory limit exceeded (max " + std::to_string(impl_->options.max_directories) + ")";
        return false;
    }
    impl_->directories.push_back(std::move(normalized));
    return true;
}

bool FolderWatcher::start(WatchCallback callback, std::string& error) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->options.enabled) {
        error = "folder watcher is disabled (opt-in required)";
        return false;
    }
    if (impl_->running.load(std::memory_order_acquire)) {
        error = "folder watcher is already running";
        return false;
    }
    if (!callback) {
        error = "folder watcher callback is empty";
        return false;
    }
    if (impl_->directories.empty()) {
        error = "no watch directories configured";
        return false;
    }

#if defined(__linux__)
    int pipe_fds[2] = {-1, -1};
    if (::pipe(pipe_fds) != 0) {
        error = std::string("pipe failed: ") + std::strerror(errno);
        return false;
    }
    if (!set_fd_nonblock_cloexec(pipe_fds[0]) || !set_fd_nonblock_cloexec(pipe_fds[1])) {
        const int err = errno;
        ::close(pipe_fds[0]);
        ::close(pipe_fds[1]);
        error = std::string("fcntl failed on wake pipe: ") + std::strerror(err);
        return false;
    }

    const int ifd = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) {
        const int err = errno;
        ::close(pipe_fds[0]);
        ::close(pipe_fds[1]);
        error = std::string("inotify_init1 failed: ") + std::strerror(err);
        return false;
    }

    impl_->wake_read_fd = pipe_fds[0];
    impl_->wake_write_fd = pipe_fds[1];
    impl_->inotify_fd = ifd;
    impl_->wd_to_dir.clear();

    const std::uint32_t watch_mask =
        IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_MODIFY | IN_DONT_FOLLOW | IN_ONLYDIR;
    for (const fs::path& dir : impl_->directories) {
        const int wd = ::inotify_add_watch(ifd, dir.c_str(), watch_mask);
        if (wd < 0) {
            const int err = errno;
            impl_->close_linux_fds();
            error = "inotify_add_watch failed for " + utf8_of(dir) + ": " + std::strerror(err);
            return false;
        }
        impl_->wd_to_dir.emplace(wd, dir);
    }

    impl_->callback = std::move(callback);
    impl_->stop_requested.store(false, std::memory_order_release);
    impl_->running.store(true, std::memory_order_release);
    impl_->worker = std::thread([impl = impl_.get()] { impl->run_linux(); });
    return true;
#elif defined(_WIN32)
    impl_->stop_event = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (impl_->stop_event == nullptr) {
        error = "CreateEventW failed (" + std::to_string(::GetLastError()) + ")";
        return false;
    }

    impl_->win_watches.clear();
    impl_->win_watches.reserve(impl_->directories.size());
    for (const fs::path& dir : impl_->directories) {
        Impl::WinWatch w;
        w.dir = dir;
        w.buffer.resize(4096);
        w.dir_handle = ::CreateFileW(
            dir.c_str(), FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (w.dir_handle == INVALID_HANDLE_VALUE) {
            const DWORD err = ::GetLastError();
            impl_->close_win_handles();
            error = "CreateFileW failed for " + utf8_of(dir) + " (" + std::to_string(err) + ")";
            return false;
        }
        BY_HANDLE_FILE_INFORMATION fi{};
        if (!::GetFileInformationByHandle(w.dir_handle, &fi) ||
            (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            ::CloseHandle(w.dir_handle);
            impl_->close_win_handles();
            error = "refusing to watch symlink or non-directory: " + utf8_of(dir);
            return false;
        }
        w.event_handle = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (w.event_handle == nullptr) {
            const DWORD err = ::GetLastError();
            ::CloseHandle(w.dir_handle);
            impl_->close_win_handles();
            error = "CreateEventW failed (" + std::to_string(err) + ")";
            return false;
        }
        impl_->win_watches.push_back(std::move(w));
    }

    for (Impl::WinWatch& w : impl_->win_watches) {
        if (!Impl::arm_win_watch(w)) {
            const DWORD err = ::GetLastError();
            impl_->close_win_handles();
            error = "ReadDirectoryChangesW failed (" + std::to_string(err) + ")";
            return false;
        }
    }

    impl_->callback = std::move(callback);
    impl_->stop_requested.store(false, std::memory_order_release);
    impl_->running.store(true, std::memory_order_release);
    impl_->worker = std::thread([impl = impl_.get()] { impl->run_win(); });
    return true;
#else
    (void)callback;
    error = "folder watcher is not supported on this platform";
    return false;
#endif
}

void FolderWatcher::stop() {
    std::thread to_join;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->stop_requested.store(true, std::memory_order_release);
#if defined(__linux__)
        if (impl_->wake_write_fd >= 0) {
            const std::uint8_t byte = 1;
            const ssize_t ignored = ::write(impl_->wake_write_fd, &byte, 1);
            (void)ignored;
        }
#elif defined(_WIN32)
        if (impl_->stop_event != nullptr) {
            ::SetEvent(impl_->stop_event);
        }
#endif
        if (impl_->worker.joinable()) {
            to_join = std::move(impl_->worker);
        }
    }

    if (to_join.joinable()) {
        to_join.join();
    }

    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->running.store(false, std::memory_order_release);
#if defined(__linux__)
    impl_->close_linux_fds();
#elif defined(_WIN32)
    impl_->close_win_handles();
#endif
}

bool FolderWatcher::enabled() const { return impl_->options.enabled; }

bool FolderWatcher::running() const { return impl_->running.load(std::memory_order_acquire); }

std::size_t FolderWatcher::watched_directory_count() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->directories.size();
}

std::vector<std::string> FolderWatcher::watched_directories() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    std::vector<std::string> out;
    out.reserve(impl_->directories.size());
    for (const fs::path& dir : impl_->directories) {
        out.push_back(utf8_of(dir));
    }
    return out;
}

}  // namespace mie::service
