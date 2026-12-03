// The quarantine store's system steps on Linux and other POSIX systems (platform.hpp).
#include "platform.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <system_error>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace mie::quarantine::platform {

namespace {

namespace fs = std::filesystem;

std::string errno_text(const char* what, int code) { return std::string(what) + ": " + std::strerror(code); }

class FdFile final : public NewFile {
public:
    // `directory_fd` (owned, may be -1) and `name` locate the file for abandon(); else `path` does.
    FdFile(int fd, int directory_fd, std::string name, fs::path path)
        : fd_(fd), directory_fd_(directory_fd), name_(std::move(name)), path_(std::move(path)) {}
    ~FdFile() override {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        if (directory_fd_ >= 0) {
            ::close(directory_fd_);
        }
    }
    FdFile(const FdFile&) = delete;
    FdFile& operator=(const FdFile&) = delete;

    bool write(std::span<const std::uint8_t> bytes, std::string& error) override {
        std::size_t done = 0;
        while (done < bytes.size()) {
            const ssize_t wrote = ::write(fd_, bytes.data() + done, bytes.size() - done);
            if (wrote < 0) {
                if (errno == EINTR) continue;
                error = errno_text("write", errno);
                return false;
            }
            done += static_cast<std::size_t>(wrote);
        }
        return true;
    }

    bool finish(std::string& error) override {
        if (::fsync(fd_) != 0) {
            error = errno_text("fsync", errno);
            abandon();
            return false;
        }
        const int fd = fd_;
        fd_ = -1;
        if (::close(fd) != 0) {
            error = errno_text("close", errno);
            unlink_it();
            return false;
        }
        return true;
    }

    void abandon() override {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        unlink_it();
    }

private:
    void unlink_it() {
        if (directory_fd_ >= 0) {
            ::unlinkat(directory_fd_, name_.c_str(), 0);
        } else {
            ::unlink(path_.c_str());
        }
    }
    int fd_;
    int directory_fd_;
    std::string name_;
    fs::path path_;
};

class PosixGuard final : public OriginalGuard {
public:
    PosixGuard(int directory_fd, std::string name, struct stat before)
        : directory_fd_(directory_fd), name_(std::move(name)), before_(before) {}
    ~PosixGuard() override { ::close(directory_fd_); }
    PosixGuard(const PosixGuard&) = delete;
    PosixGuard& operator=(const PosixGuard&) = delete;

    bool remove(std::string& how, std::string& error) override {
        // The name must still name the same file, unchanged since the copy began: same device and
        // inode, same size, same change time. A narrow window remains between this check and the
        // unlink; only a program of the user's own account can use it (the account boundary).
        struct stat now {};
        if (::fstatat(directory_fd_, name_.c_str(), &now, AT_SYMLINK_NOFOLLOW) != 0) {
            error = errno_text("the file is no longer there", errno);
            return false;
        }
        if (now.st_dev != before_.st_dev || now.st_ino != before_.st_ino) {
            error = "the path names another file now";
            return false;
        }
        if (now.st_size != before_.st_size || now.st_ctim.tv_sec != before_.st_ctim.tv_sec ||
            now.st_ctim.tv_nsec != before_.st_ctim.tv_nsec) {
            error = "the file was changed while it was being quarantined";
            return false;
        }
        if (::unlinkat(directory_fd_, name_.c_str(), 0) != 0) {
            error = errno_text("unlink", errno);
            return false;
        }
        how = "unlink in its folder";
        return true;
    }

private:
    int directory_fd_;
    std::string name_;
    struct stat before_;
};

// Opens every folder of `directory` from the root without following a link (S6-1). -1 with `error`.
int open_folder_without_links(const fs::path& directory, std::string& error) {
    if (!directory.is_absolute()) {
        error = "not an absolute path";
        return -1;
    }
    int fd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        error = errno_text("open /", errno);
        return -1;
    }
    for (const fs::path& part : directory.relative_path()) {
        const std::string name = part.string();
        if (name.empty() || name == ".") continue;
        if (name == "..") {
            ::close(fd);
            error = "the path climbs with ..";
            return -1;
        }
        const int next = ::openat(fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        const int code = errno;
        ::close(fd);
        if (next < 0) {
            if (code == ENOENT) {
                error = "the folder " + directory.string() + " no longer exists";
            } else if (code == ELOOP || code == ENOTDIR) {
                error = "a part of " + directory.string() + " is a link or not a folder (" + name + ")";
            } else {
                error = errno_text(("open " + name).c_str(), code);
            }
            return -1;
        }
        fd = next;
    }
    return fd;
}

}  // namespace

bool ensure_private_directory(const fs::path& directory, std::string& error) {
    if (::mkdir(directory.c_str(), 0700) != 0 && errno != EEXIST) {
        error = errno_text("mkdir", errno);
        return false;
    }
    struct stat st {};
    if (::lstat(directory.c_str(), &st) != 0) {
        error = errno_text("lstat", errno);
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        error = "the quarantine folder is a link or not a folder";
        return false;
    }
    if (st.st_uid != ::geteuid()) {
        error = "the quarantine folder belongs to another account";
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        error = "the quarantine folder is open to other accounts";
        return false;
    }
    return true;
}

std::unique_ptr<NewFile> create_store_file(const fs::path& path, bool& exists, std::string& error) {
    exists = false;
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        exists = errno == EEXIST;
        error = errno_text("create", errno);
        return nullptr;
    }
    return std::make_unique<FdFile>(fd, -1, std::string(), path);
}

bool rename_no_replace(const fs::path& from, const fs::path& to, std::string& error) {
#ifdef SYS_renameat2
    if (::syscall(SYS_renameat2, AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), 1u /* RENAME_NOREPLACE */) == 0) {
        return true;
    }
    if (errno != ENOSYS && errno != EINVAL) {
        error = errno_text("rename", errno);
        return false;
    }
#endif
    // Without renameat2: a hard link fails on an existing name; then the temporary name goes.
    if (::link(from.c_str(), to.c_str()) != 0) {
        error = errno_text("link", errno);
        return false;
    }
    ::unlink(from.c_str());
    return true;
}

bool remove_store_file(const fs::path& path, std::string& error) {
    if (::unlink(path.c_str()) != 0 && errno != ENOENT) {
        error = errno_text("unlink", errno);
        return false;
    }
    return true;
}

std::unique_ptr<OriginalGuard> guard_original(io::File& file, const fs::path& path, std::string& error) {
    struct stat before {};
    if (::fstat(static_cast<int>(file.native_handle()), &before) != 0) {
        error = errno_text("fstat", errno);
        return nullptr;
    }
    const int directory_fd = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory_fd < 0) {
        error = errno_text("open its folder", errno);
        return nullptr;
    }
    return std::make_unique<PosixGuard>(directory_fd, path.filename().string(), before);
}

std::unique_ptr<NewFile> create_restore_target(const fs::path& original, fs::path& created, std::string& error) {
    const std::string name = original.filename().string();
    if (name.empty() || name == "." || name == "..") {
        error = "the recorded path has no file name";
        return nullptr;
    }
    const int directory_fd = open_folder_without_links(original.parent_path(), error);
    if (directory_fd < 0) {
        error = "nothing was restored: " + error;
        return nullptr;
    }
    // name, name.restored, name.restored.1, ...: never one that exists (file, link or dangling link).
    for (int attempt = 0; attempt < 1000; ++attempt) {
        const std::string candidate =
            attempt == 0 ? name : name + ".restored" + (attempt == 1 ? std::string() : "." + std::to_string(attempt - 1));
        const int fd = ::openat(directory_fd, candidate.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666);
        if (fd >= 0) {
            created = original.parent_path() / candidate;
            return std::make_unique<FdFile>(fd, directory_fd, candidate, created);
        }
        if (errno != EEXIST) {
            const int code = errno;
            ::close(directory_fd);
            error = errno_text("nothing was restored: create", code);
            return nullptr;
        }
    }
    ::close(directory_fd);
    error = "nothing was restored: no free name";
    return nullptr;
}

fs::path resolved(const fs::path& path) {
    std::error_code ec;
    const fs::path folder = fs::canonical(path.parent_path(), ec);
    return ec ? fs::path() : folder / path.filename();
}

std::string utc_now() {
    const std::time_t now = std::time(nullptr);
    std::tm parts{};
    ::gmtime_r(&now, &parts);
    char text[32];
    std::strftime(text, sizeof text, "%Y-%m-%dT%H:%M:%SZ", &parts);
    return text;
}

bool random_hex(std::size_t bytes, std::string& out, std::string& error) {
    std::ifstream in("/dev/urandom", std::ios::binary);
    std::vector<unsigned char> raw(bytes);
    if (!in.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()))) {
        error = "the system's random source cannot be read";
        return false;
    }
    static const char* digits = "0123456789abcdef";
    out.clear();
    for (const unsigned char b : raw) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return true;
}

}  // namespace mie::quarantine::platform
