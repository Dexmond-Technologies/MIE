// The system-specific steps of the quarantine store (platform_posix.cpp, platform_win.cpp).
// Not a public header.
#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string>

#include "mie/io.hpp"

namespace mie::quarantine::platform {

// Creates `directory` owner-only if it does not exist, then requires: a real folder (not a link
// or junction), owned by the user, no access for anyone else (Windows: a protected access list
// whose only entries name the user). False with `error` otherwise.
bool ensure_private_directory(const std::filesystem::path& directory, std::string& error);

// A file being written. finish() makes it durable and closes it; abandon() closes and deletes it.
class NewFile {
public:
    virtual ~NewFile() = default;
    virtual bool write(std::span<const std::uint8_t> bytes, std::string& error) = 0;
    virtual bool finish(std::string& error) = 0;
    virtual void abandon() = 0;
};

// A new owner-only file at `path` in the private store folder: created exclusively, never through
// a link. nullptr with `error` (and `exists` true when the name was taken).
std::unique_ptr<NewFile> create_store_file(const std::filesystem::path& path, bool& exists, std::string& error);

// Renames `from` to `to` in the store folder; fails rather than replace an existing `to`.
bool rename_no_replace(const std::filesystem::path& from, const std::filesystem::path& to, std::string& error);

// Removes a store file; a missing one is not an error.
bool remove_store_file(const std::filesystem::path& path, std::string& error);

// Before the copy (Windows): holds the original so that nobody can write to it until it is
// removed, and refuses a file someone has open for writing or without delete sharing (a "locked"
// file). Elsewhere: records what must not change (device, inode, change time, size).
class OriginalGuard {
public:
    virtual ~OriginalGuard() = default;
    // Removes the original: the path must still name the same, unchanged file. S6-4 on Windows:
    // POSIX-semantics delete, or (a volume without it, such as FAT) the classic delete on the
    // same handle; otherwise a refusal with the original untouched. `how` says which ran.
    virtual bool remove(std::string& how, std::string& error) = 0;
};
std::unique_ptr<OriginalGuard> guard_original(io::File& file, const std::filesystem::path& path, std::string& error);

// The restore target (S6-1): every folder of `original`'s parent path is a real folder (no link,
// no junction); the file is created exclusively, without following a link, as the name or, when
// taken, name.restored, name.restored.1, ... `created` names the file made. A parent that no
// longer exists is refused.
std::unique_ptr<NewFile> create_restore_target(const std::filesystem::path& original, std::filesystem::path& created,
                                               std::string& error);

// `path` with its folder resolved (links followed as they are NOW), for the record: the restore
// then refuses only links that appear later (S6-1). Empty when it cannot be resolved.
std::filesystem::path resolved(const std::filesystem::path& path);

// UTC now as "YYYY-MM-DDTHH:MM:SSZ".
std::string utc_now();

// `bytes` random bytes from the system as lower-case hex.
bool random_hex(std::size_t bytes, std::string& out, std::string& error);

}  // namespace mie::quarantine::platform
