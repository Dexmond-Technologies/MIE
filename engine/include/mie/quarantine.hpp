// Quarantine (S6; design S-8, S-9, S-13, D-6; reviewer's conditions S6-1..S6-4, B-4726).
//
// The service moves a file into the user's own quarantine folder only when the user asks and
// confirms; nothing is quarantined automatically. The folder is owner-only (Windows: a protected
// access list naming only the user; Linux: 0700) and is refused if it is a link or junction.
// Each item is two files: <id>.qtn (the bytes XOR 0xA5: NOT encrypted, only so that they are not
// run or found again by accident, as the reference does) and <id>.json (what it was). Every
// state file is created exclusively, never through a link, owner-only, then renamed into place.
//
// The recorded original path has its folder resolved at quarantine time, so a restore refuses only
// a link or junction that appeared afterwards.
//
// add: the file is opened once (links, junctions and special files refused), copied while
// hashed, and its SHA-256 must equal the one the user's scan reported; both item files are
// complete and in place BEFORE the original is removed (S6-2), and the original is removed only
// if the path still names that same file. On any failure the copy is removed and the original
// left untouched. restore only restores, it never trusts (D-6): the file is created anew,
// exclusively, without following a link, in a parent folder that is not a link or junction
// (S6-1); an existing name gets ".restored", ".restored.1", ...; a parent folder that no longer
// exists is refused.
#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace mie::quarantine {

struct Item {
    std::string id;              // 16 lower-case hex characters
    std::string original_path;   // UTF-8
    std::string sha256;
    std::uint64_t size = 0;
    std::string quarantined_at;  // UTC, ISO 8601
    std::string verdict;         // what the user's scan said (for people)
    int score = 0;
    std::string removal;         // add only: how the original was removed (S6-4 on Windows)
    bool damaged = false;        // S6-3: one of its files missing or unreadable; reported, never dropped
    std::string damage;          // why, when damaged
};

// The user's quarantine folder: %LOCALAPPDATA%\DexmondMIE\quarantine on Windows,
// $XDG_DATA_HOME/dexmond-mie/quarantine (else ~/.local/share/dexmond-mie/quarantine) elsewhere.
// Empty with `error` when the environment does not say.
std::filesystem::path default_directory(std::string& error);

// True for exactly 16 lower-case hex characters (ids are checked before any path is built).
bool valid_id(std::string_view id);

class Store {
public:
    // Opens the quarantine folder, creating it owner-only if needed. nullptr with `error` when it
    // is a link or junction, not owned by the user only, or cannot be made.
    static std::unique_ptr<Store> open(const std::filesystem::path& directory, std::string& error);

    // Quarantines `path` if its bytes have the SHA-256 `expected_sha256` (lower-case hex).
    bool add(const std::filesystem::path& path, const std::string& expected_sha256, const std::string& verdict,
             int score, Item& out, std::string& error);

    // Every item, newest first; damaged ones included (S6-3).
    std::vector<Item> list() const;

    // Restores item `id`; `restored_to` names the file written. The item is removed only after.
    bool restore(const std::string& id, std::filesystem::path& restored_to, std::string& error);

    // Deletes item `id` (also a damaged one).
    bool remove(const std::string& id, std::string& error);

    const std::filesystem::path& directory() const { return directory_; }

private:
    explicit Store(std::filesystem::path directory) : directory_(std::move(directory)) {}
    std::filesystem::path directory_;
};

}  // namespace mie::quarantine
