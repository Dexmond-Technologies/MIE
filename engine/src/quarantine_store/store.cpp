// The quarantine store (mie/quarantine.hpp): the parts every system shares. The system steps are
// in platform_posix.cpp and platform_win.cpp.
#include "mie/quarantine.hpp"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <map>
#include <span>
#include <string>
#include <system_error>
#include <utility>

#include <nlohmann/json.hpp>

#include "mie/hash.hpp"
#include "mie/io.hpp"
#include "platform.hpp"

namespace mie::quarantine {

namespace {

namespace fs = std::filesystem;
using nlohmann::json;

constexpr std::uint8_t kXorKey = 0xA5;  // the reference's (quarantine.py XOR_KEY)
constexpr std::size_t kChunk = 1024 * 1024;
constexpr std::uintmax_t kMaxMetaBytes = 64 * 1024;

std::string utf8_of(const fs::path& path) {
    const std::u8string text = path.u8string();
    return std::string(text.begin(), text.end());
}

fs::path path_of_utf8(const std::string& text) {
    std::u8string utf8;
    utf8.reserve(text.size());
    for (const char c : text) {
        utf8.push_back(static_cast<char8_t>(c));
    }
    return fs::path(utf8);
}

bool is_sha256_hex(const std::string& text) {
    return text.size() == 64 &&
           std::all_of(text.begin(), text.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

void xor_in_place(std::span<std::uint8_t> bytes) {
    for (std::uint8_t& b : bytes) {
        b = static_cast<std::uint8_t>(b ^ kXorKey);
    }
}

json meta_of(const Item& item) {
    return json{{"v", 1},
                {"id", item.id},
                {"original_path", item.original_path},
                {"sha256", item.sha256},
                {"size", item.size},
                {"quarantined_at", item.quarantined_at},
                {"verdict", item.verdict},
                {"score", item.score}};
}

// Reads <id>.json strictly. False with `why` when it is missing, too large or not as written.
bool read_meta(const fs::path& path, const std::string& id, Item& out, std::string& why) {
    std::error_code ec;
    const std::uintmax_t size = fs::file_size(path, ec);
    if (ec) {
        why = "its record is missing";
        return false;
    }
    if (size > kMaxMetaBytes) {
        why = "its record is too large";
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const json j = json::parse(text, nullptr, false);
    if (j.is_discarded() || !j.is_object() || j.value("v", 0) != 1 || j.value("id", std::string()) != id ||
        !j.contains("original_path") || !j["original_path"].is_string() || !j.contains("sha256") ||
        !j["sha256"].is_string() || !is_sha256_hex(j["sha256"].get<std::string>()) || !j.contains("size") ||
        !j["size"].is_number_unsigned()) {
        why = "its record cannot be read";
        return false;
    }
    out.id = id;
    out.original_path = j["original_path"].get<std::string>();
    out.sha256 = j["sha256"].get<std::string>();
    out.size = j["size"].get<std::uint64_t>();
    out.quarantined_at = j.value("quarantined_at", std::string());
    out.verdict = j.value("verdict", std::string());
    out.score = j.value("score", 0);
    return true;
}

// Writes `bytes` as a new store file at `final_path` (exclusive temporary name, then a rename that
// never replaces). False with `error`; nothing is left behind then.
bool write_store_file(const fs::path& final_path, std::span<const std::uint8_t> bytes, std::string& error) {
    const fs::path temporary = fs::path(final_path).concat(".tmp");
    bool exists = false;
    std::unique_ptr<platform::NewFile> file = platform::create_store_file(temporary, exists, error);
    if (!file) {
        return false;
    }
    if (!file->write(bytes, error)) {
        file->abandon();
        return false;
    }
    if (!file->finish(error)) {
        std::string ignored;
        platform::remove_store_file(temporary, ignored);
        return false;
    }
    if (!platform::rename_no_replace(temporary, final_path, error)) {
        std::string ignored;
        platform::remove_store_file(temporary, ignored);
        return false;
    }
    return true;
}

}  // namespace

bool valid_id(std::string_view id) {
    return id.size() == 16 &&
           std::all_of(id.begin(), id.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

fs::path default_directory(std::string& error) {
#ifdef _WIN32
    const wchar_t* local = ::_wgetenv(L"LOCALAPPDATA");
    if (local == nullptr || *local == L'\0') {
        error = "LOCALAPPDATA is not set";
        return {};
    }
    return fs::path(local) / L"DexmondMIE" / L"quarantine";
#else
    const char* data_home = std::getenv("XDG_DATA_HOME");
    if (data_home != nullptr && *data_home == '/') {
        return fs::path(data_home) / "dexmond-mie" / "quarantine";
    }
    const char* home = std::getenv("HOME");
    if (home == nullptr || *home != '/') {
        error = "neither XDG_DATA_HOME nor HOME is set";
        return {};
    }
    return fs::path(home) / ".local" / "share" / "dexmond-mie" / "quarantine";
#endif
}

std::unique_ptr<Store> Store::open(const fs::path& directory, std::string& error) {
    if (directory.empty() || !directory.is_absolute()) {
        error = "the quarantine folder is not an absolute path";
        return nullptr;
    }
    std::error_code ec;
    fs::create_directories(directory.parent_path(), ec);  // the user's own data folder; its rights as they are
    if (!platform::ensure_private_directory(directory, error)) {
        return nullptr;
    }
    return std::unique_ptr<Store>(new Store(directory));
}

bool Store::add(const fs::path& path, const std::string& expected_sha256, const std::string& verdict, int score,
                Item& out, std::string& error) {
    if (!is_sha256_hex(expected_sha256)) {
        error = "the scanned SHA-256 is not 64 lower-case hex characters";
        return false;
    }
    io::IoError io_error;
    const std::unique_ptr<io::File> file = io::open_regular(path, io_error);
    if (!file) {
        error = std::string("it cannot be quarantined: ") + io::to_string(io_error.code);
        return false;
    }
    // Before any byte is copied: nobody may write to it until it is removed (Windows); what must
    // not change is recorded (elsewhere). A file someone holds open for writing is refused here.
    const std::unique_ptr<platform::OriginalGuard> guard = platform::guard_original(*file, path, error);
    if (!guard) {
        return false;
    }
    Item item;
    if (!platform::random_hex(8, item.id, error)) {
        return false;
    }
    const fs::path data_final = directory_ / (item.id + ".qtn");
    const fs::path data_temporary = fs::path(data_final).concat(".tmp");
    const fs::path meta_final = directory_ / (item.id + ".json");
    bool exists = false;
    std::unique_ptr<platform::NewFile> data = platform::create_store_file(data_temporary, exists, error);
    if (!data) {
        return false;
    }

    // One pass: hash the original's bytes and write them XOR-ed into the store.
    TripleHasher hasher;
    if (!hasher.ok()) {
        data->abandon();
        error = "the hash library failed";
        return false;
    }
    std::vector<std::uint8_t> chunk(kChunk);
    std::uint64_t done = 0;
    for (;;) {
        const std::int64_t got = file->read_at(done, chunk, io_error);
        if (got < 0) {
            data->abandon();
            error = std::string("reading it failed: ") + io::to_string(io_error.code);
            return false;
        }
        if (got == 0) {
            break;
        }
        const std::span<std::uint8_t> part(chunk.data(), static_cast<std::size_t>(got));
        hasher.update(part);
        xor_in_place(part);
        if (!data->write(part, error)) {
            data->abandon();
            return false;
        }
        done += static_cast<std::uint64_t>(got);
    }
    const Hashes hashes = hasher.finish();
    if (hashes.sha256 != expected_sha256) {
        data->abandon();
        error = "the file is not the one that was scanned (its SHA-256 is now " + hashes.sha256 + "); it was left in place";
        return false;
    }
    if (!data->finish(error)) {
        std::string ignored;
        platform::remove_store_file(data_temporary, ignored);
        return false;
    }

    // The folder as it really is now (links resolved), so that a restore later refuses only links
    // that appear after this (S6-1); as given when it cannot be resolved.
    const fs::path recorded = platform::resolved(path);
    item.original_path = utf8_of(recorded.empty() ? path : recorded);
    item.sha256 = hashes.sha256;
    item.size = done;
    item.quarantined_at = platform::utc_now();
    item.verdict = verdict;
    item.score = score;
    const std::string meta = meta_of(item).dump(2, ' ', true, json::error_handler_t::replace) + "\n";

    // S6-2: both item files complete and in place BEFORE the original is removed.
    std::string ignored;
    if (!platform::rename_no_replace(data_temporary, data_final, error)) {
        platform::remove_store_file(data_temporary, ignored);
        return false;
    }
    if (!write_store_file(meta_final, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(meta.data()),
                                                                     meta.size()),
                          error)) {
        platform::remove_store_file(data_final, ignored);
        return false;
    }
    if (!guard->remove(item.removal, error)) {
        platform::remove_store_file(data_final, ignored);
        platform::remove_store_file(meta_final, ignored);
        error = "the original was left in place: " + error;
        return false;
    }
    out = std::move(item);
    return true;
}

std::vector<Item> Store::list() const {
    // id -> which of its two files are there
    std::map<std::string, std::pair<bool, bool>> seen;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(directory_, ec)) {
        const std::string name = utf8_of(entry.path().filename());
        if (name.size() == 16 + 4 && name.compare(16, 4, ".qtn") == 0 && valid_id(name.substr(0, 16))) {
            seen[name.substr(0, 16)].first = true;
        } else if (name.size() == 16 + 5 && name.compare(16, 5, ".json") == 0 && valid_id(name.substr(0, 16))) {
            seen[name.substr(0, 16)].second = true;
        }
    }
    std::vector<Item> items;
    for (const auto& [id, files] : seen) {
        Item item;
        item.id = id;
        std::string why;
        if (!files.second) {
            item.damaged = true;
            item.damage = "its record is missing";
        } else if (!read_meta(directory_ / (id + ".json"), id, item, why)) {
            item.damaged = true;
            item.damage = why;
        } else if (!files.first) {
            item.damaged = true;
            item.damage = "its stored bytes are missing";
        }
        items.push_back(std::move(item));
    }
    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) {
        return a.quarantined_at != b.quarantined_at ? a.quarantined_at > b.quarantined_at : a.id < b.id;
    });
    return items;
}

bool Store::restore(const std::string& id, fs::path& restored_to, std::string& error) {
    if (!valid_id(id)) {
        error = "not a quarantine id";
        return false;
    }
    Item item;
    std::string why;
    if (!read_meta(directory_ / (id + ".json"), id, item, why)) {
        error = "item " + id + " cannot be restored: " + why;
        return false;
    }
    io::IoError io_error;
    const std::unique_ptr<io::File> stored = io::open_regular(directory_ / (id + ".qtn"), io_error);
    if (!stored) {
        error = "item " + id + " cannot be restored: its stored bytes cannot be opened (" + io::to_string(io_error.code) +
                ")";
        return false;
    }
    fs::path created;
    std::unique_ptr<platform::NewFile> target = platform::create_restore_target(path_of_utf8(item.original_path), created, error);
    if (!target) {
        return false;
    }
    TripleHasher hasher;
    std::vector<std::uint8_t> chunk(kChunk);
    std::uint64_t done = 0;
    for (;;) {
        const std::int64_t got = stored->read_at(done, chunk, io_error);
        if (got < 0) {
            target->abandon();
            error = std::string("reading the stored bytes failed: ") + io::to_string(io_error.code);
            return false;
        }
        if (got == 0) {
            break;
        }
        const std::span<std::uint8_t> part(chunk.data(), static_cast<std::size_t>(got));
        xor_in_place(part);
        hasher.update(part);
        if (!target->write(part, error)) {
            target->abandon();
            return false;
        }
        done += static_cast<std::uint64_t>(got);
    }
    const Hashes hashes = hasher.finish();
    if (!hasher.ok() || hashes.sha256 != item.sha256 || done != item.size) {
        target->abandon();
        error = "the stored bytes are not the quarantined file's (SHA-256 " + hashes.sha256 + "); nothing was restored";
        return false;
    }
    if (!target->finish(error)) {
        return false;
    }
    restored_to = created;
    std::string ignored;
    platform::remove_store_file(directory_ / (id + ".qtn"), ignored);
    platform::remove_store_file(directory_ / (id + ".json"), ignored);
    return true;
}

bool Store::remove(const std::string& id, std::string& error) {
    if (!valid_id(id)) {
        error = "not a quarantine id";
        return false;
    }
    std::error_code ec;
    const bool had_data = fs::exists(fs::symlink_status(directory_ / (id + ".qtn"), ec));
    const bool had_meta = fs::exists(fs::symlink_status(directory_ / (id + ".json"), ec));
    if (!had_data && !had_meta) {
        error = "no quarantine item " + id;
        return false;
    }
    if (!platform::remove_store_file(directory_ / (id + ".qtn"), error) ||
        !platform::remove_store_file(directory_ / (id + ".json"), error)) {
        return false;
    }
    return true;
}

}  // namespace mie::quarantine
