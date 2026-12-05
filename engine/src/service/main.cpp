// mie-service: the per-user background service.
//
// It owns the local channel (no network listener) and enforces single instance. At start it
// reads the release's data (data/ next to the programs, or --data DIR) through
// worker::load_release_config and REFUSES TO START unless those bytes are exactly the data
// pinned into this build (mie/data_pins.hpp). Then it listens, and answers ping and status at
// once (engine "starting") while its own loop makes the first worker ready. It never
// parses an untrusted file itself: every scan runs in a confined mie-worker (worker::Host,
// pre-started one-shot workers, M-13), which gets the checked Config's strings, never a path to
// the data.
//
// Operations: ping, status, shutdown, scan {"path": absolute path} (INTERFACES.md section 3).
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <initializer_list>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <process.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "mie/channel/transport.hpp"
#include "mie/data_pins.hpp"
#include "mie/quarantine.hpp"
#include "mie/result.hpp"
#include "mie/version.hpp"
#include "mie/watch_manager.hpp"
#include "mie/worker.hpp"

namespace {

namespace fs = std::filesystem;
using nlohmann::json;

std::atomic<bool> g_stop{false};

extern "C" void on_signal(int) { g_stop.store(true); }

// Exit codes (also in usage()).
constexpr int kExitUsage = 2;
constexpr int kExitAlreadyRunning = 3;
constexpr int kExitHeldByOtherAccount = 5;
constexpr int kExitDataRefused = 7;
constexpr int kExitNoProgramFolder = 8;

// How the publisher cap's second check works on this system (reviewer's 2-A3, R-REV (d)).
#ifdef _WIN32
constexpr const char* kSignatureCheck =
    "Windows: WinVerifyTrust in the worker's AppContainer on the handed-over handle, empty path, bound to the "
    "scanned digest; online revocation not checked; Windows disallowed list (LocalMachine) consulted";
#else
constexpr const char* kSignatureCheck =
    "OpenSSL PKCS#7 verification of the scanned bytes against the pinned roots, in the worker; online "
    "revocation not checked";
#endif

// Longest path text accepted in a scan request (Windows' own limit for wide paths).
constexpr std::size_t kMaxPathText = 32767;
// A scan asked for while the engine is still starting waits at most this long for it.
constexpr auto kWaitForStart = std::chrono::seconds(120);
// How long the loop lets the first worker take before describe() is asked to decide (it then
// waits at most the worker host's own ready time-out).
constexpr auto kStartPatience = std::chrono::seconds(30);

long current_pid() {
#ifdef _WIN32
    return static_cast<long>(_getpid());
#else
    return static_cast<long>(::getpid());
#endif
}

// The folder this program was started from: the worker and data/ are found next to it.
fs::path program_directory(std::string& error) {
#ifdef _WIN32
    std::wstring buffer(32768, L'\0');
    const DWORD length = ::GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) {
        error = "GetModuleFileNameW failed (" + std::to_string(::GetLastError()) + ")";
        return {};
    }
    buffer.resize(length);
    return fs::path(buffer).parent_path();
#else
    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    if (ec) {
        error = "cannot read /proc/self/exe: " + ec.message();
        return {};
    }
    return self.parent_path();
#endif
}

std::string utf8_of(const fs::path& path) {
    const std::u8string text = path.u8string();
    return std::string(text.begin(), text.end());
}

enum class EngineState { Starting, Ready, Unavailable };

// The scan engine as the service holds it. Everything runs on the main thread: on Linux a
// worker is bound to the thread that started it (PR_SET_PDEATHSIG), so no other thread may
// start one.
struct ScanEngine {
    std::unique_ptr<mie::worker::Host> host;
    mie::worker::Description description;
    std::string why_unusable;  // printable, for status and for a refused scan
    EngineState state = EngineState::Starting;
    std::chrono::steady_clock::time_point started_at = std::chrono::steady_clock::now();

    EngineState settled() const { return state; }
    bool usable() const { return state == EngineState::Ready; }
};

// While starting: lets the worker host advance (never waiting) and, once a worker has described
// itself (or the patience is over), takes the description. Afterwards: keeps the pool filled.
void advance(ScanEngine& engine) {
    if (engine.state != EngineState::Starting) {
        engine.host->maintain();
        return;
    }
    engine.host->maintain();
    if (!engine.host->described() && std::chrono::steady_clock::now() - engine.started_at < kStartPatience) {
        return;
    }
    std::string error;
    if (engine.host->describe(engine.description, error)) {
        if (engine.description.usable) {
            engine.state = EngineState::Ready;
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() -
                                                                                  engine.started_at);
            std::fprintf(stderr, "mie-service: scan engine ready after %lld ms\n", static_cast<long long>(ms.count()));
            return;
        }
        engine.why_unusable = mie::worker::printable(engine.description.why_unusable);
    } else {
        engine.why_unusable = mie::worker::printable(error);
    }
    engine.state = EngineState::Unavailable;
    std::fprintf(stderr, "mie-service: the scan engine is not available: %s\n", engine.why_unusable.c_str());
}

const char* engine_text(EngineState state) {
    switch (state) {
        case EngineState::Starting: return "starting";
        case EngineState::Ready: return "ready";
        case EngineState::Unavailable: return "unavailable";
    }
    return "unavailable";
}

json status_body(const ScanEngine& engine, const mie::service::WatchManager& watch) {
    const EngineState state = engine.settled();
    const bool ready = state == EngineState::Ready;
    const mie::service::WatchStatus ws = watch.status();
    return json{
        {"ok", true},
        {"service", "mie-service"},
        {"version", mie::kEngineVersion},
        {"protocol", mie::channel::kProtocolVersion},
        {"result_schema", mie::kResultSchemaVersion},
        {"pid", current_pid()},
        {"engine", engine_text(state)},
        {"engine_detail", state == EngineState::Unavailable ? engine.why_unusable : std::string()},
        {"monitoring", ws.monitoring},
        {"watched_folders", ws.watched_folders},
        {"rules", ready ? mie::to_string(engine.description.rules_state) : "OFF"},
        {"profile", ready ? engine.description.profile : std::string()},
        {"rules_sha256", ready ? engine.description.rules_sha256 : std::string()},
        {"reputation_sha256", std::string(mie::data::pinned_sha256("reputation.json"))},
        {"trusted_publishers_sha256", std::string(mie::data::pinned_sha256("trusted_publishers.json"))},
        {"signature_check", kSignatureCheck},
    };
}

// The path of a scan request: {"path": text}, nothing else; UTF-8; absolute. False with an
// error code for the answer.
// True if `body` is an object whose keys are all in `allowed` and include every one of `required`.
bool body_keys(const json& body, std::initializer_list<const char*> allowed, std::initializer_list<const char*> required) {
    if (!body.is_object()) return false;
    for (auto it = body.begin(); it != body.end(); ++it) {
        bool known = false;
        for (const char* key : allowed) known = known || it.key() == key;
        if (!known) return false;
    }
    for (const char* key : required) {
        if (!body.contains(key)) return false;
    }
    return true;
}

bool path_from_utf8_string(const std::string& text, fs::path& out, std::string& error_code) {
    if (text.empty() || text.size() > kMaxPathText || text.find('\0') != std::string::npos) {
        error_code = "bad_path";
        return false;
    }
    std::u8string utf8;
    utf8.reserve(text.size());
    for (const char c : text) {
        utf8.push_back(static_cast<char8_t>(c));
    }
    out = fs::path(utf8);
    if (!out.is_absolute()) {
        error_code = "path_not_absolute";
        return false;
    }
    return true;
}

// The "path" field: UTF-8 text, not empty, no NUL, absolute. False with an error code.
bool path_field(const json& body, fs::path& out, std::string& error_code) {
    if (!body.contains("path") || !body["path"].is_string()) {
        error_code = "bad_request";
        return false;
    }
    return path_from_utf8_string(body["path"].get_ref<const std::string&>(), out, error_code);
}

bool requested_path(const json& body, fs::path& out, std::string& error_code) {
    if (!body_keys(body, {"path"}, {"path"})) {
        error_code = "bad_request";
        return false;
    }
    return path_field(body, out, error_code);
}

json item_json(const mie::quarantine::Item& item) {
    return json{{"id", item.id},
                {"original_path", item.original_path},
                {"sha256", item.sha256},
                {"size", item.size},
                {"quarantined_at", item.quarantined_at},
                {"verdict", item.verdict},
                {"score", item.score},
                {"removal", item.removal},
                {"damaged", item.damaged},
                {"damage", item.damage}};
}

// The quarantine store, opened at the first quarantine request (a problem with the folder does
// not stop scanning). Nothing is ever quarantined without a request that says "confirm": true.
// True if `path` lies in `folder` (both resolved as far as they exist; letters compared without
// case on Windows).
bool inside(const fs::path& path, const fs::path& folder) {
    std::error_code ec;
    const fs::path p = fs::weakly_canonical(path, ec);
    const fs::path f = fs::weakly_canonical(folder, ec);
    if (p.empty() || f.empty()) return false;
    auto pi = p.begin();
    for (auto fi = f.begin(); fi != f.end(); ++fi, ++pi) {
        if (fi->empty()) continue;  // a trailing separator
        if (pi == p.end()) return false;
#ifdef _WIN32
        if (::CompareStringOrdinal(fi->c_str(), -1, pi->c_str(), -1, TRUE) != CSTR_EQUAL) return false;
#else
        if (*fi != *pi) return false;
#endif
    }
    return true;
}

struct Quarantine {
    std::unique_ptr<mie::quarantine::Store> store;
    std::string why_not;
    fs::path chosen;  // --quarantine DIR; empty: the user's default folder
    // Never quarantined (reviewer's L-4): MIE's own programs, its pinned data (moving a data file
    // would stop the service, exit 7), and the quarantine folder itself.
    std::vector<fs::path> own_folders;

    mie::quarantine::Store* get() {
        if (!store) {
            std::string error;
            const fs::path directory = chosen.empty() ? mie::quarantine::default_directory(error) : chosen;
            store = directory.empty() ? nullptr : mie::quarantine::Store::open(directory, error);
            why_not = store ? std::string() : mie::worker::printable(error);
        }
        return store.get();
    }
};

json quarantine_answer(const std::string& op, const json& body, Quarantine& quarantine) {
    using mie::quarantine::valid_id;
    const auto refused = [](const std::string& code, const std::string& detail = {}) {
        json answer{{"ok", false}, {"error", code}};
        if (!detail.empty()) answer["detail"] = mie::worker::printable(detail, 600);
        return answer;
    };
    const bool confirmed = body.is_object() && body.contains("confirm") && body["confirm"].is_boolean() &&
                           body["confirm"].get<bool>();
    if (op == "quarantine.list") {
        if (!body_keys(body, {}, {})) return refused("bad_request");
    } else if (op == "quarantine.add") {
        if (!body_keys(body, {"path", "sha256", "confirm", "verdict", "score"}, {"path", "sha256", "confirm"}) ||
            !body["sha256"].is_string() || (body.contains("verdict") && !body["verdict"].is_string()) ||
            (body.contains("score") && !body["score"].is_number_integer())) {
            return refused("bad_request");
        }
    } else if (!body_keys(body, {"id", "confirm"}, {"id", "confirm"}) || !body["id"].is_string()) {
        return refused("bad_request");
    }
    if (op != "quarantine.list" && !confirmed) return refused("confirmation_required");
    mie::quarantine::Store* store = quarantine.get();
    if (store == nullptr) return refused("quarantine_unavailable", quarantine.why_not);
    std::string error;
    if (op == "quarantine.list") {
        json items = json::array();
        for (const mie::quarantine::Item& item : store->list()) items.push_back(item_json(item));
        return json{{"ok", true}, {"items", items}};
    }
    if (op == "quarantine.add") {
        fs::path path;
        std::string code;
        if (!path_field(body, path, code)) return refused(code);
        for (const fs::path& own : quarantine.own_folders) {
            if (inside(path, own)) {
                return refused("refused", "it is in MIE's own program, data or quarantine folder; it was left in place");
            }
        }
        if (inside(path, store->directory())) {
            return refused("refused", "it is in the quarantine folder; it was left in place");
        }
        mie::quarantine::Item item;
        if (!store->add(path, body["sha256"].get<std::string>(), body.value("verdict", std::string()), body.value("score", 0),
                        item, error)) {
            return refused("refused", error);
        }
        return json{{"ok", true}, {"item", item_json(item)}};
    }
    const std::string id = body["id"].get<std::string>();
    if (!valid_id(id)) return refused("bad_id");
    if (op == "quarantine.restore") {
        fs::path restored;
        if (!store->restore(id, restored, error)) return refused("refused", error);
        return json{{"ok", true}, {"restored_to", utf8_of(restored)}};
    }
    if (!store->remove(id, error)) return refused("refused", error);
    return json{{"ok", true}};
}

json watch_answer(const std::string& op, const json& body, mie::service::WatchManager& watch) {
    const auto refused = [](const std::string& code, const std::string& detail = {}) {
        json answer{{"ok", false}, {"error", code}};
        if (!detail.empty()) answer["detail"] = mie::worker::printable(detail, 600);
        return answer;
    };
    if (op == "watch.status") {
        if (!body_keys(body, {}, {})) return refused("bad_request");
        const mie::service::WatchStatus ws = watch.status();
        return json{
            {"ok", true},
            {"monitoring", ws.monitoring},
            {"watched_folders", ws.watched_folders},
            {"max_watched_folders", mie::service::kMaxWatchedDirectories},
            {"pending_events", ws.pending_events},
            {"events_observed", ws.events_observed},
            {"scans_dispatched", ws.scans_dispatched},
        };
    }
    // watch.configure: strictly opt-in; enabled=false stops watching, enabled=true requires 1..16
    // absolute, non-symlink existing directories.
    if (!body_keys(body, {"enabled", "watched_folders", "debounce_ms"}, {"enabled"}) ||
        !body["enabled"].is_boolean()) {
        return refused("bad_request");
    }
    mie::service::WatchConfig cfg;
    cfg.enabled = body["enabled"].get<bool>();
    if (body.contains("debounce_ms")) {
        if (!body["debounce_ms"].is_number_integer()) return refused("bad_request");
        const std::int64_t ms = body["debounce_ms"].get<std::int64_t>();
        if (ms < mie::service::kMinDebounceWindow.count() || ms > mie::service::kMaxDebounceWindow.count()) {
            return refused("bad_request", "debounce_ms out of allowed range");
        }
        cfg.debounce_window = std::chrono::milliseconds(ms);
    }
    if (body.contains("watched_folders")) {
        if (!body["watched_folders"].is_array()) return refused("bad_request");
        const json& folders = body["watched_folders"];
        if (folders.size() > mie::service::kMaxWatchedDirectories) {
            return refused("refused", "watched_folders exceeds cap of " +
                                          std::to_string(mie::service::kMaxWatchedDirectories));
        }
        for (const json& item : folders) {
            if (!item.is_string()) return refused("bad_request");
            fs::path dir;
            std::string code;
            if (!path_from_utf8_string(item.get_ref<const std::string&>(), dir, code)) {
                return refused(code);
            }
            cfg.directories.push_back(std::move(dir));
        }
    }
    std::string error;
    if (!watch.apply(cfg, error)) {
        return refused("refused", error);
    }
    const mie::service::WatchStatus ws = watch.status();
    return json{
        {"ok", true},
        {"monitoring", ws.monitoring},
        {"watched_folders", ws.watched_folders},
    };
}

// Main-thread dispatch of debounced opt-in folder watch events through the confined worker host.
void dispatch_watch_events(ScanEngine& engine, mie::service::WatchManager& watch) {
    if (!engine.usable() || !watch.monitoring()) {
        return;
    }
    std::vector<mie::service::WatchEvent> batch;
    if (watch.drain_pending(batch, 4) == 0) {
        return;
    }
    for (const mie::service::WatchEvent& ev : batch) {
        if (g_stop.load()) {
            break;
        }
        fs::path target;
        std::string code;
        if (!path_from_utf8_string(ev.absolute_path, target, code)) {
            continue;
        }
        const mie::worker::JobOutcome outcome = engine.host->scan_file(target);
        engine.host->after_delivery();
        watch.record_scan_dispatched();
        if (!outcome.answered) {
            std::fprintf(stderr, "mie-service: watch(%s) %s: %s\n", mie::service::to_string(ev.kind),
                         mie::worker::printable(ev.absolute_path).c_str(),
                         mie::worker::printable(outcome.detail).c_str());
        } else if (outcome.result.score > 0 || outcome.result.state != mie::ScanState::Scanned) {
            std::fprintf(stderr, "mie-service: watch(%s) %s -> %s (score %d)\n", mie::service::to_string(ev.kind),
                         mie::worker::printable(ev.absolute_path).c_str(),
                         mie::worker::printable(outcome.result.verdict).c_str(), outcome.result.score);
        }
        advance(engine);
    }
}

// Handles one client until it closes, sends something invalid, waits too long, or asks for
// shutdown. One request at a time: a scan holds the channel until its answer is sent.
void serve(mie::channel::Connection& connection, ScanEngine& engine, Quarantine& quarantine,
           mie::service::WatchManager& watch) {
    using mie::channel::Message;
    using mie::channel::MessageType;
    for (;;) {
        Message request;
        std::string error;
        if (!connection.receive(request, 5000, error)) {
            return;
        }
        if (request.type != MessageType::Request) {
            return;
        }
        Message response;
        response.id = request.id;
        response.type = MessageType::Response;
        response.op = request.op;
        bool scanned = false;
        if (request.op == "ping") {
            response.body = json{{"ok", true}, {"pong", true}};
        } else if (request.op == "status") {
            response.body = status_body(engine, watch);
        } else if (request.op == "shutdown") {
            response.body = json{{"ok", true}, {"stopping", true}};
            g_stop.store(true);
        } else if (request.op == "scan") {
            fs::path path;
            std::string error_code;
            const auto waited_from = std::chrono::steady_clock::now();
            while (engine.settled() == EngineState::Starting && !g_stop.load() &&
                   std::chrono::steady_clock::now() - waited_from < kWaitForStart) {
                advance(engine);
                if (engine.settled() == EngineState::Starting) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
            }
            if (!requested_path(request.body, path, error_code)) {
                response.body = json{{"ok", false}, {"error", error_code}};
            } else if (engine.settled() == EngineState::Starting) {
                response.body = json{{"ok", false}, {"error", "engine_starting"}};
            } else if (!engine.usable()) {
                response.body = json{{"ok", false}, {"error", "engine_unavailable"}, {"detail", engine.why_unusable}};
            } else {
                const mie::worker::JobOutcome outcome = engine.host->scan_file(path);
                if (!outcome.answered) {
                    std::fprintf(stderr, "mie-service: %s: %s\n", mie::worker::printable(utf8_of(path)).c_str(),
                                 mie::worker::printable(outcome.detail).c_str());
                }
                // "measured": what the parent measured for this file (reviewer's T-3; A-8 and the
                // cap's 50-file run read it). Not part of the result format.
                response.body = json{{"ok", true},
                                     {"result", json::parse(mie::to_json(outcome.result))},
                                     {"measured", json{{"total_ms", outcome.total_ms},
                                                       {"worker_run_ms", outcome.worker_run_ms},
                                                       {"wait_ready_ms", outcome.wait_ready_ms},
                                                       {"peak_memory_bytes", outcome.peak_memory_bytes},
                                                       {"attempts", outcome.attempts}}}};
                scanned = true;
            }
        } else if (request.op == "quarantine.list" || request.op == "quarantine.add" ||
                   request.op == "quarantine.restore" || request.op == "quarantine.delete") {
            response.body = quarantine_answer(request.op, request.body, quarantine);
        } else if (request.op == "watch.status" || request.op == "watch.configure") {
            response.body = watch_answer(request.op, request.body, watch);
        } else {
            response.body = json{{"ok", false}, {"error", "unknown_op"}};
        }
        bool sent = connection.send(response, error);
        if (!sent && scanned) {
            // Most likely the result is larger than a frame; say so rather than nothing.
            std::fprintf(stderr, "mie-service: the answer could not be sent: %s\n",
                         mie::worker::printable(error).c_str());
            response.body = json{{"ok", false}, {"error", "answer_not_sent"}};
            sent = connection.send(response, error);
        }
        if (scanned) {
            // Shape B: the result is delivered (or could not be); now the used worker is
            // retired and its replacement started.
            engine.host->after_delivery();
        }
        advance(engine);
        if (!sent) {
            return;
        }
        if (g_stop.load()) {
            // Give the client time to read the answer before the connection is closed: on
            // Windows, disconnecting a pipe throws away what the client has not read yet.
            // Bounded: at most two seconds, then the service stops whatever the client does.
            Message ignored;
            std::string ignored_error;
            connection.receive(ignored, 2000, ignored_error);
            return;
        }
    }
}

void usage() {
    std::fputs("usage: mie-service [--endpoint NAME] [--data DIR] [--quarantine DIR]\n"
               "                   [--enable-watch --watch-dir DIR ... [--watch-debounce-ms MS]]\n"
               "  NAME: socket path (Linux, macOS) or full pipe name (Windows).\n"
               "  Without --endpoint the current user's default endpoint is used.\n"
               "  DIR: the release's data folder (default: data next to this program). Its files must\n"
               "  be exactly the ones this build was made with, or the service does not start.\n"
               "  --quarantine DIR: the quarantine folder (default: the user's own, see INTERFACES.md); it\n"
               "  must be owner-only and not a link, as the default one.\n"
               "  --enable-watch: opt in to background folder watching (OFF by default). Requires at least\n"
               "  one --watch-dir DIR (up to 16 existing non-symlink directories).\n"
               "exit codes: 0 stopped, 2 usage or channel error, 3 already running, 5 another account\n"
               "            holds MIE's channel name, 7 the data is not this release's, 8 the program's\n"
               "            own folder cannot be found\n",
               stderr);
}

}  // namespace

int main(int argc, char** argv) {
    std::string endpoint_name;
    fs::path data_dir;
    fs::path quarantine_dir;
    mie::service::WatchConfig watch_config;  // enabled = false strictly by default
    bool watch_debounce_given = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--endpoint" && i + 1 < argc) {
            endpoint_name = argv[++i];
        } else if (arg == "--data" && i + 1 < argc) {
            data_dir = fs::path(argv[++i]);
        } else if (arg == "--quarantine" && i + 1 < argc) {
            quarantine_dir = fs::absolute(fs::path(argv[++i]));
        } else if (arg == "--enable-watch") {
            watch_config.enabled = true;
        } else if (arg == "--watch-dir" && i + 1 < argc) {
            watch_config.directories.push_back(fs::absolute(fs::path(argv[++i])));
        } else if (arg == "--watch-debounce-ms" && i + 1 < argc) {
            watch_debounce_given = true;
            try {
                const std::string raw = argv[++i];
                std::size_t parsed_len = 0;
                const long long ms = std::stoll(raw, &parsed_len);
                if (parsed_len != raw.size() || ms < mie::service::kMinDebounceWindow.count() ||
                    ms > mie::service::kMaxDebounceWindow.count()) {
                    std::fputs("mie-service: --watch-debounce-ms out of allowed range\n", stderr);
                    return kExitUsage;
                }
                watch_config.debounce_window = std::chrono::milliseconds(ms);
            } catch (...) {
                usage();
                return kExitUsage;
            }
        } else if (arg == "--version") {
            std::printf("mie-service %s\n", mie::kEngineVersion);
            return 0;
        } else {
            usage();
            return kExitUsage;
        }
    }
    if (!watch_config.enabled && (!watch_config.directories.empty() || watch_debounce_given)) {
        std::fputs("mie-service: folder watching is off by default; pass --enable-watch to opt in\n", stderr);
        return kExitUsage;
    }
    if (watch_config.enabled && watch_config.directories.empty()) {
        std::fputs("mie-service: --enable-watch requires at least one --watch-dir DIR\n", stderr);
        return kExitUsage;
    }

    std::string error;
    const fs::path program_dir = program_directory(error);
    if (program_dir.empty()) {
        std::fprintf(stderr, "mie-service: cannot find its own folder: %s\n", error.c_str());
        return kExitNoProgramFolder;
    }
    if (data_dir.empty()) {
        data_dir = program_dir / "data";
    }

    // The data first: nothing is listened on, started or scanned with data that is not this
    // release's (the owner's reputation option A, B-4588).
    mie::worker::Config config;
    if (!mie::worker::load_release_config(data_dir, config, error)) {
        std::fprintf(stderr, "mie-service: will not start: the data in %s is not this release's: %s\n",
                     mie::worker::printable(utf8_of(data_dir)).c_str(), error.c_str());
        return kExitDataRefused;
    }

    mie::channel::Endpoint endpoint{endpoint_name};
    if (endpoint.name.empty()) {
        endpoint = mie::channel::default_endpoint(error);
        if (endpoint.name.empty()) {
            std::fprintf(stderr, "mie-service: no endpoint: %s\n", error.c_str());
            return kExitUsage;
        }
    }

    mie::channel::ListenStatus status = mie::channel::ListenStatus::Error;
    const auto server = mie::channel::listen(endpoint, status, error);
    if (!server) {
        if (status == mie::channel::ListenStatus::AlreadyRunning) {
            std::fputs("mie-service: already running for this user\n", stderr);
            return kExitAlreadyRunning;
        }
        if (status == mie::channel::ListenStatus::HeldByOtherAccount) {
            std::fprintf(stderr, "mie-service: %s\n", mie::channel::kHeldByOtherAccountMessage);
            return kExitHeldByOtherAccount;
        }
        std::fprintf(stderr, "mie-service: cannot listen: %s\n", error.c_str());
        return kExitUsage;
    }

    // The scan engine: pre-started, confined one-shot workers (M-13), made ready by the main
    // loop (advance) so that ping and status are answered at once. If no worker can be made
    // ready, the service still runs and says why (status, and every scan request).
    ScanEngine engine;
    Quarantine quarantine;
    quarantine.chosen = quarantine_dir;
    quarantine.own_folders = {program_dir, data_dir};
    mie::worker::HostOptions host_options;
#ifdef _WIN32
    host_options.worker_program = program_dir / "mie-worker.exe";
#else
    host_options.worker_program = program_dir / "mie-worker";
#endif
    host_options.pool_size = mie::worker::proposed_pool_size();
    engine.host = std::make_unique<mie::worker::Host>(std::move(config), host_options);
    engine.started_at = std::chrono::steady_clock::now();
    advance(engine);

    // Opt-in folder watcher: strictly disabled by default unless --enable-watch + --watch-dir
    // were explicitly provided (or opted in later via watch.configure). Never allow watching
    // MIE's own binary/data directories or its quarantine store.
    mie::service::WatchManager watch;
    {
        std::vector<fs::path> watch_excluded = quarantine.own_folders;
        fs::path quarantine_root = quarantine.chosen;
        if (quarantine_root.empty()) {
            std::string ignored_quarantine_error;
            quarantine_root = mie::quarantine::default_directory(ignored_quarantine_error);
        }
        if (!quarantine_root.empty()) {
            watch_excluded.push_back(std::move(quarantine_root));
        }
        watch.set_excluded_directories(std::move(watch_excluded));
    }
    if (watch_config.enabled) {
        std::string watch_error;
        if (!watch.apply(watch_config, watch_error)) {
            std::fprintf(stderr, "mie-service: cannot start opt-in folder watching: %s\n",
                         mie::worker::printable(watch_error).c_str());
            engine.host->shutdown();
            return kExitUsage;
        }
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::puts("mie-service: listening");
    std::fflush(stdout);

#ifdef _WIN32
    // When launched from HKCU\Run, Start Menu, or Setup, Windows creates a solo console window
    // exclusively for mie-service.exe (GetConsoleProcessList == 1 with stdout as a console).
    // Detach that console so users never see an empty black CMD window; terminals and test pipes
    // stay attached.
    {
        const HANDLE out = ::GetStdHandle(STD_OUTPUT_HANDLE);
        if (out != nullptr && out != INVALID_HANDLE_VALUE && ::GetFileType(out) == FILE_TYPE_CHAR) {
            DWORD pids[2] = {};
            if (::GetConsoleProcessList(pids, 2) == 1) {
                ::FreeConsole();
            }
        }
    }
#endif

    while (!g_stop.load()) {
        const auto connection = server->accept(250, error);
        if (!connection) {
            if (!error.empty()) {
                std::fprintf(stderr, "mie-service: accept: %s\n", error.c_str());
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            advance(engine);
            dispatch_watch_events(engine, watch);
            continue;
        }
        serve(*connection, engine, quarantine, watch);
        dispatch_watch_events(engine, watch);
    }
    watch.stop();
    engine.host->shutdown();
    std::puts("mie-service: stopped");
    return 0;
}
