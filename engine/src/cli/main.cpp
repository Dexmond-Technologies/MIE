// mie: the command line. It talks only to the user's own mie-service over the local channel;
// it never parses a scanned file itself.
//
//   mie [--endpoint NAME] ping|status|shutdown
//   mie [--endpoint NAME] [--json] scan PATH     (a file, or a folder walked recursively)
//   mie version
//
// scan's exit code (design D-9): 2 if any file is MALICIOUS; else 3 if any file was not fully
// scanned, not scanned, or could not be asked about; else 1 if any is SUSPICIOUS; else 0. A
// usage error of scan exits 3 (never 2, which a script reads as MALICIOUS).
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#endif

#include "mie/channel/transport.hpp"
#include "mie/version.hpp"

namespace {

namespace fs = std::filesystem;
using nlohmann::json;

constexpr int kScanTimeoutMs = 300000;  // a worker's 60 s limit plus waiting for a ready worker

void usage() {
    std::fputs("usage: mie [--endpoint NAME] ping|status|shutdown\n"
               "       mie [--endpoint NAME] [--json] scan PATH\n"
               "       mie version\n"
               "PATH: a file, or a folder (scanned with everything below it; links are not followed\n"
               "      and are reported as not scanned).\n"
               "exit codes, ping/status/shutdown: 0 ok, 1 the service answered with an error, 2 usage,\n"
               "            4 the service is not reachable, 5 no valid answer,\n"
               "            6 another account holds MIE's channel name\n"
               "exit codes, scan: 0 everything CLEAN, 1 something SUSPICIOUS, 2 something MALICIOUS,\n"
               "            3 something not fully scanned or not scanned, or a usage error,\n"
               "            4, 5 and 6 as above when no file could be asked about\n",
               stderr);
}

// The arguments as UTF-8. Windows: from the wide command line (the narrow argv loses
// characters outside the code page). Elsewhere: the bytes as given.
std::vector<std::string> utf8_arguments(int argc, char** argv) {
    std::vector<std::string> out;
#ifdef _WIN32
    (void)argv;
    int count = 0;
    LPWSTR* wide = ::CommandLineToArgvW(::GetCommandLineW(), &count);
    if (wide != nullptr) {
        for (int i = 1; i < count; ++i) {
            const int needed = ::WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, nullptr, 0, nullptr, nullptr);
            std::string text(needed > 0 ? static_cast<std::size_t>(needed) : 0u, '\0');
            if (needed > 0) {
                ::WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, text.data(), needed, nullptr, nullptr);
                text.resize(static_cast<std::size_t>(needed) - 1);  // without the terminating zero
            }
            out.push_back(std::move(text));
        }
        ::LocalFree(wide);
        return out;
    }
#endif
    for (int i = 1; i < argc; ++i) {
        out.emplace_back(argv[i]);
    }
    return out;
}

fs::path path_of_utf8(const std::string& text) {
    std::u8string utf8;
    utf8.reserve(text.size());
    for (const char c : text) {
        utf8.push_back(static_cast<char8_t>(c));
    }
    return fs::path(utf8);
}

std::string utf8_of(const fs::path& path) {
    const std::u8string text = path.u8string();
    return std::string(text.begin(), text.end());
}

// True if `text` is well-formed UTF-8 (the channel carries JSON, which must be).
bool is_utf8(const std::string& text) {
    std::size_t i = 0;
    while (i < text.size()) {
        const auto c = static_cast<unsigned char>(text[i]);
        std::size_t extra = 0;
        std::uint32_t code = 0;
        if (c < 0x80) {
            ++i;
            continue;
        } else if ((c & 0xE0) == 0xC0) {
            extra = 1;
            code = c & 0x1Fu;
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            code = c & 0x0Fu;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            code = c & 0x07u;
        } else {
            return false;
        }
        if (i + extra >= text.size()) {
            return false;  // cut short
        }
        for (std::size_t k = 1; k <= extra; ++k) {
            const auto next = static_cast<unsigned char>(text[i + k]);
            if ((next & 0xC0) != 0x80) {
                return false;
            }
            code = (code << 6) | (next & 0x3Fu);
        }
        const std::uint32_t smallest[] = {0, 0x80, 0x800, 0x10000};
        if (code < smallest[extra] || code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)) {
            return false;
        }
        i += extra + 1;
    }
    return true;
}

struct Client {
    mie::channel::Endpoint endpoint;
    std::unique_ptr<mie::channel::Connection> connection;
    std::uint64_t next_id = 1;
    int failure_exit = 0;  // 4, 5 or 6 when the service could not be asked
    std::string failure;

    bool connect() {
        std::string error;
        mie::channel::ConnectStatus status = mie::channel::ConnectStatus::Error;
        connection = mie::channel::connect(endpoint, status, error);
        if (!connection && status == mie::channel::ConnectStatus::HeldByOtherAccount) {
            failure_exit = 6;
            failure = mie::channel::kHeldByOtherAccountMessage;
            return false;
        }
        if (!connection) {
            failure_exit = 4;
            failure = "the service is not reachable: " + error;
            return false;
        }
        return true;
    }

    // One request and its answer. The service closes a connection that stays idle, so a
    // failed send is tried once more on a new connection.
    bool ask(const std::string& op, const json& body, int timeout_ms, json& answer) {
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (!connection && !connect()) {
                return false;
            }
            mie::channel::Message request;
            request.id = next_id++;
            request.type = mie::channel::MessageType::Request;
            request.op = op;
            request.body = body;
            std::string error;
            if (!connection->send(request, error)) {
                connection.reset();
                failure_exit = 5;
                failure = "send failed: " + error;
                continue;
            }
            mie::channel::Message response;
            if (!connection->receive(response, timeout_ms, error)) {
                connection.reset();
                failure_exit = 5;
                failure = "no valid answer: " + error;
                return false;  // the request may have been carried out: never sent twice
            }
            if (response.type != mie::channel::MessageType::Response || response.id != request.id ||
                response.op != request.op) {
                connection.reset();
                failure_exit = 5;
                failure = "the answer does not match the request";
                return false;
            }
            answer = response.body;
            return true;
        }
        return false;
    }
};

struct Tally {
    int clean = 0, suspicious = 0, malicious = 0, incomplete = 0, not_scanned = 0, not_asked = 0;
};

// One file: asks the service, prints one line, counts it.
void scan_one(Client& client, const fs::path& path, bool as_json, Tally& tally) {
    const std::string text = utf8_of(path);
    json measured = nullptr;
    auto report = [&](const std::string& label, const json& detail) {
        if (as_json) {
            std::printf("%s\n", json{{"path", text}, {"result", detail}, {"label", label}, {"measured", measured}}
                                    .dump(-1, ' ', true, json::error_handler_t::replace)
                                    .c_str());
        } else {
            std::printf("%s\t%s\n", label.c_str(), json(text).dump(-1, ' ', false, json::error_handler_t::replace).c_str());
        }
    };
    if (!is_utf8(text)) {
        ++tally.not_scanned;
        report("NOT SCANNED: the name is not UTF-8", nullptr);
        return;
    }
    json answer;
    if (!client.ask("scan", json{{"path", text}}, kScanTimeoutMs, answer)) {
        ++tally.not_asked;
        report("NOT SCANNED: " + client.failure, nullptr);
        return;
    }
    if (!answer.is_object() || answer.value("ok", false) != true || !answer.contains("result") ||
        !answer["result"].is_object()) {
        ++tally.not_scanned;
        report("NOT SCANNED: the service refused: " + (answer.is_object() ? answer.value("error", std::string("?")) : "?"),
               answer.is_object() && answer.contains("detail") ? answer["detail"] : json(nullptr));
        return;
    }
    const json& result = answer["result"];
    if (answer.contains("measured") && answer["measured"].is_object()) {
        measured = answer["measured"];
    }
    const std::string state = result.value("state", std::string());
    const std::string verdict = result.value("verdict", std::string());
    const int score = result.value("score", 0);
    std::string label;
    if (verdict.rfind("MALICIOUS", 0) == 0) {
        ++tally.malicious;
        label = verdict + " (" + std::to_string(score) + ")";
    } else if (state == "not_scanned") {
        ++tally.not_scanned;
        label = "NOT SCANNED: " + result.value("reason", std::string());
    } else if (state != "scanned") {
        ++tally.incomplete;
        label = "NOT FULLY SCANNED: " + result.value("reason", std::string()) +
                (verdict.empty() ? std::string() : " [" + verdict + " (" + std::to_string(score) + ")]");
    } else if (verdict.rfind("SUSPICIOUS", 0) == 0) {
        ++tally.suspicious;
        label = verdict + " (" + std::to_string(score) + ")";
    } else if (verdict == "CLEAN") {
        ++tally.clean;
        label = "CLEAN";
    } else {
        ++tally.incomplete;  // a verdict this program does not know is never shown as clean
        label = "UNKNOWN VERDICT: " + verdict;
    }
    report(label, result);
}

int scan(Client& client, const std::string& target_text, bool as_json) {
    std::error_code ec;
    const fs::path target = fs::absolute(path_of_utf8(target_text), ec);
    if (ec) {
        std::fprintf(stderr, "mie: %s\n", ec.message().c_str());
        return 3;
    }
    Tally tally;
    const fs::file_status status = fs::symlink_status(target, ec);
    if (!ec && fs::is_directory(status)) {
        fs::recursive_directory_iterator it(target, fs::directory_options::skip_permission_denied, ec);
        const fs::recursive_directory_iterator end;
        for (; !ec && it != end; it.increment(ec)) {
            std::error_code entry_error;
            const fs::file_status entry_status = it->symlink_status(entry_error);
            if (!entry_error && fs::is_directory(entry_status)) {
                continue;  // a real folder: walked into
            }
            // Anything else is never walked into, whatever the library would do with it: a link
            // to a folder, or a Windows junction, goes to the service, which reports it as not
            // scanned.
            it.disable_recursion_pending();
            scan_one(client, it->path(), as_json, tally);
            if (tally.not_asked > 0 && client.failure_exit != 5) {
                break;  // the service is not there: no point asking about the rest
            }
        }
        if (ec) {
            std::fprintf(stderr, "mie: the folder could not be read to the end: %s\n", ec.message().c_str());
            ++tally.not_scanned;
        }
    } else {
        scan_one(client, target, as_json, tally);  // also a link or a missing path: the service says why
    }
    const int files = tally.clean + tally.suspicious + tally.malicious + tally.incomplete + tally.not_scanned +
                      tally.not_asked;
    std::fprintf(stderr,
                 "mie: %d files: %d clean, %d suspicious, %d malicious, %d not fully scanned, %d not scanned\n",
                 files, tally.clean, tally.suspicious, tally.malicious, tally.incomplete,
                 tally.not_scanned + tally.not_asked);
    if (tally.malicious > 0) return 2;
    if (tally.not_asked > 0 && files == tally.not_asked) {
        std::fprintf(stderr, "mie: %s\n", client.failure.c_str());
        return client.failure_exit;
    }
    if (tally.incomplete > 0 || tally.not_scanned > 0 || tally.not_asked > 0) return 3;
    if (tally.suspicious > 0) return 1;
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    const std::vector<std::string> args = utf8_arguments(argc, argv);
    std::string endpoint_name;
    std::string op;
    std::string scan_path;
    bool as_json = false;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "--endpoint" && i + 1 < args.size()) {
            endpoint_name = args[++i];
        } else if (arg == "--json") {
            as_json = true;
        } else if (op.empty() && !arg.empty() && arg[0] != '-') {
            op = arg;
        } else if (op == "scan" && scan_path.empty() && !arg.empty()) {
            scan_path = arg;
        } else {
            usage();
            return op == "scan" ? 3 : 2;
        }
    }
    if (op == "version") {
        std::printf("mie %s\n", mie::kEngineVersion);
        return 0;
    }
    const bool simple = op == "ping" || op == "status" || op == "shutdown";
    if (!(simple && !as_json) && !(op == "scan" && !scan_path.empty())) {
        usage();
        return op == "scan" ? 3 : 2;
    }

    Client client;
    std::string error;
    client.endpoint = mie::channel::Endpoint{endpoint_name};
    if (client.endpoint.name.empty()) {
        client.endpoint = mie::channel::default_endpoint(error);
        if (client.endpoint.name.empty()) {
            std::fprintf(stderr, "mie: no endpoint: %s\n", error.c_str());
            return 4;
        }
    }
    if (op == "scan") {
        return scan(client, scan_path, as_json);
    }

    json answer;
    if (!client.ask(op, json::object(), 5000, answer)) {
        std::fprintf(stderr, "mie: %s\n", client.failure.c_str());
        return client.failure_exit;
    }
    std::printf("%s\n", answer.dump().c_str());
    const auto ok = answer.find("ok");
    return (ok != answer.end() && ok->is_boolean() && ok->get<bool>()) ? 0 : 1;
}
