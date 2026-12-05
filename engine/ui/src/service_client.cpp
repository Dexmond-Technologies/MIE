#include "service_client.hpp"

#include <cmath>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <utility>

#include <QMetaObject>

namespace mie::ui {

namespace {

bool is_unknown_op_body(const nlohmann::json& body) {
    if (!body.is_object() || body.size() != 2) {
        return false;
    }
    const auto ok_it = body.find("ok");
    const auto err_it = body.find("error");
    if (ok_it == body.end() || err_it == body.end()) {
        return false;
    }
    return ok_it->is_boolean() && !ok_it->get<bool>() &&
           err_it->is_string() && err_it->get<std::string>() == "unknown_op";
}

bool parse_status_body(const nlohmann::json& body, ServiceStatusData& out) {
    if (!body.is_object()) {
        return false;
    }
    const std::initializer_list<const char*> required = {
        "ok", "service", "version", "protocol", "result_schema",
        "pid", "engine", "monitoring", "rules", "profile", "rules_sha256"
    };
    for (const char* key : required) {
        if (!body.contains(key)) {
            return false;
        }
    }
    // Every field in status must be known. Optional, each a string when present: "note" (the week 0
    // skeleton), since S4 "engine_detail" and "reputation_sha256", and since S5
    // "trusted_publishers_sha256" and "signature_check" (engine/docs/INTERFACES.md).
    // Since v1.1, "watched_folders" is an optional array of <= 16 UTF-8 strings (empty when off).
    const std::initializer_list<const char*> optional_strings = {
        "note", "engine_detail", "reputation_sha256", "trusted_publishers_sha256", "signature_check"
    };
    for (auto it = body.begin(); it != body.end(); ++it) {
        const std::string& k = it.key();
        bool allowed = (k == "watched_folders");
        for (const char* req : required) {
            if (k == req) {
                allowed = true;
                break;
            }
        }
        for (const char* opt : optional_strings) {
            if (k == opt) {
                allowed = true;
                break;
            }
        }
        if (!allowed) {
            return false;
        }
    }
    for (const char* opt : optional_strings) {
        if (body.contains(opt) && !body.at(opt).is_string()) {
            return false;
        }
    }
    std::vector<std::string> watched_folders;
    if (body.contains("watched_folders")) {
        const nlohmann::json& wf = body.at("watched_folders");
        if (!wf.is_array() || wf.size() > 16u) {
            return false;
        }
        watched_folders.reserve(wf.size());
        for (const nlohmann::json& entry : wf) {
            if (!entry.is_string()) {
                return false;
            }
            watched_folders.push_back(entry.get<std::string>());
        }
    }
    if (!body.at("ok").is_boolean() || !body.at("ok").get<bool>()) {
        return false;
    }
    if (!body.at("service").is_string() || body.at("service").get<std::string>().empty()) {
        return false;
    }
    if (!body.at("version").is_string() || body.at("version").get<std::string>().empty()) {
        return false;
    }
    if (!body.at("protocol").is_number_integer() ||
        body.at("protocol").get<std::int64_t>() != mie::channel::kProtocolVersion) {
        return false;
    }
    if (!body.at("result_schema").is_number_integer() ||
        body.at("result_schema").get<std::int64_t>() != mie::kResultSchemaVersion) {
        return false;
    }
    if (!body.at("pid").is_number_integer()) {
        return false;
    }
    if (!body.at("engine").is_string() || body.at("engine").get<std::string>().empty()) {
        return false;
    }
    if (!body.at("monitoring").is_boolean()) {
        return false;
    }
    if (!body.at("rules").is_string()) {
        return false;
    }
    if (!body.at("profile").is_string() || !body.at("rules_sha256").is_string()) {
        return false;
    }

    const std::string rules_text = body.at("rules").get<std::string>();
    mie::RulesState rules_state = mie::RulesState::Off;
    if (rules_text == "ON") {
        rules_state = mie::RulesState::On;
    } else if (rules_text == "DEGRADED") {
        rules_state = mie::RulesState::Degraded;
    } else if (rules_text == "OFF") {
        rules_state = mie::RulesState::Off;
    } else {
        return false;
    }

    out.version = body.at("version").get<std::string>();
    out.engine = body.at("engine").get<std::string>();
    out.monitoring = body.at("monitoring").get<bool>();
    out.watched_folders = std::move(watched_folders);
    out.rules = rules_state;
    out.profile = body.at("profile").get<std::string>();
    out.rules_sha256 = body.at("rules_sha256").get<std::string>();
    return true;
}

}  // namespace

ServiceClient::ServiceClient(std::string endpoint_override,
                             ConnectFunction connect_fn,
                             QObject* parent)
    : QObject(parent),
      endpoint_override_(std::move(endpoint_override)),
      connect_fn_(std::move(connect_fn)) {
    if (!connect_fn_) {
        connect_fn_ = [](const mie::channel::Endpoint& ep,
                         mie::channel::ConnectStatus& st,
                         std::string& err) {
            return mie::channel::connect(ep, st, err);
        };
    }
    worker_ = std::thread(&ServiceClient::workerLoop, this);
}

ServiceClient::~ServiceClient() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stop_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void ServiceClient::setConnectFunction(ConnectFunction connect_fn) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (connect_fn) {
        connect_fn_ = std::move(connect_fn);
    } else {
        connect_fn_ = [](const mie::channel::Endpoint& ep,
                         mie::channel::ConnectStatus& st,
                         std::string& err) {
            return mie::channel::connect(ep, st, err);
        };
    }
}

void ServiceClient::setEndpointOverride(std::string endpoint_override) {
    std::lock_guard<std::mutex> lock(mutex_);
    endpoint_override_ = std::move(endpoint_override);
}

void ServiceClient::setReceiveTimeoutMs(int timeout_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    receive_timeout_ms_ = timeout_ms;
}

void ServiceClient::requestStatus() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (status_queued_) {
            return;
        }
        status_queued_ = true;
        queue_.push_back(Task{TaskKind::Status, {}, {}, {}, 0});
    }
    cv_.notify_one();
}

void ServiceClient::requestScan(const QString& path) {
    // Send the path as UTF-8 text ONLY; never open, stat or touch the file.
    const QByteArray utf8 = path.toUtf8();
    std::string path_str(utf8.constData(), static_cast<std::size_t>(utf8.size()));
    {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push_back(Task{TaskKind::Scan, std::move(path_str), {}, {}, 0});
    }
    cv_.notify_one();
}

void ServiceClient::requestQuarantineList() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push_back(Task{TaskKind::QuarantineList, {}, {}, {}, 0});
    }
    cv_.notify_one();
}

void ServiceClient::requestQuarantineAdd(const QString& path,
                                         const QString& sha256,
                                         const QString& verdict,
                                         int score) {
    const QByteArray p = path.toUtf8();
    const QByteArray h = sha256.toUtf8();
    const QByteArray v = verdict.toUtf8();
    Task task;
    task.kind = TaskKind::QuarantineAdd;
    task.argument.assign(p.constData(), static_cast<std::size_t>(p.size()));
    task.sha256.assign(h.constData(), static_cast<std::size_t>(h.size()));
    task.verdict.assign(v.constData(), static_cast<std::size_t>(v.size()));
    task.score = score;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push_back(std::move(task));
    }
    cv_.notify_one();
}

void ServiceClient::requestQuarantineRestore(const QString& id) {
    const QByteArray utf8 = id.toUtf8();
    Task task;
    task.kind = TaskKind::QuarantineRestore;
    task.argument.assign(utf8.constData(), static_cast<std::size_t>(utf8.size()));
    {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push_back(std::move(task));
    }
    cv_.notify_one();
}

void ServiceClient::requestQuarantineDelete(const QString& id) {
    const QByteArray utf8 = id.toUtf8();
    Task task;
    task.kind = TaskKind::QuarantineDelete;
    task.argument.assign(utf8.constData(), static_cast<std::size_t>(utf8.size()));
    {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push_back(std::move(task));
    }
    cv_.notify_one();
}

void ServiceClient::requestTrustedList() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push_back(Task{TaskKind::TrustedList, {}, {}, {}, 0});
    }
    cv_.notify_one();
}

void ServiceClient::workerLoop() {
    for (;;) {
        Task task;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait(lock, [this] { return stop_ || !queue_.empty(); });
            if (stop_) {
                return;
            }
            task = std::move(queue_.front());
            queue_.pop_front();
            if (task.kind == TaskKind::Status) {
                status_queued_ = false;
            }
        }

        switch (task.kind) {
            case TaskKind::Status: {
                StatusReply reply = executeStatus();
                QMetaObject::invokeMethod(
                    this,
                    [this, reply = std::move(reply)]() { emit statusFinished(reply); },
                    Qt::QueuedConnection);
                break;
            }
            case TaskKind::Scan: {
                ScanReply reply = executeScan(task.argument);
                QMetaObject::invokeMethod(
                    this,
                    [this, reply = std::move(reply)]() { emit scanFinished(reply); },
                    Qt::QueuedConnection);
                break;
            }
            case TaskKind::QuarantineList: {
                QuarantineListReply reply = executeQuarantineList();
                QMetaObject::invokeMethod(
                    this,
                    [this, reply = std::move(reply)]() { emit quarantineListFinished(reply); },
                    Qt::QueuedConnection);
                break;
            }
            case TaskKind::QuarantineAdd: {
                QuarantineActionReply reply =
                    executeQuarantineAdd(task.argument, task.sha256, task.verdict, task.score);
                QMetaObject::invokeMethod(
                    this,
                    [this, reply = std::move(reply)]() { emit quarantineActionFinished(reply); },
                    Qt::QueuedConnection);
                break;
            }
            case TaskKind::QuarantineRestore: {
                QuarantineActionReply reply =
                    executeQuarantineIdOp(QuarantineActionKind::Restore, "quarantine.restore", task.argument);
                QMetaObject::invokeMethod(
                    this,
                    [this, reply = std::move(reply)]() { emit quarantineActionFinished(reply); },
                    Qt::QueuedConnection);
                break;
            }
            case TaskKind::QuarantineDelete: {
                QuarantineActionReply reply =
                    executeQuarantineIdOp(QuarantineActionKind::Delete, "quarantine.delete", task.argument);
                QMetaObject::invokeMethod(
                    this,
                    [this, reply = std::move(reply)]() { emit quarantineActionFinished(reply); },
                    Qt::QueuedConnection);
                break;
            }
            case TaskKind::TrustedList: {
                ReservedOpReply reply = executeReservedOp("trusted.list");
                QMetaObject::invokeMethod(
                    this,
                    [this, reply]() { emit trustedListFinished(reply); },
                    Qt::QueuedConnection);
                break;
            }
        }
    }
}

ServiceClient::RawCallOutcome ServiceClient::performCall(const std::string& op,
                                                         const nlohmann::json& body) {
    std::string endpoint_override;
    ConnectFunction connect_fn;
    int timeout_ms = 5000;
    std::uint64_t req_id = 1;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        endpoint_override = endpoint_override_;
        connect_fn = connect_fn_;
        timeout_ms = receive_timeout_ms_;
        req_id = next_id_++;
    }

    RawCallOutcome out;
    std::string error;
    mie::channel::Endpoint endpoint{endpoint_override};
    if (endpoint.name.empty()) {
        endpoint = mie::channel::default_endpoint(error);
        if (endpoint.name.empty()) {
            out.channel = ChannelState::ServiceNotRunning;
            return out;
        }
    }

    mie::channel::ConnectStatus connect_status = mie::channel::ConnectStatus::Error;
    std::unique_ptr<mie::channel::Connection> conn = connect_fn(endpoint, connect_status, error);
    if (!conn) {
        if (connect_status == mie::channel::ConnectStatus::HeldByOtherAccount) {
            out.channel = ChannelState::HeldByOtherAccount;
        } else {
            out.channel = ChannelState::ServiceNotRunning;
        }
        return out;
    }

    mie::channel::Message request;
    request.v = mie::channel::kProtocolVersion;
    request.id = req_id;
    request.type = mie::channel::MessageType::Request;
    request.op = op;
    request.body = body;

    if (!conn->send(request, error)) {
        out.channel = ChannelState::BadServiceAnswer;
        return out;
    }

    mie::channel::Message response;
    if (!conn->receive(response, timeout_ms, error)) {
        out.channel = ChannelState::BadServiceAnswer;
        return out;
    }

    if (response.v != mie::channel::kProtocolVersion ||
        response.type != mie::channel::MessageType::Response ||
        response.id != request.id ||
        response.op != request.op ||
        !response.body.is_object()) {
        out.channel = ChannelState::BadServiceAnswer;
        return out;
    }

    out.channel = ChannelState::Ok;
    out.response = std::move(response);
    return out;
}

StatusReply ServiceClient::executeStatus() {
    StatusReply reply;
    const RawCallOutcome raw = performCall("status", nlohmann::json::object());
    if (raw.channel != ChannelState::Ok) {
        reply.channel = raw.channel;
        return reply;
    }
    if (!parse_status_body(raw.response.body, reply.status)) {
        reply.channel = ChannelState::BadServiceAnswer;
        return reply;
    }
    reply.channel = ChannelState::Ok;
    return reply;
}

ScanReply ServiceClient::executeScan(const std::string& path_utf8) {
    ScanReply reply;
    const nlohmann::json req_body = {{"path", path_utf8}};
    const RawCallOutcome raw = performCall("scan", req_body);
    switch (raw.channel) {
        case ChannelState::ServiceNotRunning:
            reply.kind = ScanReplyKind::ServiceNotRunning;
            return reply;
        case ChannelState::HeldByOtherAccount:
            reply.kind = ScanReplyKind::HeldByOtherAccount;
            return reply;
        case ChannelState::BadServiceAnswer:
            reply.kind = ScanReplyKind::BadServiceAnswer;
            return reply;
        case ChannelState::Ok:
            break;
    }

    if (is_unknown_op_body(raw.response.body)) {
        reply.kind = ScanReplyKind::NotAvailableInBuild;
        return reply;
    }

    // A scan is answered {"ok":true,"result":R} (S4), and since S5 also with "measured": an object of
    // exactly total_ms, worker_run_ms, wait_ready_ms (milliseconds, any number of at least 0: the
    // service sends them as double), peak_memory_bytes and attempts (whole numbers of at least 0)
    // (engine/docs/INTERFACES.md; mie/worker.hpp; not part of the result). Any other shape, a refusal
    // {"ok":false,"error":...} included, is not understood. R is parsed strictly through
    // mie::from_json ONLY.
    const nlohmann::json& body = raw.response.body;
    const auto ok_it = body.find("ok");
    const auto result_it = body.find("result");
    const auto measured_it = body.find("measured");
    const std::size_t expected_keys = measured_it == body.end() ? 2u : 3u;
    bool well_formed = body.size() == expected_keys && ok_it != body.end() && result_it != body.end() &&
                       ok_it->is_boolean() && ok_it->get<bool>() && result_it->is_object();
    if (well_formed && measured_it != body.end()) {
        const std::initializer_list<const char*> measured_keys = {
            "total_ms", "worker_run_ms", "wait_ready_ms", "peak_memory_bytes", "attempts"
        };
        if (!measured_it->is_object() || measured_it->size() != measured_keys.size()) {
            well_formed = false;
        } else {
            for (const char* key : measured_keys) {
                const auto it = measured_it->find(key);
                const std::string name(key);
                const bool milliseconds = name == "total_ms" || name == "worker_run_ms" || name == "wait_ready_ms";
                bool fits = false;
                if (it != measured_it->end()) {
                    if (milliseconds && it->is_number_float()) {
                        const double v = it->get<double>();
                        fits = std::isfinite(v) && v >= 0.0;
                    } else {
                        fits = it->is_number_unsigned() ||
                               (it->is_number_integer() && it->get<std::int64_t>() >= 0);
                    }
                }
                if (!fits) {
                    well_formed = false;
                    break;
                }
            }
        }
    }
    if (!well_formed) {
        reply.kind = ScanReplyKind::BadServiceAnswer;
        return reply;
    }
    const std::string serialized =
        result_it->dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    std::string parse_error;
    if (!mie::from_json(serialized, reply.result, parse_error)) {
        reply.kind = ScanReplyKind::BadServiceAnswer;
        return reply;
    }
    if (measured_it != body.end()) {
        const auto total_it = measured_it->find("total_ms");
        if (total_it != measured_it->end() && total_it->is_number()) {
            reply.duration_ms = total_it->get<double>();
        }
    }
    reply.kind = ScanReplyKind::Result;
    return reply;
}

QuarantineListReply ServiceClient::executeQuarantineList() {
    QuarantineListReply reply;
    const RawCallOutcome raw = performCall("quarantine.list", nlohmann::json::object());
    switch (raw.channel) {
        case ChannelState::ServiceNotRunning:
            reply.kind = QuarantineListReplyKind::ServiceNotRunning;
            return reply;
        case ChannelState::HeldByOtherAccount:
            reply.kind = QuarantineListReplyKind::HeldByOtherAccount;
            return reply;
        case ChannelState::BadServiceAnswer:
            reply.kind = QuarantineListReplyKind::BadServiceAnswer;
            return reply;
        case ChannelState::Ok:
            break;
    }

    const nlohmann::json& body = raw.response.body;
    if (is_unknown_op_body(body)) {
        reply.kind = QuarantineListReplyKind::NotAvailableInBuild;
        return reply;
    }
    const auto ok_it = body.find("ok");
    if (ok_it == body.end() || !ok_it->is_boolean()) {
        reply.kind = QuarantineListReplyKind::BadServiceAnswer;
        return reply;
    }
    if (!ok_it->get<bool>()) {
        reply.kind = QuarantineListReplyKind::Refused;
        if (body.contains("detail") && body["detail"].is_string() && !body["detail"].get<std::string>().empty()) {
            reply.detail = body["detail"].get<std::string>();
        } else if (body.contains("error") && body["error"].is_string()) {
            reply.detail = body["error"].get<std::string>();
        }
        return reply;
    }
    const auto items_it = body.find("items");
    if (items_it == body.end() || !items_it->is_array()) {
        reply.kind = QuarantineListReplyKind::BadServiceAnswer;
        return reply;
    }
    for (const nlohmann::json& entry : *items_it) {
        if (!entry.is_object() || !entry.contains("id") || !entry["id"].is_string()) {
            reply.kind = QuarantineListReplyKind::BadServiceAnswer;
            reply.items.clear();
            return reply;
        }
        QuarantineItemData item;
        item.id = entry["id"].get<std::string>();
        if (entry.contains("original_path") && entry["original_path"].is_string()) {
            item.original_path = entry["original_path"].get<std::string>();
        }
        if (entry.contains("sha256") && entry["sha256"].is_string()) {
            item.sha256 = entry["sha256"].get<std::string>();
        }
        if (entry.contains("size") && entry["size"].is_number_unsigned()) {
            item.size = entry["size"].get<std::uint64_t>();
        }
        if (entry.contains("quarantined_at") && entry["quarantined_at"].is_string()) {
            item.quarantined_at = entry["quarantined_at"].get<std::string>();
        }
        if (entry.contains("verdict") && entry["verdict"].is_string()) {
            item.verdict = entry["verdict"].get<std::string>();
        }
        if (entry.contains("score") && entry["score"].is_number_integer()) {
            item.score = entry["score"].get<int>();
        }
        if (entry.contains("removal") && entry["removal"].is_string()) {
            item.removal = entry["removal"].get<std::string>();
        }
        if (entry.contains("damaged") && entry["damaged"].is_boolean()) {
            item.damaged = entry["damaged"].get<bool>();
        }
        if (entry.contains("damage") && entry["damage"].is_string()) {
            item.damage = entry["damage"].get<std::string>();
        }
        reply.items.push_back(std::move(item));
    }
    reply.kind = QuarantineListReplyKind::Items;
    return reply;
}

QuarantineActionReply ServiceClient::executeQuarantineAdd(const std::string& path_utf8,
                                                          const std::string& sha256,
                                                          const std::string& verdict,
                                                          int score) {
    QuarantineActionReply reply;
    reply.action = QuarantineActionKind::Add;
    const nlohmann::json req_body = {
        {"path", path_utf8},
        {"sha256", sha256},
        {"verdict", verdict},
        {"score", score},
        {"confirm", true},
    };
    const RawCallOutcome raw = performCall("quarantine.add", req_body);
    switch (raw.channel) {
        case ChannelState::ServiceNotRunning:
            reply.kind = QuarantineActionReplyKind::ServiceNotRunning;
            return reply;
        case ChannelState::HeldByOtherAccount:
            reply.kind = QuarantineActionReplyKind::HeldByOtherAccount;
            return reply;
        case ChannelState::BadServiceAnswer:
            reply.kind = QuarantineActionReplyKind::BadServiceAnswer;
            return reply;
        case ChannelState::Ok:
            break;
    }
    const nlohmann::json& body = raw.response.body;
    if (is_unknown_op_body(body)) {
        reply.kind = QuarantineActionReplyKind::NotAvailableInBuild;
        return reply;
    }
    const auto ok_it = body.find("ok");
    if (ok_it == body.end() || !ok_it->is_boolean()) {
        reply.kind = QuarantineActionReplyKind::BadServiceAnswer;
        return reply;
    }
    if (!ok_it->get<bool>()) {
        reply.kind = QuarantineActionReplyKind::Refused;
        if (body.contains("detail") && body["detail"].is_string() && !body["detail"].get<std::string>().empty()) {
            reply.detail = body["detail"].get<std::string>();
        } else if (body.contains("error") && body["error"].is_string()) {
            reply.detail = body["error"].get<std::string>();
        }
        return reply;
    }
    reply.kind = QuarantineActionReplyKind::Ok;
    if (body.contains("item") && body["item"].is_object() && body["item"].contains("id") &&
        body["item"]["id"].is_string()) {
        reply.detail = body["item"]["id"].get<std::string>();
    }
    return reply;
}

QuarantineActionReply ServiceClient::executeQuarantineIdOp(QuarantineActionKind action,
                                                           const std::string& op,
                                                           const std::string& id) {
    QuarantineActionReply reply;
    reply.action = action;
    const nlohmann::json req_body = {
        {"id", id},
        {"confirm", true},
    };
    const RawCallOutcome raw = performCall(op, req_body);
    switch (raw.channel) {
        case ChannelState::ServiceNotRunning:
            reply.kind = QuarantineActionReplyKind::ServiceNotRunning;
            return reply;
        case ChannelState::HeldByOtherAccount:
            reply.kind = QuarantineActionReplyKind::HeldByOtherAccount;
            return reply;
        case ChannelState::BadServiceAnswer:
            reply.kind = QuarantineActionReplyKind::BadServiceAnswer;
            return reply;
        case ChannelState::Ok:
            break;
    }
    const nlohmann::json& body = raw.response.body;
    if (is_unknown_op_body(body)) {
        reply.kind = QuarantineActionReplyKind::NotAvailableInBuild;
        return reply;
    }
    const auto ok_it = body.find("ok");
    if (ok_it == body.end() || !ok_it->is_boolean()) {
        reply.kind = QuarantineActionReplyKind::BadServiceAnswer;
        return reply;
    }
    if (!ok_it->get<bool>()) {
        reply.kind = QuarantineActionReplyKind::Refused;
        if (body.contains("detail") && body["detail"].is_string() && !body["detail"].get<std::string>().empty()) {
            reply.detail = body["detail"].get<std::string>();
        } else if (body.contains("error") && body["error"].is_string()) {
            reply.detail = body["error"].get<std::string>();
        }
        return reply;
    }
    reply.kind = QuarantineActionReplyKind::Ok;
    if (body.contains("restored_to") && body["restored_to"].is_string()) {
        reply.detail = body["restored_to"].get<std::string>();
    }
    return reply;
}

ReservedOpReply ServiceClient::executeReservedOp(const std::string& op) {
    ReservedOpReply reply;
    const RawCallOutcome raw = performCall(op, nlohmann::json::object());
    switch (raw.channel) {
        case ChannelState::ServiceNotRunning:
            reply.kind = ReservedOpReplyKind::ServiceNotRunning;
            return reply;
        case ChannelState::HeldByOtherAccount:
            reply.kind = ReservedOpReplyKind::HeldByOtherAccount;
            return reply;
        case ChannelState::BadServiceAnswer:
            reply.kind = ReservedOpReplyKind::BadServiceAnswer;
            return reply;
        case ChannelState::Ok:
            break;
    }

    if (is_unknown_op_body(raw.response.body)) {
        reply.kind = ReservedOpReplyKind::NotAvailableInBuild;
        return reply;
    }

    // Protocol version 1 reserves quarantine.* and trusted.* without defining a response body;
    // do not invent fields not present in INTERFACES.md version 1.
    reply.kind = ReservedOpReplyKind::BadServiceAnswer;
    return reply;
}

}  // namespace mie::ui
