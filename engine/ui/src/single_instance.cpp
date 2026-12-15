// One MIE window per user (mie-ui): see single_instance.hpp.
#include "single_instance.hpp"

#include <chrono>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#endif

#include <nlohmann/json.hpp>

namespace mie::ui {

namespace {

void sleep_ms(int ms) {
    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

mie::channel::Message show_request() {
    mie::channel::Message request;
    request.id = 1;
    request.type = mie::channel::MessageType::Request;
    request.op = kShowOp;
    request.body = nlohmann::json::object();
    return request;
}

bool is_exact_show_request(const mie::channel::Message& message) {
    return message.type == mie::channel::MessageType::Request && message.op == kShowOp &&
           message.body.is_object() && message.body.empty();
}

bool is_show_answer(const mie::channel::Message& message) {
    if (message.type != mie::channel::MessageType::Response || message.op != kShowOp ||
        !message.body.is_object()) {
        return false;
    }
    const auto ok = message.body.find("ok");
    return ok != message.body.end() && ok->is_boolean() && ok->get<bool>();
}

// Asks the holder of the endpoint to show its window. Returns ShownExisting or ExistingNotAnswering.
InstanceClaim ask_existing_to_show(mie::channel::Connection& connection) {
    InstanceClaim claim;
#ifdef _WIN32
    // The window being asked may come to the front only if this process, which the user just
    // started, lets it. The right ends at the user's next input (r-01 B-7158, A1 option b).
    ::AllowSetForegroundWindow(ASFW_ANY);
#endif
    std::string error;
    if (!connection.send(show_request(), error)) {
        claim.role = InstanceRole::ExistingNotAnswering;
        claim.detail = "sending the show request failed: " + error;
        return claim;
    }
    mie::channel::Message answer;
    if (!connection.receive(answer, kShowAnswerTimeoutMs, error)) {
        claim.role = InstanceRole::ExistingNotAnswering;
        claim.detail = "no answer to the show request: " + error;
        return claim;
    }
    if (!is_show_answer(answer)) {
        claim.role = InstanceRole::ExistingNotAnswering;
        claim.detail = "the answer to the show request was not {\"ok\":true}";
        return claim;
    }
    claim.role = InstanceRole::ShownExisting;
    return claim;
}

}  // namespace

mie::channel::Endpoint ui_endpoint_for(const std::string& service_endpoint_override, std::string& error) {
    error.clear();
    mie::channel::Endpoint service;
    if (!service_endpoint_override.empty()) {
        service.name = service_endpoint_override;
    } else {
        service = mie::channel::default_endpoint(error);
        if (service.name.empty()) {
            return mie::channel::Endpoint{};
        }
    }
    return mie::channel::Endpoint{service.name + kUiEndpointSuffix};
}

InstanceClaim claim_single_instance(const mie::channel::Endpoint& ui_endpoint) {
    std::string last_error;
    bool held_seen = false;  // some attempt saw the endpoint held by this user's window
    for (int attempt = 0; attempt < kClaimAttempts; ++attempt) {
        if (attempt > 0) {
            sleep_ms(kClaimRetryMs);
        }
        mie::channel::ListenStatus listen_status = mie::channel::ListenStatus::Error;
        std::string error;
        std::unique_ptr<mie::channel::Server> server = mie::channel::listen(ui_endpoint, listen_status, error);
        if (listen_status == mie::channel::ListenStatus::Ok && server != nullptr) {
            InstanceClaim claim;
            claim.role = InstanceRole::First;
            claim.server = std::move(server);
            return claim;
        }
        if (listen_status == mie::channel::ListenStatus::HeldByOtherAccount) {
            InstanceClaim claim;
            claim.role = InstanceRole::Unguarded;
            claim.detail = mie::channel::kHeldByOtherAccountMessage;
            return claim;
        }
        if (listen_status != mie::channel::ListenStatus::AlreadyRunning) {
            // Error. On Windows this includes "the name is in use and its owner could not be checked"
            // (the owner probe found the first window's pipe busy for a moment), so it is retried;
            // only an Error on every attempt starts without the guard (r-01 D1).
            last_error = error.empty() ? std::string("the window endpoint could not be opened") : error;
            continue;
        }
        held_seen = true;

        // Another window of this user holds the endpoint.
        mie::channel::ConnectStatus connect_status = mie::channel::ConnectStatus::Error;
        std::unique_ptr<mie::channel::Connection> connection =
            mie::channel::connect(ui_endpoint, connect_status, error);
        if (connect_status == mie::channel::ConnectStatus::Ok && connection != nullptr) {
            return ask_existing_to_show(*connection);
        }
        if (connect_status == mie::channel::ConnectStatus::HeldByOtherAccount) {
            InstanceClaim claim;
            claim.role = InstanceRole::Unguarded;
            claim.detail = mie::channel::kHeldByOtherAccountMessage;
            return claim;
        }
        // NotRunning or Error: the holder is starting (lock taken, not yet listening) or exiting
        // (listener gone, lock not yet released). Try again.
        last_error = error;
    }
    InstanceClaim claim;
    if (held_seen) {
        claim.role = InstanceRole::ExistingNotAnswering;
        claim.detail = "another window holds the endpoint but could not be reached" +
                       (last_error.empty() ? std::string() : ": " + last_error);
    } else {
        claim.role = InstanceRole::Unguarded;
        claim.detail = last_error;
    }
    return claim;
}

InstanceListener::InstanceListener(std::unique_ptr<mie::channel::Server> server, std::function<void()> on_show)
    : server_(std::move(server)), on_show_(std::move(on_show)) {
    thread_ = std::thread(&InstanceListener::run, this);
}

InstanceListener::~InstanceListener() {
    stop_.store(true);
    if (thread_.joinable()) {
        thread_.join();
    }
}

void InstanceListener::run() {
    while (!stop_.load()) {
        std::string error;
        std::unique_ptr<mie::channel::Connection> connection = server_->accept(kListenerAcceptTimeoutMs, error);
        if (connection == nullptr) {
            if (!error.empty()) {
                sleep_ms(200);  // a failing accept must not spin
            }
            continue;
        }
        mie::channel::Message request;
        if (!connection->receive(request, kListenerReceiveTimeoutMs, error) || !is_exact_show_request(request)) {
            continue;  // anything but the exact show request is dropped without an answer
        }
        if (on_show_) {
            on_show_();
        }
        mie::channel::Message answer;
        answer.id = request.id;
        answer.type = mie::channel::MessageType::Response;
        answer.op = kShowOp;
        answer.body = nlohmann::json{{"ok", true}};
        connection->send(answer, error);
    }
}

}  // namespace mie::ui
