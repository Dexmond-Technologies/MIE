// One MIE window per user (mie-ui). The first window listens on its own endpoint of MIE's local
// channel: the service endpoint's name plus ".ui" (same per-user folder on Linux, same per-user pipe
// name on Windows). A second launch finds it taken, asks the first window to show itself with one
// request {"op":"show"} and exits; it never opens a second window.
//
// The channel's own guard decides who is first: flock on "<name>.lock" (Linux) or the first pipe
// instance (Windows). Both end with the process, so a crashed window never blocks the next start.
#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <thread>

#include "mie/channel/transport.hpp"

namespace mie::ui {

inline constexpr const char* kShowOp = "show";
inline constexpr const char* kUiEndpointSuffix = ".ui";

// The window's endpoint. service_endpoint_override is mie-ui's --endpoint (empty: this user's
// default service endpoint). Empty name and `error` set on failure.
mie::channel::Endpoint ui_endpoint_for(const std::string& service_endpoint_override, std::string& error);

enum class InstanceRole {
    First,                 // this process is the window; `server` holds the endpoint
    ShownExisting,         // another window answered and was asked to show itself
    ExistingNotAnswering,  // another window holds the endpoint but did not answer in time
    Unguarded,             // the check itself failed; start anyway (r-01 D1: fail open)
};

struct InstanceClaim {
    InstanceRole role = InstanceRole::Unguarded;
    std::unique_ptr<mie::channel::Server> server;  // set for First only
    std::string detail;                            // why, for Unguarded and ExistingNotAnswering
};

// Takes the endpoint, or asks its holder to show itself. Retries while the holder is starting or
// exiting (lock held, socket not yet bound or already gone): up to kClaimAttempts tries, 250 ms apart.
inline constexpr int kClaimAttempts = 8;
inline constexpr int kClaimRetryMs = 250;
inline constexpr int kShowAnswerTimeoutMs = 2000;
InstanceClaim claim_single_instance(const mie::channel::Endpoint& ui_endpoint);

// The first window's listener: one thread, one connection at a time, receive timeout 1 s; it accepts
// only the exact request {"op":"show"} with an empty body, answers {"ok":true} and calls on_show.
// on_show runs on the listener thread; it must only post work to the GUI thread.
class InstanceListener {
public:
    InstanceListener(std::unique_ptr<mie::channel::Server> server, std::function<void()> on_show);
    ~InstanceListener();

    InstanceListener(const InstanceListener&) = delete;
    InstanceListener& operator=(const InstanceListener&) = delete;

private:
    void run();

    std::unique_ptr<mie::channel::Server> server_;
    std::function<void()> on_show_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

inline constexpr int kListenerAcceptTimeoutMs = 500;
inline constexpr int kListenerReceiveTimeoutMs = 1000;

}  // namespace mie::ui
