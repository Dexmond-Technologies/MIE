// Joins the Authenticode check (mie/signature.hpp) to the scan pipeline's interface
// (mie::SignatureVerifier in mie/engine.hpp). Header-only so that the signature library
// does not depend on the pipeline.
#pragma once

#include <cstdint>
#include <span>
#include <utility>

#include "mie/engine.hpp"
#include "mie/signature.hpp"

namespace mie {

class AuthenticodeSignatureVerifier final : public SignatureVerifier {
public:
    explicit AuthenticodeSignatureVerifier(signature::Options options) : options_(std::move(options)) {}

    SignatureResult verify(std::span<const std::uint8_t> data, std::intptr_t native_handle) const override {
        const signature::Result checked = signature::verify(data, options_);
        SignatureResult out;
        out.status = checked.status;
        out.publisher = checked.publisher;  // empty when the reference has None
        out.publisher_allowed = checked.status == "valid" && checked.publisher_allowed;
        // Shipped profile (reviewer's condition 8): the walker alone never grants the cap.
        // On Windows the second check is WinVerifyTrust on `native_handle` (the worker's
        // handed-over handle, cap step 2, reviewer's B-4742); without one it answers "disagree"
        // (no cap): an archive member never gets the cap on Windows (D-24).
        if (out.publisher_allowed && options_.require_second_check &&
            !signature::second_check(data, checked, options_, native_handle).agree) {
            out.publisher_allowed = false;
        }
        return out;
    }

private:
    signature::Options options_;
};

}  // namespace mie
