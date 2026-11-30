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
        // D-12: it is asked for every walker-"valid" file (not only an allowed publisher's),
        // because a verified table is also what lets the overlay entropy leave its bytes out.
        bool agree = true;
        if (checked.certificate_table_verified && options_.require_second_check) {
            agree = signature::second_check(data, checked, options_, native_handle).agree;
        }
        if (!agree) {
            out.publisher_allowed = false;
        }
        out.certificate_table_verified = checked.certificate_table_verified && agree;
        out.cert_offset = checked.cert_offset;
        return out;
    }

private:
    signature::Options options_;
};

}  // namespace mie
