// The Windows second check's decision (detail::windows_agreement), fed made-up WinVerifyTrust
// answers (reviewer's T-1): no real file can make WinVerifyTrust succeed with another leaf or
// issuer, so the comparison is tested here, on every system. It agrees only when the leaf name,
// the issuing CA's key hash AND the verified digest all equal the walker's view of the scanned
// bytes (2-A2, and the digest binding found by the security review of cap step 2).
#include <cstdint>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "../src/signature/internal.hpp"

namespace {

using mie::signature::Result;
using mie::signature::detail::PrimaryView;
using mie::signature::detail::WindowsAnswer;
using mie::signature::detail::windows_agreement;

const std::string kIssuer = std::string(64, 'a');

Result walker() {
    Result r;
    r.status = "valid";
    r.has_publisher = true;
    r.publisher = "Microsoft Corporation";
    r.publisher_allowed = true;
    r.issuer_spki_sha256 = kIssuer;
    return r;
}

PrimaryView scanned() {
    PrimaryView v;
    v.signed_digest = {1, 2, 3, 4};
    v.image_digest = v.signed_digest;
    return v;
}

WindowsAnswer agreeing() {
    WindowsAnswer a;
    a.have_chain = true;
    a.publisher = "Microsoft Corporation";
    a.issuer_spki_sha256 = kIssuer;
    a.verified_digest = {1, 2, 3, 4};
    return a;
}

void disagrees(const Result& r, const WindowsAnswer& a, const std::string& reason) {
    const auto out = windows_agreement(r, scanned(), a);
    REQUIRE_FALSE(out.agree);
    REQUIRE(out.reason == reason);
}

}  // namespace

TEST_CASE("Windows second check: all three equal, so it agrees", "[signature]") {
    const auto out = windows_agreement(walker(), scanned(), agreeing());
    REQUIRE(out.agree);
}

TEST_CASE("Windows second check: any difference is a disagreement with its reason", "[signature]") {
    WindowsAnswer a = agreeing();
    a.publisher = "Microsoft Windows";
    disagrees(walker(), a, "WinVerifyTrust's signer is not the walker's publisher");

    a = agreeing();
    a.issuer_spki_sha256 = std::string(64, 'b');
    disagrees(walker(), a, "WinVerifyTrust's issuing CA is not the walker's");

    a = agreeing();
    a.verified_digest = {1, 2, 3, 5};  // a file changed after the worker read it
    disagrees(walker(), a, "the digest WinVerifyTrust verified is not the scanned file's");

    a = agreeing();
    a.verified_digest.clear();  // the system did not say which digest it verified
    disagrees(walker(), a, "the digest WinVerifyTrust verified is not the scanned file's");

    a = agreeing();
    a.have_chain = false;
    disagrees(walker(), a, "WinVerifyTrust gave no signer chain");

    Result r = walker();
    r.has_publisher = false;
    disagrees(r, agreeing(), "WinVerifyTrust's signer is not the walker's publisher");

    r = walker();
    r.status = "invalid";
    disagrees(r, agreeing(), "the walker's result is not valid");
}
