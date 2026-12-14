#pragma once
#include "kitty.h"

namespace kitty {

enum class SignState { Valid, NotSigned, BadHash, Untrusted, Revoked, Expired, Missing, Error };

struct SignInfo {
    SignState state = SignState::Error;
    std::string signer;      // certificate subject name, if signed
    bool catalog = false;    // signed through a Windows catalog instead of an embedded signature
    bool valid() const { return state == SignState::Valid; }
    bool microsoft() const;
    std::string text() const;   // "signed by Microsoft Windows", "NOT signed", ...
};

// Offline check (no revocation download). Results are cached per path.
SignInfo checkSignature(const std::wstring& path);

} // namespace kitty
