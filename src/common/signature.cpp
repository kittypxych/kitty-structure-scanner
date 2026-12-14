#include "signature.h"

#include <softpub.h>
#include <wintrust.h>
#include <mscat.h>
#include <wincrypt.h>

namespace kitty {

static const LONG kNoSignature = (LONG)TRUST_E_NOSIGNATURE;

bool SignInfo::microsoft() const {
    return valid() && (signer.rfind("Microsoft", 0) == 0);
}

std::string SignInfo::text() const {
    switch (state) {
    case SignState::Valid: return "signed by " + (signer.empty() ? std::string("a trusted publisher") : signer) + (catalog ? " (catalog)" : "");
    case SignState::NotSigned: return "NOT signed";
    case SignState::BadHash: return "signature BROKEN (file was modified after signing)";
    case SignState::Untrusted: return "signed, but the certificate is NOT trusted" + (signer.empty() ? std::string() : " (" + signer + ")");
    case SignState::Revoked: return "signed with a REVOKED certificate" + (signer.empty() ? std::string() : " (" + signer + ")");
    case SignState::Expired: return "signed, certificate expired" + (signer.empty() ? std::string() : " (" + signer + ")");
    case SignState::Missing: return "file is missing";
    default: return "signature could not be checked";
    }
}

static std::string signerFrom(HANDLE stateData) {
    std::string name;
    CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(stateData);
    if (!pd) return name;
    CRYPT_PROVIDER_SGNR* sg = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
    if (!sg) return name;
    CRYPT_PROVIDER_CERT* pc = WTHelperGetProvCertFromChain(sg, 0);
    if (!pc || !pc->pCert) return name;
    wchar_t b[512];
    if (CertGetNameStringW(pc->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, b, 512) > 1) name = u8(b);
    return name;
}

static SignState mapResult(LONG r) {
    switch (r) {
    case ERROR_SUCCESS: return SignState::Valid;
    case TRUST_E_NOSIGNATURE: case TRUST_E_SUBJECT_FORM_UNKNOWN: case TRUST_E_PROVIDER_UNKNOWN: return SignState::NotSigned;
    case TRUST_E_BAD_DIGEST: return SignState::BadHash;
    case CERT_E_REVOKED: return SignState::Revoked;
    case CERT_E_EXPIRED: return SignState::Expired;
    case CERT_E_UNTRUSTEDROOT: case CERT_E_CHAINING: case TRUST_E_EXPLICIT_DISTRUST: case CERT_E_UNTRUSTEDTESTROOT: return SignState::Untrusted;
    default: return SignState::Error;
    }
}

static LONG verify(WINTRUST_DATA& wd, std::string& signer) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    LONG r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    if (r == ERROR_SUCCESS || r == CERT_E_UNTRUSTEDROOT || r == CERT_E_EXPIRED || r == CERT_E_REVOKED || r == CERT_E_CHAINING)
        signer = signerFrom(wd.hWVTStateData);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    return r;
}

// Looks the file hash up in the system catalogs (most Windows files are signed this way).
static bool verifyCatalog(const std::wstring& path, const wchar_t* alg, SignInfo& out) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    HCATADMIN admin = nullptr;
    bool ok = false;
    if (CryptCATAdminAcquireContext2(&admin, nullptr, alg, nullptr, 0)) {
        DWORD hashLen = 0;
        CryptCATAdminCalcHashFromFileHandle2(admin, file, &hashLen, nullptr, 0);
        std::vector<BYTE> hash(hashLen ? hashLen : 64);
        if (hashLen && CryptCATAdminCalcHashFromFileHandle2(admin, file, &hashLen, hash.data(), 0)) {
            HCATINFO cat = CryptCATAdminEnumCatalogFromHash(admin, hash.data(), hashLen, 0, nullptr);
            if (cat) {
                CATALOG_INFO ci{ sizeof(ci) };
                if (CryptCATCatalogInfoFromContext(cat, &ci, 0)) {
                    std::wstring tag;
                    for (DWORD i = 0; i < hashLen; i++) { wchar_t h[3]; swprintf(h, 3, L"%02X", hash[i]); tag += h; }
                    WINTRUST_CATALOG_INFO wc{ sizeof(wc) };
                    wc.pcwszCatalogFilePath = ci.wszCatalogFile;
                    wc.pcwszMemberFilePath = path.c_str();
                    wc.pcwszMemberTag = tag.c_str();
                    wc.hMemberFile = file;
                    wc.pbCalculatedFileHash = hash.data();
                    wc.cbCalculatedFileHash = hashLen;
                    wc.hCatAdmin = admin;
                    WINTRUST_DATA wd{};
                    wd.dwUnionChoice = WTD_CHOICE_CATALOG;
                    wd.pCatalog = &wc;
                    std::string signer;
                    LONG r = verify(wd, signer);
                    out.state = mapResult(r);
                    out.signer = signer;
                    out.catalog = true;
                    ok = true;
                }
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
    }
    CloseHandle(file);
    return ok;
}

SignInfo checkSignature(const std::wstring& path) {
    static std::mutex m;
    static std::map<std::wstring, SignInfo> cache;
    std::wstring key = lower(path);
    {
        std::lock_guard<std::mutex> g(m);
        auto it = cache.find(key);
        if (it != cache.end()) return it->second;
    }
    SignInfo si;
    if (!fileExists(path)) {
        si.state = SignState::Missing;
    } else {
        WINTRUST_FILE_INFO fi{ sizeof(fi) };
        fi.pcwszFilePath = path.c_str();
        WINTRUST_DATA wd{};
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.pFile = &fi;
        std::string signer;
        LONG r = verify(wd, signer);
        si.state = mapResult(r);
        si.signer = signer;
        if (r == kNoSignature || si.state == SignState::NotSigned) {
            SignInfo cat;
            if (verifyCatalog(path, L"SHA256", cat) || verifyCatalog(path, nullptr, cat)) si = cat;
        }
    }
    std::lock_guard<std::mutex> g(m);
    cache[key] = si;
    return si;
}

} // namespace kitty
