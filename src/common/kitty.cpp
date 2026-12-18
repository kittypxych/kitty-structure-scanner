#include "kitty.h"

#include <bcrypt.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <cstdarg>
#include <cstdio>
#include <cwctype>

namespace kitty {

// ================================================================ strings

std::string u8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}
std::string u8(const wchar_t* w) { return w ? u8(std::wstring(w)) : std::string(); }

std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::string lower(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c = char(c + 32);
    return s;
}
std::wstring lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

bool icontains(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    return lower(hay).find(lower(needle)) != std::string::npos;
}
bool istarts(const std::string& s, const std::string& p) {
    return s.size() >= p.size() && iequals(s.substr(0, p.size()), p);
}
bool iends(const std::string& s, const std::string& p) {
    return s.size() >= p.size() && iequals(s.substr(s.size() - p.size()), p);
}
bool iequals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = char(x + 32);
        if (y >= 'A' && y <= 'Z') y = char(y + 32);
        if (x != y) return false;
    }
    return true;
}

std::string fmt(const char* f, ...) {
    va_list ap;
    va_start(ap, f);
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(nullptr, 0, f, ap);
    va_end(ap);
    std::string s(n > 0 ? n : 0, '\0');
    if (n > 0) vsnprintf(s.data(), n + 1, f, ap2);
    va_end(ap2);
    return s;
}

std::string replaceAll(std::string s, const std::string& from, const std::string& to) {
    if (from.empty()) return s;
    size_t p = 0;
    while ((p = s.find(from, p)) != std::string::npos) { s.replace(p, from.size(), to); p += to.size(); }
    return s;
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    size_t a = 0;
    for (size_t i = 0; i <= s.size(); i++)
        if (i == s.size() || s[i] == sep) { out.push_back(s.substr(a, i - a)); a = i + 1; }
    return out;
}

std::string join(const std::vector<std::string>& v, const std::string& sep) {
    std::string r;
    for (size_t i = 0; i < v.size(); i++) { if (i) r += sep; r += v[i]; }
    return r;
}

std::string shorten(const std::string& s, size_t max) {
    std::string r;
    r.reserve(std::min(s.size(), max + 8));
    bool space = false;
    for (char c : s) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { space = !r.empty(); continue; }
        if (space) { r += ' '; space = false; }
        r += c;
        if (r.size() >= max) { r += "..."; break; }
    }
    return r;
}

std::string hideSecrets(const std::string& s) {
    // Launchers pass the player's live session token on the command line; reports get shared, so it must never reach one.
    static const std::regex re(R"~(((?:--(?:accessToken|session|clientId|xuid)(?:\s+|=))|-D[\w.-]*(?:token|session)=)(?!--)("[^"]*"|[^\s"]+))~",
                               std::regex::ECMAScript | std::regex::icase | std::regex::optimize);
    return std::regex_replace(s, re, "$1<hidden>");
}

std::string fileName(const std::string& path) {
    size_t p = path.find_last_of("\\/");
    return p == std::string::npos ? path : path.substr(p + 1);
}

std::string hex(uint64_t v) { return fmt("0x%llX", (unsigned long long)v); }

// libstdc++ and MSVC both match recursively; cap the input so a 1 MB script can't overflow the stack.
static const size_t kRxCap = 48 * 1024;

Rx::Rx(const char* pattern)
    : pat_(pattern), re_(pattern, std::regex::ECMAScript | std::regex::icase | std::regex::optimize) {}

bool Rx::match(const std::string& s) const {
    try {
        if (s.size() <= kRxCap) return std::regex_search(s, re_);
        for (size_t off = 0; off < s.size(); off += kRxCap - 512) {
            std::string part = s.substr(off, kRxCap);
            if (std::regex_search(part, re_)) return true;
        }
    } catch (...) {}
    return false;
}

std::string Rx::around(const std::string& s, size_t max) const {
    try {
        for (size_t off = 0; off < s.size(); off += kRxCap - 512) {
            std::string part = s.substr(off, kRxCap);
            std::smatch m;
            if (std::regex_search(part, m, re_)) {
                size_t a = m.position(0) > 50 ? m.position(0) - 50 : 0;
                size_t b = std::min(part.size(), (size_t)m.position(0) + m.length(0) + 90);
                return shorten(part.substr(a, b - a), max);
            }
            if (s.size() <= kRxCap) break;
        }
    } catch (...) {}
    return {};
}

std::string Rx::group(const std::string& s, int g) const {
    try {
        std::string part = s.size() > kRxCap ? s.substr(0, kRxCap) : s;
        std::smatch m;
        if (std::regex_search(part, m, re_) && g < (int)m.size() && m[g].matched) return m[g].str();
    } catch (...) {}
    return {};
}

// ================================================================ time

Time now() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return fromFileTime(ft);
}

Time fromFileTime(const FILETIME& ft) {
    return (Time)(((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
}

Time bootTime() {
    // Kernel boot time (what WMI calls LastBootUpTime). Falls back to the tick count.
    static Time t = [] {
        struct TimeOfDay { LARGE_INTEGER boot, current, bias; ULONG zone, reserved; ULONGLONG bootBias, sleepBias; } tod{};
        using Fn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
        auto fn = (Fn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
        if (fn && fn(3 /*SystemTimeOfDayInformation*/, &tod, sizeof(tod), nullptr) >= 0 && tod.boot.QuadPart > 0) return (Time)tod.boot.QuadPart;
        return now() - (Time)GetTickCount64() * 10000;
    }();
    return t;
}

static bool toLocal(Time t, SYSTEMTIME& st) {
    if (t <= 0) return false;
    FILETIME u{ (DWORD)(t & 0xFFFFFFFF), (DWORD)(t >> 32) }, l;
    return FileTimeToLocalFileTime(&u, &l) && FileTimeToSystemTime(&l, &st);
}

std::string timeText(Time t) {
    SYSTEMTIME st;
    if (!toLocal(t, st)) return "";
    return fmt("%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
}

std::string clockText(Time t) {
    SYSTEMTIME st;
    if (!toLocal(t, st)) return "";
    return fmt("%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
}

std::string ageText(Time t) {
    if (t <= 0) return "";
    Time d = now() - t;
    if (d < 0) return "in the future";
    if (d < 2 * kMinute) return "just now";
    if (d < 2 * kHour) return fmt("%lld min ago", (long long)(d / kMinute));
    if (d < 2 * kDay) return fmt("%lld hours ago", (long long)(d / kHour));
    return fmt("%lld days ago", (long long)(d / kDay));
}

Time parseIsoUtc(const std::string& s) {
    SYSTEMTIME st{};
    int y, mo, d, h, mi, sec;
    if (sscanf(s.c_str(), "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &sec) != 6) return 0;
    st.wYear = (WORD)y; st.wMonth = (WORD)mo; st.wDay = (WORD)d;
    st.wHour = (WORD)h; st.wMinute = (WORD)mi; st.wSecond = (WORD)sec;
    FILETIME ft;
    if (!SystemTimeToFileTime(&st, &ft)) return 0;
    Time t = fromFileTime(ft);
    size_t dot = s.find('.');
    if (dot != std::string::npos) {
        Time frac = 0; int digits = 0;
        for (size_t i = dot + 1; i < s.size() && isdigit((unsigned char)s[i]) && digits < 7; i++, digits++) frac = frac * 10 + (s[i] - '0');
        while (digits++ < 7) frac *= 10;
        t += frac;
    }
    return t;
}

std::string isoUtc(Time t) {
    FILETIME ft{ (DWORD)(t & 0xFFFFFFFF), (DWORD)(t >> 32) };
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&ft, &st)) return "1601-01-01T00:00:00.000Z";
    return fmt("%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
}

// ================================================================ findings

void FindingList::add(Finding f) {
    std::lock_guard<std::mutex> g(m_);
    items_.push_back(std::make_unique<Finding>(std::move(f)));
    version_++;
}

std::vector<Finding> FindingList::sorted() const {
    std::vector<Finding> v;
    {
        std::lock_guard<std::mutex> g(m_);
        v.reserve(items_.size());
        for (auto& p : items_) v.push_back(*p);
    }
    std::stable_sort(v.begin(), v.end(), [](const Finding& a, const Finding& b) {
        if (a.sev != b.sev) return a.sev > b.sev;
        if (a.score != b.score) return a.score > b.score;
        return a.time > b.time;
    });
    return v;
}

void FindingList::edit(const std::function<void(std::vector<Finding*>&)>& fn) {
    std::lock_guard<std::mutex> g(m_);
    std::vector<Finding*> v;
    for (auto& p : items_) v.push_back(p.get());
    fn(v);
    version_++;
}

void FindingList::clear() {
    std::lock_guard<std::mutex> g(m_);
    items_.clear();
    version_++;
}

size_t FindingList::size() const {
    std::lock_guard<std::mutex> g(m_);
    return items_.size();
}

int FindingList::count(Sev s) const {
    std::lock_guard<std::mutex> g(m_);
    int n = 0;
    for (auto& p : items_) if (p->sev == s) n++;
    return n;
}

// ================================================================ registry

static HKEY openKey(HKEY root, const std::wstring& key) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, key.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) return nullptr;
    return h;
}

bool regDword(HKEY root, const std::wstring& key, const std::wstring& value, DWORD& out) {
    DWORD size = sizeof(DWORD), type = 0;
    DWORD v = 0;
    if (RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_REG_DWORD, &type, &v, &size) != ERROR_SUCCESS) return false;
    out = v;
    return true;
}

bool regString(HKEY root, const std::wstring& key, const std::wstring& value, std::wstring& out) {
    DWORD size = 0;
    if (RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, nullptr, &size) != ERROR_SUCCESS) return false;
    std::wstring s(size / sizeof(wchar_t) + 1, L'\0');
    if (RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, s.data(), &size) != ERROR_SUCCESS) return false;
    s.resize(wcslen(s.c_str()));
    out = s;
    return true;
}

bool regBinary(HKEY root, const std::wstring& key, const std::wstring& value, std::vector<uint8_t>& out) {
    DWORD size = 0;
    if (RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_ANY, nullptr, nullptr, &size) != ERROR_SUCCESS) return false;
    out.resize(size);
    if (RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_ANY, nullptr, out.data(), &size) != ERROR_SUCCESS) return false;
    out.resize(size);
    return true;
}

std::vector<std::wstring> regSubkeys(HKEY root, const std::wstring& key) {
    std::vector<std::wstring> v;
    HKEY h = openKey(root, key);
    if (!h) return v;
    wchar_t name[512];
    for (DWORD i = 0;; i++) {
        DWORD n = 512;
        if (RegEnumKeyExW(h, i, name, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        v.emplace_back(name, n);
    }
    RegCloseKey(h);
    return v;
}

std::vector<RegValue> regValues(HKEY root, const std::wstring& key) {
    std::vector<RegValue> v;
    HKEY h = openKey(root, key);
    if (!h) return v;
    DWORD maxName = 0, maxData = 0;
    RegQueryInfoKeyW(h, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &maxName, &maxData, nullptr, nullptr);
    std::wstring name(maxName + 2, L'\0');
    std::vector<uint8_t> data(maxData + 2);
    for (DWORD i = 0;; i++) {
        DWORD n = (DWORD)name.size(), d = (DWORD)data.size(), type = 0;
        LONG r = RegEnumValueW(h, i, name.data(), &n, nullptr, &type, data.data(), &d);
        if (r != ERROR_SUCCESS) break;
        RegValue rv;
        rv.name.assign(name.c_str(), n);
        rv.type = type;
        rv.data.assign(data.begin(), data.begin() + d);
        v.push_back(std::move(rv));
    }
    RegCloseKey(h);
    return v;
}

std::wstring regValueString(const RegValue& v) {
    if ((v.type == REG_SZ || v.type == REG_EXPAND_SZ || v.type == REG_MULTI_SZ) && v.data.size() >= 2) {
        std::wstring s((const wchar_t*)v.data.data(), v.data.size() / 2);
        if (v.type == REG_MULTI_SZ) for (auto& c : s) if (c == 0) c = L'\n';
        while (!s.empty() && (s.back() == 0 || s.back() == L'\n')) s.pop_back();
        return s;
    }
    if (v.type == REG_DWORD && v.data.size() >= 4) return std::to_wstring(*(const DWORD*)v.data.data());
    return {};
}

Time regKeyWriteTime(HKEY root, const std::wstring& key) {
    HKEY h = openKey(root, key);
    if (!h) return 0;
    FILETIME ft{};
    RegQueryInfoKeyW(h, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &ft);
    RegCloseKey(h);
    return fromFileTime(ft);
}

// ================================================================ files / system

std::wstring env(const wchar_t* name) {
    wchar_t buf[32768];
    DWORD n = GetEnvironmentVariableW(name, buf, 32768);
    return (n && n < 32768) ? std::wstring(buf, n) : std::wstring();
}

std::wstring windowsDir() {
    wchar_t b[MAX_PATH];
    UINT n = GetWindowsDirectoryW(b, MAX_PATH);
    return std::wstring(b, n);
}

std::wstring systemDrive() { return windowsDir().substr(0, 2); }

bool fileExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool dirExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

bool readFile(const std::wstring& p, std::string& out, size_t maxBytes) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    GetFileSizeEx(h, &sz);
    if ((uint64_t)sz.QuadPart > maxBytes) { CloseHandle(h); return false; }
    out.resize((size_t)sz.QuadPart);
    size_t got = 0;
    while (got < out.size()) {
        DWORD n = 0;
        if (!ReadFile(h, out.data() + got, (DWORD)std::min<size_t>(out.size() - got, 1 << 24), &n, nullptr) || n == 0) break;
        got += n;
    }
    out.resize(got);
    CloseHandle(h);
    return true;
}

Time fileWriteTime(const std::wstring& p) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) return 0;
    return fromFileTime(d.ftLastWriteTime);
}

std::string sha256File(const std::wstring& path, uint64_t maxBytes) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hh = nullptr;
    std::string out;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(alg, &hh, nullptr, 0, nullptr, 0, 0) == 0) {
        std::vector<uint8_t> buf(1 << 20);
        DWORD n = 0;
        uint64_t total = 0;
        bool ok = true;
        while (ReadFile(f, buf.data(), (DWORD)buf.size(), &n, nullptr) && n) {
            BCryptHashData(hh, buf.data(), n, 0);
            total += n;
            if (total > maxBytes) { ok = false; break; }
        }
        uint8_t d[32];
        if (ok && BCryptFinishHash(hh, d, 32, 0) == 0)
            for (auto b : d) out += fmt("%02x", b);
    }
    if (hh) BCryptDestroyHash(hh);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(f);
    return out;
}

uint64_t fileSize(const std::wstring& p) {
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) return 0;
    return ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}

void listDir(const std::wstring& dir, const std::function<void(const std::wstring&, const WIN32_FIND_DATAW&)>& cb) {
    WIN32_FIND_DATAW fd;
    std::wstring base = dir;
    if (!base.empty() && base.back() != L'\\') base += L'\\';
    HANDLE h = FindFirstFileExW((base + L"*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        cb(base + fd.cFileName, fd);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void walkInner(const std::wstring& dir, int depth, int maxDepth, size_t& left,
                      const std::function<void(const std::wstring&, const WIN32_FIND_DATAW&)>& cb) {
    std::vector<std::wstring> subs;
    listDir(dir, [&](const std::wstring& p, const WIN32_FIND_DATAW& fd) {
        if (left == 0) return;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) subs.push_back(p);
            return;
        }
        left--;
        cb(p, fd);
    });
    if (depth >= maxDepth) return;
    for (auto& s : subs) { if (left == 0) return; walkInner(s, depth + 1, maxDepth, left, cb); }
}

void walk(const std::wstring& dir, int maxDepth, size_t maxFiles,
          const std::function<void(const std::wstring&, const WIN32_FIND_DATAW&)>& cb) {
    size_t left = maxFiles;
    walkInner(dir, 0, maxDepth, left, cb);
}

bool isAdmin() {
    BOOL member = FALSE;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID admins = nullptr;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins)) {
        CheckTokenMembership(nullptr, admins, &member);
        FreeSid(admins);
    }
    return member != FALSE;
}

bool isClientOs() {
    std::wstring t;
    if (regString(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions", L"ProductType", t))
        return _wcsicmp(t.c_str(), L"WinNT") == 0;
    return true;
}

std::string osName() {
    std::wstring name, build, disp;
    const wchar_t* k = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    regString(HKEY_LOCAL_MACHINE, k, L"ProductName", name);
    regString(HKEY_LOCAL_MACHINE, k, L"CurrentBuild", build);
    regString(HKEY_LOCAL_MACHINE, k, L"DisplayVersion", disp);
    // ProductName still says "Windows 10" on Windows 11.
    if (_wtoi(build.c_str()) >= 22000) {
        size_t p = name.find(L"Windows 10");
        if (p != std::wstring::npos) name.replace(p, 10, L"Windows 11");
    }
    std::string r = u8(name);
    if (!disp.empty()) r += " " + u8(disp);
    if (!build.empty()) r += " (build " + u8(build) + ")";
    return r;
}

std::string computerName() {
    wchar_t b[256]; DWORD n = 256;
    return GetComputerNameW(b, &n) ? u8(std::wstring(b, n)) : "";
}

std::string userName() {
    wchar_t b[256]; DWORD n = 256;
    return GetUserNameW(b, &n) ? u8(std::wstring(b)) : "";
}

std::wstring knownFolder(const GUID& id) {
    PWSTR p = nullptr;
    std::wstring r;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &p))) r = p;
    if (p) CoTaskMemFree(p);
    return r;
}

std::wstring userProfile() { return env(L"USERPROFILE"); }

bool isRemovableDrive(char letter) {
    wchar_t root[] = { (wchar_t)letter, L':', L'\\', 0 };
    return GetDriveTypeW(root) == DRIVE_REMOVABLE;
}

static const Rx& launcherRx() {
    static Rx rx(R"(\\\.minecraft\\|\\\.lunarclient\\|\\\.feather\\|\\\.badlion|\\badlion client\\|\\prismlauncher\\|\\polymc\\|\\multimc\\|\\atlauncher\\|\\curseforge\\|\\modrinthapp\\|\\com\.modrinth\.theseus\\|\\\.tlauncher\\|\\tlauncher\\|\\gdlauncher|\\\.labymod|\\salwyrr|\\pvplounge)");
    return rx;
}

Place placeOf(const std::string& path, const std::string& javaHome) {
    if (path.empty()) return Place::Unknown;
    std::string l = lower(path);
    if (l.rfind("\\??\\", 0) == 0) l = l.substr(4);
    std::string win = lower(u8(windowsDir())) + "\\";
    if (l.rfind(win, 0) == 0) return l.rfind(win + "temp\\", 0) == 0 ? Place::Temp : Place::Windows;
    if (!javaHome.empty() && l.rfind(lower(javaHome), 0) == 0) return Place::JavaHome;
    for (auto v : { L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramW6432" }) {
        std::string pf = lower(u8(env(v)));
        if (!pf.empty() && l.rfind(pf + "\\", 0) == 0) return Place::ProgramFiles;
    }
    if (l.find("\\$recycle.bin\\") != std::string::npos) return Place::RecycleBin;
    std::string tmp = lower(u8(env(L"TEMP")));
    if (!tmp.empty() && l.rfind(tmp + "\\", 0) == 0) return Place::Temp;
    if (l.find("\\appdata\\local\\temp\\") != std::string::npos) return Place::Temp;
    if (l.size() > 3 && l[1] == ':' && (l.compare(2, 6, "\\temp\\") == 0 || l.compare(2, 5, "\\tmp\\") == 0)) return Place::Temp;
    if (l.size() > 2 && l[1] == ':' && isRemovableDrive((char)toupper(l[0]))) return Place::Removable;
    static Rx down(R"(^[a-z]:\\users\\[^\\]+\\downloads\\)");
    static Rx desk(R"(^[a-z]:\\users\\[^\\]+\\(onedrive[^\\]*\\)?desktop\\)");
    if (down.match(l)) return Place::Downloads;
    if (desk.match(l)) return Place::Desktop;
    if (launcherRx().match(l)) return Place::Launcher;
    if (l.find(":\\users\\") == 1 || l.find(":\\programdata\\") == 1) return Place::UserFolder;
    return Place::Other;
}

const char* placeText(Place p) {
    switch (p) {
    case Place::Windows: return "Windows folder";
    case Place::ProgramFiles: return "Program Files";
    case Place::JavaHome: return "Java folder";
    case Place::RecycleBin: return "Recycle Bin";
    case Place::Temp: return "Temp folder";
    case Place::Downloads: return "Downloads folder";
    case Place::Desktop: return "Desktop";
    case Place::Launcher: return "launcher / .minecraft folder";
    case Place::UserFolder: return "user folder";
    case Place::Removable: return "removable (USB) drive";
    case Place::Other: return "other folder";
    default: return "unknown place";
    }
}

bool riskyPlace(Place p) {
    return p == Place::Temp || p == Place::Downloads || p == Place::Desktop || p == Place::RecycleBin || p == Place::Removable;
}

} // namespace kitty
