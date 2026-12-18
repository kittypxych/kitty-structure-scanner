// Shared helpers for the Kitty tools. Plain Win32 + STL, no other dependencies.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <map>
#include <mutex>
#include <regex>
#include <set>
#include <string>
#include <vector>

namespace kitty {

// ---------------------------------------------------------------- strings
std::string u8(const std::wstring& w);
std::string u8(const wchar_t* w);
std::wstring wide(const std::string& s);
std::string lower(std::string s);
std::wstring lower(std::wstring s);
std::string trim(const std::string& s);
bool icontains(const std::string& hay, const std::string& needle);
bool istarts(const std::string& s, const std::string& prefix);
bool iends(const std::string& s, const std::string& suffix);
bool iequals(const std::string& a, const std::string& b);
std::string fmt(const char* f, ...);
std::string replaceAll(std::string s, const std::string& from, const std::string& to);
std::vector<std::string> split(const std::string& s, char sep);
std::string join(const std::vector<std::string>& v, const std::string& sep);
// Collapses whitespace and cuts to max chars, adding "..." if cut.
std::string shorten(const std::string& s, size_t max);
// Replaces session-token values (--accessToken, --session, --clientId, --xuid, -D...token=) with <hidden>.
std::string hideSecrets(const std::string& s);
std::string fileName(const std::string& path);
std::string hex(uint64_t v);

// Case-insensitive regex, compiled once. Input is capped so a huge script can't blow the stack.
class Rx {
public:
    explicit Rx(const char* pattern);
    bool match(const std::string& s) const;
    // First match with ~50 chars of context before and ~90 after. Empty if no match.
    std::string around(const std::string& s, size_t max = 170) const;
    std::string group(const std::string& s, int g) const;
    const std::string& pattern() const { return pat_; }
private:
    std::string pat_;
    std::regex re_;
};

// ---------------------------------------------------------------- time
// All times are FILETIME ticks in UTC (100 ns since 1601). 0 means "unknown".
using Time = int64_t;
constexpr Time kSecond = 10000000LL;
constexpr Time kMinute = 60 * kSecond;
constexpr Time kHour = 60 * kMinute;
constexpr Time kDay = 24 * kHour;
Time now();
Time fromFileTime(const FILETIME& ft);
Time bootTime();
std::string timeText(Time t);   // local time, "2026-01-31 18:04:22"
std::string clockText(Time t);  // local time, "18:04:22"
std::string ageText(Time t);    // "12 min ago", "3 days ago"
// Parses "2026-01-31T18:04:22.1234567Z" (event log SystemTime).
Time parseIsoUtc(const std::string& s);
std::string isoUtc(Time t);

// ---------------------------------------------------------------- findings
enum class Sev { Info = 0, Review = 1, Suspicious = 2, Critical = 3 };

struct Finding {
    Sev sev = Sev::Info;
    int score = 1;              // 1..5, orders findings inside a severity
    std::string area;           // which check produced it
    std::string title;
    std::string why;            // plain English: what it means
    std::string verify;         // how staff can see it themselves
    std::string path;
    std::vector<std::pair<std::string, std::string>> fields;
    std::vector<std::string> notes;
    Time time = 0;
    std::string kind;           // used for cross-checking ("svc", "usn", "logclear" ...)
    std::string key;            // e.g. the required-service name
    bool direct = true;         // false: only seen inside a script / task, not confirmed to have run

    Finding& field(const std::string& k, const std::string& v) {
        if (!v.empty()) fields.emplace_back(k, v);
        return *this;
    }
    Finding& note(const std::string& n) { notes.push_back(n); return *this; }
};

class FindingList {
public:
    void add(Finding f);
    std::vector<Finding> sorted() const;   // most severe first, then newest first
    // Changes findings that are already in the list, under the lock (the UI reads the list while a scan runs).
    void edit(const std::function<void(std::vector<Finding*>&)>& fn);
    void clear();
    size_t size() const;
    int count(Sev s) const;
    uint64_t version() const { return version_.load(); }
private:
    mutable std::mutex m_;
    std::vector<std::unique_ptr<Finding>> items_;
    std::atomic<uint64_t> version_{0};
};

// ---------------------------------------------------------------- registry
bool regDword(HKEY root, const std::wstring& key, const std::wstring& value, DWORD& out);
bool regString(HKEY root, const std::wstring& key, const std::wstring& value, std::wstring& out);
bool regBinary(HKEY root, const std::wstring& key, const std::wstring& value, std::vector<uint8_t>& out);
std::vector<std::wstring> regSubkeys(HKEY root, const std::wstring& key);
struct RegValue { std::wstring name; DWORD type = 0; std::vector<uint8_t> data; };
std::vector<RegValue> regValues(HKEY root, const std::wstring& key);
std::wstring regValueString(const RegValue& v);
Time regKeyWriteTime(HKEY root, const std::wstring& key);

// ---------------------------------------------------------------- files / system
std::wstring env(const wchar_t* name);
std::wstring windowsDir();
std::wstring systemDrive();     // "C:"
bool fileExists(const std::wstring& p);
bool dirExists(const std::wstring& p);
bool readFile(const std::wstring& p, std::string& out, size_t maxBytes = 64 * 1024 * 1024);
Time fileWriteTime(const std::wstring& p);
uint64_t fileSize(const std::wstring& p);
// Lower-case hex SHA-256 of a file, "" if it can't be read or is bigger than maxBytes.
std::string sha256File(const std::wstring& p, uint64_t maxBytes = 512ull << 20);
// Lists a directory (non-recursive). Callback gets full path and find data.
void listDir(const std::wstring& dir, const std::function<void(const std::wstring&, const WIN32_FIND_DATAW&)>& cb);
// Recursive walk with a depth and file-count limit. Skips reparse points.
void walk(const std::wstring& dir, int maxDepth, size_t maxFiles,
          const std::function<void(const std::wstring&, const WIN32_FIND_DATAW&)>& cb);
bool isAdmin();
bool isClientOs();
std::string osName();
std::string computerName();
std::string userName();
std::wstring knownFolder(const GUID& id);
std::wstring userProfile();

// Where a path lives, in words staff understand.
enum class Place { Unknown, Windows, ProgramFiles, JavaHome, RecycleBin, Temp, Downloads, Desktop, Launcher, UserFolder, Removable, Other };
Place placeOf(const std::string& path, const std::string& javaHome = "");
const char* placeText(Place p);
bool riskyPlace(Place p);
bool isRemovableDrive(char letter);

} // namespace kitty
