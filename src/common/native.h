// Process, thread, memory and kernel queries. Everything here is read-only.
#pragma once
#include "kitty.h"

namespace kitty::native {

struct Thread {
    DWORD tid = 0;
    uint64_t startAddress = 0;   // from the kernel snapshot (often RtlUserThreadStart); use win32Start() for the real one
    ULONG state = 0;
    ULONG waitReason = 0;
    Time created = 0;
    // State 5 = Waiting, reason 5 = Suspended, 26 = WrSuspended (Windows 10+ naming).
    bool suspended() const { return state == 5 && (waitReason == 5 || waitReason == 26); }
};

struct Process {
    DWORD pid = 0;
    DWORD parentPid = 0;
    std::wstring name;
    Time created = 0;
    ULONG sessionId = 0;
    std::vector<Thread> threads;
};

struct Module {
    uint64_t base = 0;
    uint64_t size = 0;
    std::wstring path;
    std::wstring name;
    bool contains(uint64_t a) const { return a >= base && a < base + size; }
};

struct Region {
    uint64_t base = 0, allocBase = 0, size = 0;
    DWORD state = 0, protect = 0, type = 0, allocProtect = 0;
    bool committed() const { return state == MEM_COMMIT; }
    bool executable() const;
    bool readable() const;
};

struct Driver {
    uint64_t base = 0;
    std::wstring path;   // DOS path where possible
};

struct HandleInfo {
    uint64_t value = 0;
    uint16_t typeIndex = 0;
    uint32_t access = 0;
    std::wstring path;   // file handles only
};

bool enableDebugPrivilege();
std::vector<Process> snapshot();
const Process* findByName(const std::vector<Process>& all, const wchar_t* name);

std::wstring imagePath(DWORD pid);
Time processStartTime(DWORD pid);
std::wstring commandLine(DWORD pid);   // via PEB, works for 64-bit targets
DWORD servicePid(const wchar_t* service);
struct ServiceState { bool exists = false; DWORD state = 0; DWORD startType = 0; DWORD pid = 0; std::wstring binary; std::wstring display; };
ServiceState service(const wchar_t* name);
std::vector<std::wstring> servicesMatching(const wchar_t* prefix);

uint64_t threadWin32Start(DWORD tid);
std::vector<Module> modules(HANDLE process);
const Module* findModule(const std::vector<Module>& mods, uint64_t addr);
std::wstring mappedFileName(HANDLE process, uint64_t addr);
std::vector<Region> regions(HANDLE process);
const Region* findRegion(const std::vector<Region>& regs, uint64_t addr);
// Reads memory; falls back to page-by-page so one bad page doesn't fail the whole read.
size_t readMemory(HANDLE process, uint64_t addr, void* buf, size_t len);
std::string protectText(DWORD p);
bool isExecutable(DWORD protect);

std::wstring devicePathToDos(const std::wstring& dev);
std::vector<Driver> loadedDrivers();

// CODEINTEGRITY_OPTION_*: 0x01 enabled, 0x02 test signing, 0x80 debug mode, 0x400 HVCI running.
// Returns the raw CODEINTEGRITY_OPTION_* flags, or false if the query failed.
bool codeIntegrityOptions(DWORD& options);
bool kernelDebuggerEnabled(bool& enabled, bool& notPresent);
bool secureBootEnabled(bool& on);

// File handles held by a process (needs admin + debug privilege). Bounded by a timeout.
std::vector<HandleInfo> fileHandles(DWORD pid, DWORD timeoutMs = 4000);
// Other processes holding a handle to this process, with the access they were granted. Needs admin.
struct Opener { DWORD pid = 0; uint32_t access = 0; };
std::vector<Opener> openers(DWORD pid);

std::string win32Error(DWORD code);

} // namespace kitty::native
