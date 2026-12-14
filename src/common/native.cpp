#include "native.h"

#include <psapi.h>
#include <thread>
#include <condition_variable>

namespace kitty::native {

// ---------------------------------------------------------------- ntdll

typedef LONG NTSTATUS_;
typedef NTSTATUS_(NTAPI* NtQSI)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_(NTAPI* NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_(NTAPI* NtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static FARPROC ntdll(const char* fn) {
    static HMODULE h = GetModuleHandleW(L"ntdll.dll");
    return h ? GetProcAddress(h, fn) : nullptr;
}

static const LONG kInfoLengthMismatch = (LONG)0xC0000004;

// Returns a buffer filled by NtQuerySystemInformation, growing until it fits.
static std::vector<uint8_t> querySystem(ULONG cls, size_t start = 1 << 16) {
    auto fn = (NtQSI)ntdll("NtQuerySystemInformation");
    std::vector<uint8_t> buf;
    if (!fn) return buf;
    size_t size = start;
    for (int i = 0; i < 12; i++) {
        buf.assign(size, 0);
        ULONG need = 0;
        LONG st = fn(cls, buf.data(), (ULONG)buf.size(), &need);
        if (st >= 0) return buf;
        if (st != kInfoLengthMismatch) { buf.clear(); return buf; }
        size = std::max<size_t>(size * 2, (size_t)need + 65536);
    }
    buf.clear();
    return buf;
}

struct US { USHORT Length, MaximumLength; PWSTR Buffer; };

// x64 layouts of SYSTEM_PROCESS_INFORMATION / SYSTEM_THREAD_INFORMATION.
struct SysThread {
    LARGE_INTEGER KernelTime, UserTime, CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    HANDLE UniqueProcess, UniqueThread;
    LONG Priority, BasePriority;
    ULONG ContextSwitches, ThreadState, WaitReason;
};
struct SysProcess {
    ULONG NextEntryOffset, NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount, NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime, UserTime, KernelTime;
    US ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId, InheritedFromUniqueProcessId;
    ULONG HandleCount, SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize, VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage,
           QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage, PrivatePageCount;
    LARGE_INTEGER ReadOperationCount, WriteOperationCount, OtherOperationCount,
                  ReadTransferCount, WriteTransferCount, OtherTransferCount;
};
static_assert(sizeof(void*) != 8 || sizeof(SysThread) == 0x50, "SYSTEM_THREAD_INFORMATION layout");
static_assert(sizeof(void*) != 8 || sizeof(SysProcess) == 0x100, "SYSTEM_PROCESS_INFORMATION layout");

// ---------------------------------------------------------------- privileges / processes

bool enableDebugPrivilege() {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
              GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

std::vector<Process> snapshot() {
    std::vector<Process> out;
    auto buf = querySystem(5 /*SystemProcessInformation*/, 1 << 20);
    if (buf.empty()) return out;
    size_t off = 0;
    while (off + sizeof(SysProcess) <= buf.size()) {
        auto* p = (const SysProcess*)(buf.data() + off);
        Process pr;
        pr.pid = (DWORD)(ULONG_PTR)p->UniqueProcessId;
        pr.parentPid = (DWORD)(ULONG_PTR)p->InheritedFromUniqueProcessId;
        pr.created = p->CreateTime.QuadPart;
        pr.sessionId = p->SessionId;
        if (p->ImageName.Buffer && p->ImageName.Length) pr.name.assign(p->ImageName.Buffer, p->ImageName.Length / 2);
        else if (pr.pid == 0) pr.name = L"Idle";
        auto* t = (const SysThread*)(p + 1);
        for (ULONG i = 0; i < p->NumberOfThreads; i++) {
            if ((const uint8_t*)(t + i + 1) > buf.data() + buf.size()) break;
            Thread th;
            th.tid = (DWORD)(ULONG_PTR)t[i].UniqueThread;
            th.startAddress = (uint64_t)t[i].StartAddress;
            th.state = t[i].ThreadState;
            th.waitReason = t[i].WaitReason;
            th.created = t[i].CreateTime.QuadPart;
            pr.threads.push_back(th);
        }
        out.push_back(std::move(pr));
        if (!p->NextEntryOffset) break;
        off += p->NextEntryOffset;
    }
    return out;
}

const Process* findByName(const std::vector<Process>& all, const wchar_t* name) {
    for (auto& p : all) if (_wcsicmp(p.name.c_str(), name) == 0) return &p;
    return nullptr;
}

std::wstring imagePath(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t b[32768];
    DWORD n = 32768;
    std::wstring r;
    if (QueryFullProcessImageNameW(h, 0, b, &n)) r.assign(b, n);
    CloseHandle(h);
    return r;
}

Time processStartTime(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    FILETIME c, e, k, u;
    Time t = GetProcessTimes(h, &c, &e, &k, &u) ? fromFileTime(c) : 0;
    CloseHandle(h);
    return t;
}

std::wstring commandLine(DWORD pid) {
    // ProcessCommandLineInformation (60), Windows 8.1+.
    auto fn = (NtQIP)ntdll("NtQueryInformationProcess");
    if (!fn) return {};
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    std::vector<uint8_t> buf(8192);
    ULONG need = 0;
    LONG st = fn(h, 60, buf.data(), (ULONG)buf.size(), &need);
    if (st == kInfoLengthMismatch || (st < 0 && need > buf.size())) {
        buf.resize(need + 16);
        st = fn(h, 60, buf.data(), (ULONG)buf.size(), &need);
    }
    CloseHandle(h);
    if (st < 0) return {};
    auto* us = (const US*)buf.data();
    if (!us->Buffer || !us->Length) return {};
    return std::wstring(us->Buffer, us->Length / 2);
}

// ---------------------------------------------------------------- services

ServiceState service(const wchar_t* name) {
    ServiceState s;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return s;
    SC_HANDLE h = OpenServiceW(scm, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (h) {
        s.exists = true;
        SERVICE_STATUS_PROCESS sp{};
        DWORD need = 0;
        if (QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (LPBYTE)&sp, sizeof(sp), &need)) {
            s.state = sp.dwCurrentState;
            s.pid = sp.dwProcessId;
        }
        QueryServiceConfigW(h, nullptr, 0, &need);
        if (need) {
            std::vector<uint8_t> b(need);
            auto* qc = (QUERY_SERVICE_CONFIGW*)b.data();
            if (QueryServiceConfigW(h, qc, need, &need)) {
                s.startType = qc->dwStartType;
                if (qc->lpBinaryPathName) s.binary = qc->lpBinaryPathName;
                if (qc->lpDisplayName) s.display = qc->lpDisplayName;
            }
        }
        CloseServiceHandle(h);
    }
    CloseServiceHandle(scm);
    return s;
}

DWORD servicePid(const wchar_t* name) { return service(name).pid; }

std::vector<std::wstring> servicesMatching(const wchar_t* prefix) {
    std::vector<std::wstring> out;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return out;
    DWORD need = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, 0x3FF /* all types, incl. per-user instances */, SERVICE_STATE_ALL, nullptr, 0, &need, &count, &resume, nullptr);
    std::vector<uint8_t> b(need + 4096);
    resume = 0;
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, 0x3FF /* all types, incl. per-user instances */, SERVICE_STATE_ALL, b.data(), (DWORD)b.size(), &need, &count, &resume, nullptr)) {
        auto* e = (ENUM_SERVICE_STATUS_PROCESSW*)b.data();
        size_t pl = wcslen(prefix);
        for (DWORD i = 0; i < count; i++)
            if (_wcsnicmp(e[i].lpServiceName, prefix, pl) == 0) out.emplace_back(e[i].lpServiceName);
    }
    CloseServiceHandle(scm);
    return out;
}

// ---------------------------------------------------------------- threads / modules / memory

uint64_t threadWin32Start(DWORD tid) {
    auto fn = (NtQIT)ntdll("NtQueryInformationThread");
    if (!fn) return 0;
    HANDLE h = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!h) h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!h) return 0;
    PVOID start = nullptr;
    LONG st = fn(h, 9 /*ThreadQuerySetWin32StartAddress*/, &start, sizeof(start), nullptr);
    CloseHandle(h);
    return st >= 0 ? (uint64_t)start : 0;
}

std::vector<Module> modules(HANDLE process) {
    std::vector<Module> out;
    std::vector<HMODULE> mods(1024);
    DWORD need = 0;
    for (int tries = 0; tries < 3; tries++) {
        if (!EnumProcessModulesEx(process, mods.data(), (DWORD)(mods.size() * sizeof(HMODULE)), &need, LIST_MODULES_ALL)) return out;
        if (need <= mods.size() * sizeof(HMODULE)) break;
        mods.resize(need / sizeof(HMODULE) + 64);
    }
    size_t n = std::min<size_t>(need / sizeof(HMODULE), mods.size());
    wchar_t path[32768];
    for (size_t i = 0; i < n; i++) {
        MODULEINFO mi{};
        if (!GetModuleInformation(process, mods[i], &mi, sizeof(mi))) continue;
        Module m;
        m.base = (uint64_t)mi.lpBaseOfDll;
        m.size = mi.SizeOfImage;
        DWORD len = GetModuleFileNameExW(process, mods[i], path, 32768);
        m.path.assign(path, len);
        size_t s = m.path.find_last_of(L'\\');
        m.name = s == std::wstring::npos ? m.path : m.path.substr(s + 1);
        out.push_back(std::move(m));
    }
    std::sort(out.begin(), out.end(), [](const Module& a, const Module& b) { return a.base < b.base; });
    return out;
}

const Module* findModule(const std::vector<Module>& mods, uint64_t addr) {
    auto it = std::upper_bound(mods.begin(), mods.end(), addr, [](uint64_t a, const Module& m) { return a < m.base; });
    if (it == mods.begin()) return nullptr;
    --it;
    return it->contains(addr) ? &*it : nullptr;
}

std::wstring mappedFileName(HANDLE process, uint64_t addr) {
    wchar_t b[32768];
    DWORD n = GetMappedFileNameW(process, (LPVOID)addr, b, 32768);
    if (!n) return {};
    return devicePathToDos(std::wstring(b, n));
}

bool isExecutable(DWORD p) {
    p &= 0xFF;
    return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

bool Region::executable() const { return committed() && isExecutable(protect) && !(protect & PAGE_GUARD); }
bool Region::readable() const {
    if (!committed() || (protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
    return (protect & 0xFF) != 0;
}

std::vector<Region> regions(HANDLE process) {
    std::vector<Region> out;
    uint64_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi;
    while (VirtualQueryEx(process, (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        Region r;
        r.base = (uint64_t)mbi.BaseAddress;
        r.allocBase = (uint64_t)mbi.AllocationBase;
        r.size = mbi.RegionSize;
        r.state = mbi.State;
        r.protect = mbi.Protect;
        r.type = mbi.Type;
        r.allocProtect = mbi.AllocationProtect;
        if (r.state != MEM_FREE) out.push_back(r);
        uint64_t next = r.base + r.size;
        if (next <= addr) break;
        addr = next;
        if (out.size() > 500000) break;
    }
    return out;
}

const Region* findRegion(const std::vector<Region>& regs, uint64_t addr) {
    auto it = std::upper_bound(regs.begin(), regs.end(), addr, [](uint64_t a, const Region& r) { return a < r.base; });
    if (it == regs.begin()) return nullptr;
    --it;
    return (addr >= it->base && addr < it->base + it->size) ? &*it : nullptr;
}

size_t readMemory(HANDLE process, uint64_t addr, void* buf, size_t len) {
    SIZE_T got = 0;
    if (ReadProcessMemory(process, (LPCVOID)addr, buf, len, &got) && got == len) return len;
    size_t total = 0;
    auto* dst = (uint8_t*)buf;
    uint64_t a = addr;
    while (total < len) {
        size_t chunk = std::min<size_t>(len - total, 0x1000 - (a & 0xFFF));
        SIZE_T g = 0;
        if (ReadProcessMemory(process, (LPCVOID)a, dst + total, chunk, &g) && g == chunk) {
        } else {
            memset(dst + total, 0, chunk);
            if (total == 0) return 0;   // first page unreadable: treat as failure
        }
        total += chunk;
        a += chunk;
    }
    return total;
}

std::string protectText(DWORD p) {
    std::string s;
    switch (p & 0xFF) {
    case PAGE_NOACCESS: s = "NA"; break;
    case PAGE_READONLY: s = "R"; break;
    case PAGE_READWRITE: s = "RW"; break;
    case PAGE_WRITECOPY: s = "WC"; break;
    case PAGE_EXECUTE: s = "X"; break;
    case PAGE_EXECUTE_READ: s = "RX"; break;
    case PAGE_EXECUTE_READWRITE: s = "RWX"; break;
    case PAGE_EXECUTE_WRITECOPY: s = "WCX"; break;
    default: s = hex(p);
    }
    if (p & PAGE_GUARD) s += "+G";
    return s;
}

// ---------------------------------------------------------------- paths / drivers

std::wstring devicePathToDos(const std::wstring& dev) {
    static std::vector<std::pair<std::wstring, std::wstring>> map = [] {
        std::vector<std::pair<std::wstring, std::wstring>> m;
        wchar_t drives[512];
        DWORD n = GetLogicalDriveStringsW(512, drives);
        for (wchar_t* d = drives; d < drives + n && *d; d += wcslen(d) + 1) {
            wchar_t name[3] = { d[0], L':', 0 };
            wchar_t target[1024];
            if (QueryDosDeviceW(name, target, 1024)) m.emplace_back(target, name);
        }
        return m;
    }();
    for (auto& [devName, letter] : map) {
        if (dev.size() > devName.size() && _wcsnicmp(dev.c_str(), devName.c_str(), devName.size()) == 0 && dev[devName.size()] == L'\\')
            return letter + dev.substr(devName.size());
    }
    std::wstring l = lower(dev);
    if (l.rfind(L"\\systemroot\\", 0) == 0) return windowsDir() + dev.substr(11);
    if (l.rfind(L"\\??\\", 0) == 0) return dev.substr(4);
    if (l.rfind(L"system32\\", 0) == 0) return windowsDir() + L"\\" + dev;
    return dev;
}

std::vector<Driver> loadedDrivers() {
    std::vector<Driver> out;
    std::vector<LPVOID> bases(2048);
    DWORD need = 0;
    if (!EnumDeviceDrivers(bases.data(), (DWORD)(bases.size() * sizeof(LPVOID)), &need)) return out;
    if (need > bases.size() * sizeof(LPVOID)) {
        bases.resize(need / sizeof(LPVOID) + 64);
        if (!EnumDeviceDrivers(bases.data(), (DWORD)(bases.size() * sizeof(LPVOID)), &need)) return out;
    }
    size_t n = std::min<size_t>(need / sizeof(LPVOID), bases.size());
    wchar_t b[1024];
    for (size_t i = 0; i < n; i++) {
        DWORD len = GetDeviceDriverFileNameW(bases[i], b, 1024);
        if (!len) continue;
        out.push_back({ (uint64_t)bases[i], devicePathToDos(std::wstring(b, len)) });
    }
    return out;
}

bool codeIntegrityOptions(DWORD& options) {
    auto fn = (NtQSI)ntdll("NtQuerySystemInformation");
    if (!fn) return false;
    struct { ULONG Length; ULONG Options; } ci{ 8, 0 };
    if (fn(103 /*SystemCodeIntegrityInformation*/, &ci, sizeof(ci), nullptr) < 0) return false;
    options = ci.Options;
    return true;
}

bool kernelDebuggerEnabled(bool& enabled, bool& notPresent) {
    auto fn = (NtQSI)ntdll("NtQuerySystemInformation");
    if (!fn) return false;
    struct { BOOLEAN Enabled; BOOLEAN NotPresent; } kd{};
    if (fn(35 /*SystemKernelDebuggerInformation*/, &kd, sizeof(kd), nullptr) < 0) return false;
    enabled = kd.Enabled != 0;
    notPresent = kd.NotPresent != 0;
    return true;
}

bool secureBootEnabled(bool& on) {
    DWORD v = 0;
    if (!regDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled", v)) return false;
    on = v != 0;
    return true;
}

// ---------------------------------------------------------------- handles

struct HandleEntryEx {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

std::vector<HandleInfo> fileHandles(DWORD pid, DWORD timeoutMs) {
    std::vector<HandleInfo> out;
    auto buf = querySystem(64 /*SystemExtendedHandleInformation*/, 4 << 20);
    if (buf.size() < 16) return out;
    ULONG_PTR count = *(ULONG_PTR*)buf.data();
    auto* e = (const HandleEntryEx*)(buf.data() + 2 * sizeof(ULONG_PTR));
    size_t maxCount = (buf.size() - 2 * sizeof(ULONG_PTR)) / sizeof(HandleEntryEx);
    count = std::min<ULONG_PTR>(count, maxCount);

    HANDLE proc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
    if (!proc) return out;

    std::vector<HandleEntryEx> mine;
    for (ULONG_PTR i = 0; i < count; i++) if (e[i].UniqueProcessId == pid) mine.push_back(e[i]);

    // GetFinalPathNameByHandle can block on odd handles, so the work runs on a helper thread
    // and we stop waiting once the time is up.
    struct Shared {
        std::mutex m;
        std::condition_variable cv;
        std::vector<HandleInfo> found;
        bool done = false;
    };
    auto sh = std::make_shared<Shared>();
    std::thread worker([sh, proc, mine]() {
        for (auto& h : mine) {
            HANDLE dup = nullptr;
            if (!DuplicateHandle(proc, (HANDLE)h.HandleValue, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS)) continue;
            if (GetFileType(dup) == FILE_TYPE_DISK) {
                wchar_t b[2048];
                DWORD n = GetFinalPathNameByHandleW(dup, b, 2048, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                if (n && n < 2048) {
                    std::wstring p(b, n);
                    if (p.rfind(L"\\\\?\\", 0) == 0) p = p.substr(4);
                    HandleInfo hi{ (uint64_t)h.HandleValue, h.ObjectTypeIndex, h.GrantedAccess, p };
                    std::lock_guard<std::mutex> g(sh->m);
                    sh->found.push_back(hi);
                }
            }
            CloseHandle(dup);
        }
        CloseHandle(proc);
        std::lock_guard<std::mutex> g(sh->m);
        sh->done = true;
        sh->cv.notify_all();
    });
    {
        std::unique_lock<std::mutex> lk(sh->m);
        sh->cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] { return sh->done; });
        out = sh->found;
    }
    worker.detach();   // if it is stuck, it finishes (or dies with the process) on its own
    return out;
}

std::vector<Opener> openers(DWORD pid) {
    std::vector<Opener> out;
    HANDLE mine = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!mine) return out;
    auto buf = querySystem(64 /*SystemExtendedHandleInformation*/, 4 << 20);
    if (buf.size() >= 16) {
        ULONG_PTR count = *(ULONG_PTR*)buf.data();
        auto* e = (const HandleEntryEx*)(buf.data() + 2 * sizeof(ULONG_PTR));
        count = std::min<ULONG_PTR>(count, (buf.size() - 2 * sizeof(ULONG_PTR)) / sizeof(HandleEntryEx));
        DWORD self = GetCurrentProcessId();
        PVOID obj = nullptr;
        for (ULONG_PTR i = 0; i < count && !obj; i++)
            if (e[i].UniqueProcessId == self && e[i].HandleValue == (ULONG_PTR)mine) obj = e[i].Object;
        // Without the kernel address (no admin) there is nothing to match on.
        for (ULONG_PTR i = 0; obj && i < count; i++)
            if (e[i].Object == obj && e[i].UniqueProcessId != self && e[i].UniqueProcessId != pid)
                out.push_back({ (DWORD)e[i].UniqueProcessId, e[i].GrantedAccess });
    }
    CloseHandle(mine);
    return out;
}

std::string win32Error(DWORD code) {
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, (LPWSTR)&msg, 0, nullptr);
    std::string s = msg ? trim(u8(msg)) : fmt("error %lu", code);
    if (msg) LocalFree(msg);
    return s;
}

} // namespace kitty::native
