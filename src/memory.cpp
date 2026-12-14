// Memory and threads: code running inside the game that has no file behind it.
#include "scan.h"
#include "common/pe.h"
#include "common/signature.h"

#include <thread>

namespace ss {

namespace {

typedef LONG(NTAPI* NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
NtQIT ntQit() {
    static auto f = (NtQIT)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
    return f;
}

// libffi / JNA closure trampoline (endbr64; lea r10,[rip-0xb]; jmp [rip+7]). LWJGL and JNA make these for callbacks.
const uint8_t kFfi[] = { 0xF3, 0x0F, 0x1E, 0xFA, 0x4C, 0x8D, 0x15, 0xF5, 0xFF, 0xFF, 0xFF, 0xFF, 0x25 };

size_t countPattern(const std::vector<uint8_t>& b, const uint8_t* p, size_t n) {
    size_t c = 0;
    for (size_t i = 0; i + n <= b.size(); i++)
        if (b[i] == p[0] && !memcmp(&b[i], p, n)) c++, i += n - 1;
    return c;
}

bool findI(const std::vector<uint8_t>& b, const std::string& word) {
    if (word.empty() || b.size() < word.size()) return false;
    auto it = std::search(b.begin(), b.end(), word.begin(), word.end(),
                          [](uint8_t a, char c) { return tolower(a) == tolower((unsigned char)c); });
    return it != b.end();
}

bool findRaw(const std::vector<uint8_t>& b, const void* p, size_t n) {
    auto* s = (const uint8_t*)p;
    return std::search(b.begin(), b.end(), s, s + n) != b.end();
}

// Reads one allocation (all its regions) up to `cap` bytes. Unreadable pages stay zero.
std::vector<uint8_t> readAlloc(uint64_t base, uint64_t cap) {
    std::vector<uint8_t> buf;
    auto it = std::lower_bound(C.regs.begin(), C.regs.end(), base, [](const native::Region& r, uint64_t a) { return r.base < a; });
    for (; it != C.regs.end() && it->allocBase == base; ++it) {
        uint64_t off = it->base - base;
        if (off >= cap) break;
        uint64_t n = std::min<uint64_t>(it->size, cap - off);
        buf.resize(off + n);
        if (it->readable()) native::readMemory(C.h, it->base, buf.data() + off, n);
    }
    return buf;
}

// Words worth showing when they sit inside fileless code.
struct Word { const char* text; bool jni; };
const Word kWords[] = {
    { "JNI_GetCreatedJavaVMs", true }, { "JNI_CreateJavaVM", true }, { "jvm.dll", true }, { "JVM_DefineClass", true },
    { "GetProcAddress", false }, { "LoadLibraryA", false }, { "VirtualProtect", false }, { "wglSwapBuffers", false },
    { "ImGui", false }, { "killaura", false }, { "aimassist", false }, { "autoclicker", false }, { "triggerbot", false },
    { "selfdestruct", false }, { "self destruct", false }, { "hitbox", false },
};

void inspectBlock(ExecBlock& b, const std::vector<uint8_t>& buf) {
    for (auto c : buf) b.nonZero += c != 0;
    if (buf.size() >= 4 && !memcmp(buf.data(), "dtrR", 4)) { b.known = true; b.what = "hook trampolines (Microsoft Detours library)"; }
    size_t ffi = countPattern(buf, kFfi, sizeof(kFfi));
    if (!b.known && ffi && ffi * 40 >= b.nonZero / 2) { b.known = true; b.what = "libffi callbacks (LWJGL / JNA use these to call Java from native code)"; }

    bool dll = false;
    if (looksLikePe(buf.data(), buf.size(), &dll)) b.pe = true, b.peDetail = std::string("starts with a complete PE header (") + (dll ? "a DLL" : "an .exe") + ")";
    else if (findRaw(buf, "This program cannot be run in DOS mode", 38)) b.pe = true, b.peDetail = "contains the DOS stub text every .exe / .dll has (the header itself was wiped)";
    else {
        static const char sec[] = ".text\0\0\0";
        auto it = std::search(buf.begin(), buf.end(), sec, sec + 8);
        if (it != buf.end()) {
            size_t o = it - buf.begin();
            std::string next = o + 48 <= buf.size() ? std::string(buf.begin() + o + 40, buf.begin() + o + 48) : "";
            if (next.rfind(".rdata", 0) == 0 || next.rfind(".data", 0) == 0 || next.rfind(".pdata", 0) == 0)
                b.pe = true, b.peDetail = "contains a PE section table (.text, .rdata ...) without a header in front of it";
        }
    }
    if (b.pe) b.known = false;
    for (auto& w : kWords)
        if (findI(buf, w.text)) b.strings.push_back(w.text);
}

void findBlocksAndHidden() {
    struct Alloc { uint64_t base = 0, reserved = 0, committed = 0, exec = 0; uint32_t type = 0; DWORD execProt = 0; };
    std::map<uint64_t, Alloc> al;
    for (auto& r : C.regs) {
        auto& a = al[r.allocBase];
        a.base = r.allocBase;
        a.type = r.type;
        a.reserved += r.size;
        if (!r.committed()) continue;
        a.committed += r.size;
        if (r.executable()) { a.exec += r.size; if (!a.execProt) a.execProt = r.protect; }
    }

    // The JIT code cache: HotSpot reserves one big block (240 MB by default) and fills it with compiled Java code.
    uint64_t jit = 0, jitSize = 0;
    for (auto& [b, a] : al)
        if (a.type == MEM_PRIVATE && a.exec && a.reserved >= (16ull << 20) && a.reserved > jitSize) jit = b, jitSize = a.reserved;

    std::set<uint64_t> modBases;
    for (auto& m : C.mods) modBases.insert(m.base);
    std::vector<HiddenImage> cand;

    for (auto& [b, a] : al) {
        if (!a.exec) continue;
        if (a.type == MEM_IMAGE) {
            if (modBases.count(b)) continue;
            std::string path = u8(native::mappedFileName(C.h, b));
            if (iends(path, ".mui")) continue;
            if (C.t.wow64 && placeOf(path) == Place::Windows) continue;   // 64-bit helpers of 32-bit Java are never listed
            HiddenImage h;
            h.base = b, h.size = a.reserved, h.path = path, h.prot = native::protectText(a.execProt);
            cand.push_back(h);
            continue;
        }
        ExecBlock e;
        e.base = b, e.size = a.reserved, e.execBytes = a.exec, e.type = a.type;
        if (b == jit) {
            e.known = true;
            e.what = "Java JIT code cache (compiled Java code, normal)";
            e.nonZero = (size_t)a.exec;
        } else {
            inspectBlock(e, readAlloc(b, 32ull << 20));
            if (!e.known && e.nonZero < 256 && !e.pe) e.known = true, e.what = "empty";
        }
        C.blocks.push_back(std::move(e));
    }

    // A DLL can be mapped a moment before Windows lists it, or be on its way out. Look again before calling it hidden.
    if (!cand.empty()) {
        Sleep(400);
        auto again = native::modules(C.h);
        std::set<uint64_t> b2;
        for (auto& m : again) b2.insert(m.base);
        for (auto& h : cand) {
            if (b2.count(h.base)) continue;
            MEMORY_BASIC_INFORMATION m{};
            if (!VirtualQueryEx(C.h, (LPCVOID)h.base, &m, sizeof(m))) continue;
            if (m.State != MEM_COMMIT || m.Type != MEM_IMAGE || (uint64_t)m.AllocationBase != h.base) continue;
            C.hidden.push_back(h);
        }
        if (!again.empty()) C.mods = again;
    }
}

// Win32 start address + name of one thread.
bool queryThread(DWORD tid, uint64_t& start, std::string& name, uint64_t* teb = nullptr) {
    HANDLE h = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!h) h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!h) return false;
    PVOID s = nullptr;
    bool ok = ntQit() && ntQit()(h, 9 /*ThreadQuerySetWin32StartAddress*/, &s, sizeof(s), nullptr) >= 0;
    start = (uint64_t)s;
    typedef HRESULT(WINAPI * GetDesc)(HANDLE, PWSTR*);
    static auto getDesc = (GetDesc)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetThreadDescription");
    PWSTR d = nullptr;
    if (getDesc && SUCCEEDED(getDesc(h, &d)) && d) { name = u8(d); LocalFree(d); }
    if (teb) {
        struct { LONG exit; PVOID teb; PVOID cid[2]; ULONG_PTR aff; LONG pri, basePri; } tbi{};
        *teb = ntQit() && ntQit()(h, 0 /*ThreadBasicInformation*/, &tbi, sizeof(tbi), nullptr) >= 0 ? (uint64_t)tbi.teb : 0;
    }
    CloseHandle(h);
    return ok;
}

struct PeCache {
    std::vector<uint32_t> starts;
    std::vector<std::pair<std::string, uint32_t>> exports;
    uint32_t entry = 0;
    bool ok = false;
};
std::map<std::wstring, PeCache> g_pe;

const PeCache& peInfo(const native::Module& m) {
    auto it = g_pe.find(m.path);
    if (it != g_pe.end()) return it->second;
    PeCache c;
    if (auto pe = PeFile::load(m.path)) {
        c.starts = pe->functionStarts();
        c.exports = pe->exportRvas();
        c.entry = pe->entry;
        c.ok = !c.starts.empty();
    }
    return g_pe[m.path] = std::move(c);
}

std::string symbolAt(const native::Module& m, uint64_t a) {
    const PeCache& pe = peInfo(m);
    uint32_t rva = (uint32_t)(a - m.base);
    std::string best;
    uint32_t bestRva = 0;
    for (auto& [n, r] : pe.exports)
        if (r <= rva && r >= bestRva) best = n, bestRva = r;
    std::string mod = u8(m.name);
    if (best.empty() || rva - bestRva > 0x4000) return mod + fmt("+0x%X", rva);
    return rva == bestRva ? mod + "!" + best : mod + "!" + best + fmt("+0x%X", rva - bestRva);
}

// Is this a real function start in that DLL? Thread starts that land mid-function are a way to fake the start address.
bool functionStart(const native::Module& m, uint64_t a) {
    const PeCache& pe = peInfo(m);
    if (!pe.ok) return true;
    uint32_t rva = (uint32_t)(a - m.base);
    if (rva == pe.entry) return true;
    if (std::binary_search(pe.starts.begin(), pe.starts.end(), rva)) return true;
    for (auto& [n, r] : pe.exports) if (r == rva) return true;
    return false;
}


std::vector<std::string> mid;   // threads that start in the middle of a function

} // namespace

bool callBefore(uint64_t ret) {
    uint8_t b[8]{};
    if (native::readMemory(C.h, ret - 8, b, 8) != 8) return false;
    return b[3] == 0xE8 ||                                   // call rel32
           (b[6] == 0xFF && (b[7] & 0x38) == 0x10) ||        // call reg
           (b[5] == 0xFF && (b[6] & 0x38) == 0x10) ||        // call r8-r15 / call [reg]
           (b[2] == 0xFF && (b[3] & 0x38) == 0x10) ||        // call [rip+disp32] / [reg+disp32]
           (b[1] == 0xFF && (b[2] & 0x38) == 0x10);          // call [reg+index+disp32]
}


void scanMemory() {
    C.setStatus("Mapping the game's memory", 0.08f);
    findBlocksAndHidden();
}

void scanThreads() {
    C.setStatus("Checking every thread inside the game", 0.18f);
    mid.clear();
    auto all = native::snapshot();
    const native::Process* p = nullptr;
    for (auto& x : all) if (x.pid == C.t.pid) p = &x;
    if (!p) return;

    // LoadLibrary and friends sit at the same address in every 64-bit process of this boot.
    std::vector<std::pair<uint64_t, std::string>> ll;
    if (!C.t.wow64) {
        for (auto dll : { L"kernel32.dll", L"kernelbase.dll" })
            for (auto fn : { "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW" })
                if (auto a = GetProcAddress(GetModuleHandleW(dll), fn)) ll.emplace_back((uint64_t)a, u8(dll) + "!" + fn);
        if (auto a = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrLoadDll")) ll.emplace_back((uint64_t)a, "ntdll.dll!LdrLoadDll");
    }

    // Anything that is not a known block: places a return address must never point to.
    std::vector<std::pair<uint64_t, uint64_t>> bad;
    for (auto& b : C.blocks) if (!b.known) bad.emplace_back(b.base, b.base + b.size);
    for (auto& h : C.hidden) bad.emplace_back(h.base, h.base + h.size);
    std::sort(bad.begin(), bad.end());

    std::vector<ThreadRow*> recheck;
    C.threads.clear();
    C.threads.reserve(p->threads.size());
    for (auto& th : p->threads) {
        if (C.cancel) return;
        ThreadRow r;
        r.tid = th.tid;
        r.created = th.created;
        uint64_t teb = 0;
        bool okq = queryThread(th.tid, r.start, r.name, &teb);
        r.teb = teb;
        if (!okq) {
            r.kind = "unreadable";
            r.where = "Windows did not allow reading this thread";
            C.threads.push_back(r);
            continue;
        }
        if (r.name == "Attach Listener") C.attachListener = true;
        MEMORY_BASIC_INFORMATION m{};
        bool q = r.start && VirtualQueryEx(C.h, (LPCVOID)r.start, &m, sizeof(m));
        auto isLl = std::find_if(ll.begin(), ll.end(), [&](auto& x) { return x.first == r.start; });
        if (!r.start) r.kind = "unknown", r.where = "start address not available";
        else if (isLl != ll.end()) r.kind = "loadlibrary", r.where = isLl->second + " (DLL injection)", r.v = V::Strong;
        else if (!q || m.State != MEM_COMMIT) r.kind = "free", r.where = "memory that is no longer there", r.v = V::Check;
        else if (m.Type == MEM_IMAGE) {
            if (auto* mod = native::findModule(C.mods, r.start)) {
                r.kind = "module";
                r.where = symbolAt(*mod, r.start);
                if (!C.t.wow64 && !functionStart(*mod, r.start)) {
                    r.v = V::Suspicious;
                    r.where += "  (not a function start)";
                    mid.push_back(fmt("Thread %lu starts at %s = %s", r.tid, addr(r.start).c_str(), r.where.c_str()));
                }
            } else {
                r.kind = "hidden-image";
                r.v = V::Strong;
                std::string f = fileName(u8(native::mappedFileName(C.h, (uint64_t)m.AllocationBase)));
                r.where = "hidden DLL " + (f.empty() ? std::string("(no name)") : f);
                if (auto* h = C.hiddenAt(r.start)) h->threadStarts++, h->refs.push_back(fmt("Thread %lu starts here (%s)", r.tid, addr(r.start).c_str()));
            }
        } else {
            r.kind = m.Type == MEM_MAPPED ? "mapped" : "private";
            r.v = V::Strong;
            auto* b = C.blockAt(r.start);
            r.where = m.Type == MEM_MAPPED ? "shared memory, no file" : "private memory, no file";
            if (b && b->known) r.where += " (" + b->what + ")";
        }

        // Return addresses on the stack that point into fileless code: catches code that took over an existing
        // thread instead of starting its own (thread hijacking), and hooks that call into such code.
        if (!bad.empty() && teb && !C.t.wow64) {
            uint64_t tib[3]{};
            if (native::readMemory(C.h, teb, tib, sizeof(tib)) == sizeof(tib) && tib[1] > tib[2] && tib[1] - tib[2] <= (8u << 20)) {
                uint64_t lo = tib[2], hi = tib[1];
                std::vector<uint64_t> st((size_t)((hi - lo) / 8));
                if (native::readMemory(C.h, lo, st.data(), st.size() * 8)) {
                    std::set<uint64_t> seen;
                    for (uint64_t v : st) {
                        if (v < bad.front().first || v >= bad.back().second || seen.count(v)) continue;
                        auto it = std::upper_bound(bad.begin(), bad.end(), std::make_pair(v, ~0ull));
                        if (it == bad.begin()) continue;
                        --it;
                        if (v >= it->second || !callBefore(v)) continue;
                        seen.insert(v);
                        std::string line = fmt("Thread %lu (%s) has a return address %s on its stack", r.tid,
                                               r.name.empty() ? r.where.c_str() : r.name.c_str(), addr(v).c_str());
                        if (auto* b = C.blockAt(v)) b->stackRefs++, b->refs.push_back(line);
                        else if (auto* h = C.hiddenAt(v)) h->stackRefs++, h->refs.push_back(line);
                        if (r.v < V::Suspicious) r.v = V::Suspicious;
                        if (r.where.find("stack") == std::string::npos) r.where += "  (stack returns into fileless code)";
                    }
                }
            }
        }
        C.threads.push_back(r);
    }
    for (auto& r : C.threads)
        if (r.kind == "private" || r.kind == "mapped" || r.kind == "loadlibrary" || r.kind == "hidden-image") recheck.push_back(&r);

    // Short-lived helper threads (the Java attach helper, Windows thread pools) end quickly. Keep only the ones still there.
    if (!recheck.empty()) {
        Sleep(700);
        for (auto* r : recheck) {
            uint64_t s2 = 0;
            std::string n2;
            if (!queryThread(r->tid, s2, n2) || s2 != r->start) { r->kind = "transient"; r->v = V::None; r->where += "  (ended during the scan)"; continue; }
            if (auto* b = C.blockAt(r->start)) b->threadStarts++, b->refs.push_back(fmt("Thread %lu starts here (%s)", r->tid, addr(r->start).c_str()));
        }
    }
}

void reportMemory() {
    const char* howSi = "System Informer (run as admin) > double-click javaw.exe > ";

    for (auto& h : C.hidden) {
        std::string name = h.path.empty() ? "unknown file" : fileName(h.path);
        bool msWindows = !h.path.empty() && placeOf(h.path) == Place::Windows && checkSignature(wide(h.path)).microsoft();
        V v = (h.threadStarts || h.stackRefs || h.hookRefs || !msWindows) ? V::Strong : V::Check;
        Finding f = mk("Memory", v, 5, "Hidden DLL inside the game: " + name,
                       "A DLL is mapped into the game and can run code, but it is missing from Windows' list of loaded DLLs. Normal "
                       "programs, mods and overlays never remove themselves from that list. Injected cheats do it so tools that "
                       "only read the DLL list (Task Manager, most SS tools) don't see them.");
        if (v == V::Check) f.why += " This one is a Microsoft file with no threads, so it may be a resource-only load. Check it anyway.";
        f.path = h.path;
        f.field("Address", addr(h.base) + "  (" + sizeText(h.size) + ", " + h.prot + ")");
        f.field("File", h.path.empty() ? "(Windows could not name the file)" : h.path);
        if (!h.path.empty()) fileFacts(f, h.path);
        for (size_t i = 0; i < h.refs.size() && i < 10; i++) f.field(fmt("Activity %zu", i + 1), h.refs[i]);
        f.verify = std::string(howSi) + "Memory tab: the region at " + addr(h.base) +
                   " has type 'Image' and a file name, but that file is missing from the Modules tab.";
        put(std::move(f));
    }

    for (auto& b : C.blocks) {
        if (b.known && !b.threadStarts && !b.hookRefs) continue;
        bool jni = false;
        for (auto& s : b.strings)
            for (auto& w : kWords) if (w.jni && s == w.text) jni = true;
        V v = V::None;
        int score = 1;
        std::string title, why;
        std::string where = b.type == MEM_MAPPED ? "shared memory" : "private memory";
        if (b.pe) {
            v = V::Strong, score = 5;
            title = "Program file copied straight into memory (manual map) at " + addr(b.base);
            why = "The game's memory holds a program file (" + b.peDetail + ") in executable " + where + " that belongs to no file on "
                  "disk. This is how injectors load a cheat DLL without Windows knowing (manual mapping), so nothing shows in the DLL "
                  "list. Java, mods and overlays never do this.";
        } else if (b.threadStarts) {
            v = V::Strong, score = 5;
            title = fmt("%d thread%s running code that belongs to no file", b.threadStarts, b.threadStarts == 1 ? "" : "s");
            why = "Every thread in the game should start inside a real file: Java, Windows, a driver or a library. These start in " + where +
                  " with no file behind it, which is what injected code looks like. Java's own compiled code never starts threads there.";
        } else if (b.hookRefs) {
            v = V::Strong, score = 5;
            title = "Game code is redirected into code that belongs to no file (" + addr(b.base) + ")";
            why = "A function inside a loaded DLL was patched to jump into " + where + " that has no file behind it. Overlays hook "
                  "functions too, but their jumps lead into their own signed DLL. A jump into fileless memory is how injected cheats "
                  "draw menus or change game behaviour.";
        } else if (b.stackRefs) {
            v = jni ? V::Strong : V::Suspicious, score = 4;
            title = "Threads have run code that belongs to no file (" + addr(b.base) + ")";
            why = "Return addresses on the game's thread stacks point into " + where + " with no file behind it, so this code was "
                  "called by the game's own threads. Cheats do this to avoid starting their own thread (thread hijacking).";
        } else if (jni && b.nonZero >= 16384) {
            v = V::Strong, score = 4;
            title = "Fileless code that talks to Java's VM at " + addr(b.base);
            why = "This executable " + where + " has no file behind it and contains the names of Java VM functions (like "
                  "JNI_GetCreatedJavaVMs). Native injected clients use exactly these to get into Minecraft's Java code.";
        } else if (b.nonZero >= 65536) {
            v = V::Suspicious, score = 3;
            title = "Large block of code that belongs to no file at " + addr(b.base);
            why = "The game has " + sizeText(b.nonZero) + " of executable " + where + " that is not Java's compiled code and not a known "
                  "library helper. Some drivers and overlays make small blocks like this; a large one is unusual.";
        } else if (b.nonZero >= 4096) {
            v = V::Check, score = 2;
            title = "Small block of code that belongs to no file at " + addr(b.base);
            why = "A few KB of executable memory with no file behind it. Overlays (Discord, OBS, Steam, MSI Afterburner) and some "
                  "graphics drivers make these for their hooks, so this alone means little. It matters if other findings point here.";
        } else {
            score = 1;
            title = "Tiny executable block at " + addr(b.base);
            why = "Under 4 KB of executable memory with no file. Normal for overlays and drivers.";
        }
        Finding f = mk("Memory", v, score, title, why);
        f.field("Address", addr(b.base) + "  (" + sizeText(b.size) + " reserved, " + sizeText(b.execBytes) + " executable, " + where + ")");
        f.field("Content", sizeText(b.nonZero) + " of non-zero bytes" + (b.known ? ", looks like: " + b.what : ""));
        if (!b.strings.empty()) f.field("Text inside", join(b.strings, ", "));
        for (size_t i = 0; i < b.refs.size() && i < 12; i++) f.field(fmt("Activity %zu", i + 1), b.refs[i]);
        if (b.refs.size() > 12) f.field("Activity", fmt("... and %zu more", b.refs.size() - 12));
        f.verify = std::string(howSi) + "Memory tab > find " + addr(b.base) + ". Its type is Private (or Mapped) with no file name, and its "
                   "protection includes X (execute). Right-click > Read/Write memory to see the bytes" +
                   (b.pe ? "; a manual-mapped file often still shows 'MZ' or the text 'This program cannot be run in DOS mode'." : ".") +
                   (b.threadStarts ? " In the Threads tab, the Start address of these threads is a bare number instead of a DLL name." : "");
        put(std::move(f));
    }

    int unreadable = 0, freeT = 0;
    std::vector<std::string> ll, fr;
    for (auto& t : C.threads) {
        if (t.kind == "unreadable") unreadable++;
        if (t.kind == "loadlibrary") ll.push_back(fmt("Thread %lu starts at %s", t.tid, t.where.c_str()));
        if (t.kind == "free") freeT++, fr.push_back(fmt("Thread %lu starts at %s", t.tid, addr(t.start).c_str()));
    }
    if (!ll.empty()) {
        Finding f = mk("Threads", V::Strong, 5, "DLL injection was happening during the scan",
                       "A thread in the game started directly at Windows' LoadLibrary function. That is the classic way another program "
                       "forces a DLL into a game (CreateRemoteThread + LoadLibrary). Nothing in Minecraft or Java starts threads like this.");
        for (size_t i = 0; i < ll.size(); i++) f.field(fmt("Thread %zu", i + 1), ll[i]);
        f.verify = std::string(howSi) + "Threads tab: the Start address column shows kernel32.dll!LoadLibraryW (or A / Ex). Check the "
                   "Modules tab for a DLL that appeared at the same time.";
        put(std::move(f));
    }
    if (!mid.empty()) {
        Finding f = mk("Threads", V::Suspicious, 4, fmt("%zu thread%s start in the middle of a function", mid.size(), mid.size() == 1 ? "" : "s"),
                       "A normal thread starts at the beginning of a function. These start somewhere inside one, which is how injectors "
                       "fake a thread's start address so it looks like it belongs to a normal DLL (for example a 'jmp' gadget in ntdll).");
        for (size_t i = 0; i < mid.size() && i < 12; i++) f.field(fmt("Thread %zu", i + 1), mid[i]);
        f.verify = std::string(howSi) + "Threads tab: look at the Start address. A real one reads like module.dll!FunctionName; these show "
                   "an odd offset. Double-click the thread to see its stack.";
        put(std::move(f));
    }
    if (freeT) {
        Finding f = mk("Threads", V::Check, 2, fmt("%d thread%s from code that is no longer loaded", freeT, freeT == 1 ? "" : "s"),
                       "These threads started in code that is not in memory anymore. This happens when an overlay or driver unloads, "
                       "but injected code that cleaned up after itself leaves the same trace.");
        for (size_t i = 0; i < fr.size() && i < 10; i++) f.field(fmt("Thread %zu", i + 1), fr[i]);
        f.verify = std::string(howSi) + "Threads tab: the Start address shows a bare number. Compare with the Memory tab: there is nothing at that address.";
        put(std::move(f));
    }
    if (unreadable) {
        Finding f = mk("Threads", V::None, 2, fmt("%d thread%s could not be read", unreadable, unreadable == 1 ? "" : "s"),
                       "Windows did not allow reading some threads. Run the tool as administrator for a complete scan.");
        put(std::move(f));
    }
}

} // namespace ss
