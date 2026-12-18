// Every DLL inside the game: where it came from, who signed it, whether it is what its name says,
// and whether its code in memory still matches the file (hooks, patches, module stomping).
#include "scan.h"
#include "common/pe.h"
#include "common/signature.h"

namespace ss {

namespace {

// Real JDK / JRE DLL names. Anything else inside the Java folder is extra.
const std::set<std::string> kJdk = {
    "attach", "awt", "dcpr", "decora_sse", "deploy", "dt_shmem", "dt_socket", "dtplugin", "eula", "extnet", "fontmanager", "freetype",
    "glass", "glib-lite", "graal", "gstreamer-lite", "hprof", "instrument", "j2gss", "j2pcsc", "j2pkcs11", "jaas", "jaas_nt",
    "jabsysinfo", "jaccess", "jaotc", "java", "java_crw_demo", "javaaccessbridge", "javaaccessbridge-64", "javacpl", "javafx_font",
    "javafx_iio", "javajpeg", "jawt", "jdwp", "jfr", "jfxmedia", "jfxwebkit", "jimage", "jli", "jp2iexp", "jp2native", "jp2ssv",
    "jpeg", "jsdt", "jsig", "jsound", "jsoundds", "jsvml", "jvm", "jvmcicompiler", "libjvmcicompiler", "kcms", "lcms", "le",
    "management", "management_agent", "management_ext", "mlib_image", "net", "nio", "npjp2", "npt", "prefs", "prism_common",
    "prism_d3d", "prism_es2", "prism_sw", "rmi", "saproc", "sawindbg", "simdsort", "splashscreen", "sspi_bridge", "ssv",
    "ssvagent", "sunec", "sunmscapi", "syslookup", "t2k", "unpack", "verify", "w2k_lsa_auth", "windowsaccessbridge",
    "windowsaccessbridge-64", "wsdetect", "zip",
};

// Libraries Minecraft, LWJGL, launchers and popular mods unpack. If a file has the name but none of the functions the
// real library always exports, it is a disguise. `sure`: we know the exports well enough to call a mismatch suspicious.
struct Known { Rx name; const char* needs; bool sure; const char* label; };
const std::vector<Known>& knownNatives() {
    static const std::vector<Known> v = {
        { Rx(R"(^lwjgl(64|32)?\.dll$)"), "Java_org_lwjgl_", true, "LWJGL (Minecraft graphics / input library)" },
        { Rx(R"(^lwjgl_[a-z0-9_]+\.dll$)"), "Java_org_lwjgl_", true, "LWJGL module" },
        { Rx(R"(^glfw(32)?\.dll$)"), "glfwInit", true, "GLFW (Minecraft window library)" },
        { Rx(R"(^openal(32|64)?\.dll$)"), "alcOpenDevice", true, "OpenAL (Minecraft sound)" },
        { Rx(R"(^jemalloc(32)?\.dll$)"), "malloc", true, "jemalloc (memory library used by LWJGL)" },
        { Rx(R"(^freetype(32)?\.dll$)"), "FT_Init_FreeType", true, "FreeType (font library used by LWJGL)" },
        { Rx(R"(^jinput-[a-z0-9_]+\.dll$)"), "Java_net_java_games_input_", true, "JInput (controller input, old Minecraft)" },
        { Rx(R"(^(jnidispatch|jna\d+)\.dll$)"), "Java_com_sun_jna_", true, "JNA (lets Java call Windows functions)" },
        { Rx(R"(^sqlite-.*\.dll$)"), "Java_org_sqlite_", false, "SQLite JDBC (database library)" },
        { Rx(R"(^(lib)?zstd-jni.*\.dll$)"), "Java_com_github_luben_zstd_", false, "zstd compression library" },
        { Rx(R"(^(lib)?lz4-java.*\.dll$)"), "Java_net_jpountz_", false, "LZ4 compression library" },
        { Rx(R"(^jansi.*\.dll$)"), "Java_org_fusesource_jansi_", false, "Jansi (console colours)" },
        { Rx(R"(^(lib)?(opus4j|rnnoise4j|lame4j|speex4j).*\.dll$)"), "Java_de_maxhenkel_", false, "Simple Voice Chat audio library" },
        { Rx(R"(^(lib)?rocksdbjni.*\.dll$)"), "Java_org_rocksdb_", false, "RocksDB (database library some mods use)" },
        { Rx(R"(^sapiwrapper_x(64|86)\.dll$)"), "", false, "Minecraft narrator (text to speech)" },
        { Rx(R"(^imgui-java(64)?\.dll$)"), "Java_imgui_", false, "ImGui (menu library used by some mods and clients)" },
        { Rx(R"(^discord[-_]rpc\.dll$)"), "Discord_Initialize", false, "Discord Rich Presence" },
        { Rx(R"(^discord_game_sdk\.dll$)"), "DiscordCreate", false, "Discord Game SDK" },
        { Rx(R"(^libcef\.dll$)"), "cef_initialize", true, "Chromium Embedded (in-game browser of mods like MCEF / WebDisplays)" },
        { Rx(R"(^jcef\.dll$)"), "Java_org_cef_", true, "JCEF (Java side of Chromium Embedded)" },
        { Rx(R"(^chrome_elf\.dll$)"), "SignalInitializeCrashReporting", true, "Chromium Embedded startup helper" },
    };
    return v;
}

// Overlay / recording hooks that get loaded into games. Name AND folder must both match.
struct Overlay { Rx name, folder; const char* label; };
const std::vector<Overlay>& overlays() {
    static const std::vector<Overlay> v = {
        { Rx(R"(^graphics-hook(32|64)\.dll$)"), Rx(R"(\\obs-studio|\\streamlabs)"), "OBS / Streamlabs game capture" },
        { Rx(R"(^discordhook(64)?\.dll$)"), Rx(R"(\\discord)"), "Discord overlay" },
        { Rx(R"(^gameoverlayrenderer(64)?\.dll$)"), Rx(R"(\\steam)"), "Steam overlay" },
        { Rx(R"(^rtsshooks(64)?\.dll$)"), Rx(R"(\\rivatuner)"), "RivaTuner / MSI Afterburner overlay" },
        { Rx(R"(^(nvspcap64|nvcamera64|nvppe)\.dll$)"), Rx(R"(\\nvidia)"), "NVIDIA overlay / ShadowPlay" },
        { Rx(R"(^(overwolf|ow-graphics-hook)[\w-]*\.dll$)"), Rx(R"(\\overwolf)"), "Overwolf overlay" },
        { Rx(R"(^(medal-hook|medalhook)[\w-]*\.dll$)"), Rx(R"(\\medal)"), "Medal.tv capture" },
        { Rx(R"(^fraps(32|64)?\.dll$)"), Rx(R"(\\fraps)"), "Fraps" },
        { Rx(R"(^bdcam(64)?\.dll$)"), Rx(R"(\\bandicam)"), "Bandicam" },
        { Rx(R"(^(action_x64|mirillis)[\w-]*\.dll$)"), Rx(R"(\\mirillis)"), "Mirillis Action!" },
    };
    return v;
}

const Overlay* overlayOf(const std::string& path) {
    std::string n = lower(fileName(path));
    for (auto& o : overlays())
        if (o.name.match(n) && o.folder.match(path)) return &o;
    return nullptr;
}

const Rx kRuntime(R"(^(msvcr|msvcp|vcruntime|ucrtbase|concrt|vccorlib|vcomp|mfc|api-ms-win-|ext-ms-))");
// OpenGL drivers that write their own GL dispatch stubs into padding inside their code at runtime.
const Rx kGpuGl(R"(^(nvoglv(32|64)|atio6axx|atioglxx|ig[0-9a-z]*icd(32|64))\.dll$)");
const Rx kLauncherApp(R"(\\modrinthapp\\|\\\.lunarclient\\|\\lunar client\\|\\badlion client\\|\\\.badlion|\\\.?feather[^\\]*\\|\\labymod|\\salwyrr)");

std::map<std::wstring, SignInfo> g_sig;
const SignInfo& sig(const std::wstring& p) {
    auto it = g_sig.find(p);
    return it != g_sig.end() ? it->second : (g_sig[p] = checkSignature(p));
}

bool sameFile(const std::wstring& a, const std::wstring& b) {
    auto id = [](const std::wstring& p, BY_HANDLE_FILE_INFORMATION& i) {
        HANDLE h = CreateFileW(p.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        bool ok = GetFileInformationByHandle(h, &i);
        CloseHandle(h);
        return ok;
    };
    BY_HANDLE_FILE_INFORMATION x{}, y{};
    return id(a, x) && id(b, y) && x.dwVolumeSerialNumber == y.dwVolumeSerialNumber &&
           x.nFileIndexHigh == y.nFileIndexHigh && x.nFileIndexLow == y.nFileIndexLow;
}

// ---------------------------------------------------------------- jumps

uint32_t rd32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }
uint64_t rd64(const uint8_t* p) { uint64_t v; memcpy(&v, p, 8); return v; }

// Decodes the jump forms hooks use. Returns the instruction length, 0 if it is not one.
int decodeJump(const uint8_t* b, size_t n, uint64_t at, uint64_t& target) {
    if (n >= 5 && b[0] == 0xE9) { target = at + 5 + (int32_t)rd32(b + 1); return 5; }
    if (n >= 2 && b[0] == 0xEB) { target = at + 2 + (int8_t)b[1]; return 2; }
    if (n >= 6 && b[0] == 0xFF && b[1] == 0x25) {
        uint64_t p = at + 6 + (int32_t)rd32(b + 2), v = 0;
        if (native::readMemory(C.h, p, &v, 8) != 8) return 0;
        target = v;
        return 6;
    }
    if (n >= 12 && b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) { target = rd64(b + 2); return 12; }   // mov rax, imm64; jmp rax
    if (n >= 13 && b[0] == 0x49 && b[1] == 0xBB && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE3) { target = rd64(b + 2); return 13; }
    if (n >= 14 && b[0] == 0x68 && b[5] == 0xC7 && b[6] == 0x44 && b[7] == 0x24 && b[8] == 0x04 && b[13] == 0xC3) {
        target = rd32(b + 1) | ((uint64_t)rd32(b + 9) << 32);
        return 14;
    }
    if (n >= 6 && b[0] == 0x68 && b[5] == 0xC3) { target = rd32(b + 1); return 6; }
    return 0;
}

struct HookEnd {
    const native::Module* mod = nullptr;
    ExecBlock* block = nullptr;
    HiddenImage* hidden = nullptr;
    uint64_t addr = 0;
    std::vector<uint64_t> path;
};

// Follows a hook through relay stubs (Detours / MinHook trampolines near the DLL) to where it really ends.
HookEnd follow(uint64_t t, const native::Module& from) {
    HookEnd e;
    for (int hop = 0; hop < 4 && t; hop++) {
        e.addr = t;
        e.path.push_back(t);
        if (auto* m = native::findModule(C.mods, t)) {
            if (m->base != from.base) { e.mod = m; return e; }
        } else if (auto* h = C.hiddenAt(t)) {
            e.hidden = h;
            return e;
        } else {
            e.block = C.blockAt(t);
        }
        uint8_t b[16];
        uint64_t next = 0;
        if (native::readMemory(C.h, t, b, sizeof(b)) != sizeof(b) || !decodeJump(b, sizeof(b), t, next)) return e;
        t = next;
    }
    return e;
}

struct Patch {
    uint32_t rva = 0, len = 0;
    std::string what;
    V v = V::None;
    std::string owner;
};

} // namespace

void scanModules() {
    std::string sys32 = u8(windowsDir()) + "\\System32\\", wow64 = u8(windowsDir()) + "\\SysWOW64\\";
    std::map<uint64_t, int> threadsBy;
    for (auto& t : C.threads)
        if (t.kind == "module")
            if (auto* m = native::findModule(C.mods, t.start)) threadsBy[m->base]++;

    std::vector<std::string> hookNotes;
    C.modRows.clear();
    size_t i = 0;
    for (auto& m : C.mods) {
        if (C.cancel) return;
        i++;
        std::string path = u8(m.path), name = u8(m.name), lname = lower(name);
        C.setStatus(fmt("Checking DLL %zu of %zu: %s", i, C.mods.size(), name.c_str()), 0.25f + 0.40f * i / C.mods.size());
        Place place = placeOf(path, C.javaHome);
        ModuleRow row;
        row.name = name, row.path = path, row.place = placeText(place), row.threads = threadsBy[m.base];

        auto addFinding = [&](V v, int score, const std::string& title, const std::string& why) {
            Finding f = mk("DLLs", v, score, title, why);
            f.path = path;
            f.field("Loaded from", path);
            f.field("Folder", placeText(place));
            f.field("Address", addr(m.base) + "  (" + sizeText(m.size) + ")");
            if (row.threads) f.field("Threads", fmt("this DLL is running %d thread(s) right now", row.threads));
            fileFacts(f, path);
            f.verify = "System Informer (admin) > javaw.exe > Modules tab > find " + name +
                       ". Right-click > Open file location, then right-click the file > Properties > Digital Signatures. "
                       "Upload the file or its SHA-256 to virustotal.com. Never run it.";
            put(std::move(f));
            if (v > row.v) row.v = v, row.note = title.substr(0, title.find(':'));
        };

        // ---- the path Windows lists vs the file that is really mapped (PEB entries can be edited to fake a name)
        std::wstring mapped = native::mappedFileName(C.h, m.base);
        if (!mapped.empty() && _wcsicmp(mapped.c_str(), m.path.c_str()) && !sameFile(mapped, m.path)) {
            Finding f = mk("DLLs", V::Strong, 5, "DLL is listed under a fake name: " + name,
                           "Windows' list of loaded DLLs says this DLL is " + path + ", but the file really mapped at that address is " +
                           u8(mapped) + ". That list lives inside the game's own memory and can be edited; injected cheats rename "
                           "their entry so it looks like a normal library.");
            f.path = u8(mapped);
            f.field("Listed as", path);
            f.field("Really is", u8(mapped));
            f.field("Address", addr(m.base));
            fileFacts(f, u8(mapped));
            f.verify = "System Informer > javaw.exe > Memory tab: find " + addr(m.base) + " and compare the file name there with the Modules tab.";
            put(std::move(f));
            row.v = V::Strong, row.note = "listed under a fake name";
        }

        bool gone = !fileExists(m.path);
        if (gone) {
            row.sign = "-";
            if (place != Place::Windows) {
                addFinding(V::Strong, 5, "DLL file was deleted or moved after it was loaded: " + name,
                           "The game has this DLL loaded right now, but the file is not on the disk anymore. Windows doesn't let you delete "
                           "a DLL while it is in use, so it was moved or renamed on purpose. Hiding the file after injecting is a known "
                           "trick; normal libraries stay where they were loaded from.");
                row.note = "file is gone from disk";
            }
            C.modRows.push_back(row);
            continue;
        }

        auto pe = PeFile::load(m.path);
        std::string base = lname.substr(0, lname.rfind('.'));
        bool jdk = place == Place::JavaHome && (kJdk.count(base) || istarts(lname, "api-ms-win-") || kRuntime.match(lname));
        const SignInfo& si = sig(m.path);
        row.sign = jdk ? "Java" : si.text();

        // ---- does the file on disk still match what was loaded?
        if (pe) {
            uint8_t hdr[0x400]{};
            if (native::readMemory(C.h, m.base, hdr, sizeof(hdr)) && looksLikePe(hdr, sizeof(hdr))) {
                int32_t lf = (int32_t)rd32(hdr + 0x3C);
                if (lf > 0 && lf + 0x60 < (int32_t)sizeof(hdr)) {
                    uint32_t ts = rd32(hdr + lf + 8), soi = rd32(hdr + lf + 0x18 + 56);
                    if (ts != pe->timeStamp || soi != pe->sizeOfImage) {
                        bool usual = place == Place::Windows || place == Place::ProgramFiles || place == Place::JavaHome;
                        addFinding(usual ? V::Check : V::Strong, usual ? 2 : 5, "DLL file was swapped after the game loaded it: " + name,
                                   "The DLL in memory is a different build than the file now on disk (different time stamp / size). "
                                   "Updates can do this to Windows and program files. For anything else it means the file was replaced "
                                   "after loading, which is how a cheat DLL hides behind a clean file with the same name.");
                    }
                }
            }
        }

        // ---- code in memory vs the file: hooks, patches, module stomping
        if (pe && !C.t.wow64) {
            auto skip = pe->loaderWrittenRanges();
            std::vector<Patch> patches;
            size_t loose = 0, longest = 0, intoPadding = 0;
            for (auto& s : pe->sections) {
                if (!s.executable() || s.writable()) continue;
                uint32_t size = s.vsize ? s.vsize : s.rawSize;
                if (!size || size > (64u << 20)) continue;
                auto disk = pe->mappedSection(s, m.base);
                std::vector<uint8_t> mem(size);
                if (!native::readMemory(C.h, m.base + s.va, mem.data(), size)) continue;
                size_t n = std::min(disk.size(), mem.size());
                for (size_t o = 0; o < n;) {
                    if (disk[o] == mem[o]) { o++; continue; }
                    uint32_t rva = s.va + (uint32_t)o;
                    bool skipped = false;
                    for (auto& [a, b] : skip) if (rva >= a && rva < b) { o = b - s.va; skipped = true; break; }
                    if (skipped) continue;
                    size_t e = o + 1, last = o;   // the changed run (gaps of up to 8 equal bytes are bridged)
                    for (; e < n && e - last <= 8; e++) if (disk[e] != mem[e]) last = e;
                    e = last + 1;
                    // the jump may start a few bytes before the first changed byte
                    uint64_t target = 0;
                    int len = 0;
                    size_t at = o;
                    for (size_t back = 0; back <= 5 && back <= o && !len; back++) {
                        at = o - back;
                        len = decodeJump(&mem[at], n - at, m.base + s.va + at, target);
                        if (len && at + len <= o) len = 0;
                    }
                    if (len) {
                        Patch p;
                        p.rva = s.va + (uint32_t)at;
                        p.len = (uint32_t)std::max<size_t>(len, e - at);
                        HookEnd end = follow(target, m);
                        std::string fn;
                        {
                            auto ex = pe->exportRvas();
                            std::string best;
                            uint32_t br = 0;
                            for (auto& [nm, r] : ex) if (r <= p.rva && r >= br) best = nm, br = r;
                            fn = best.empty() || p.rva - br > 0x1000 ? fmt("+0x%X", p.rva) : "!" + best + (p.rva == br ? "" : fmt("+0x%X", p.rva - br));
                        }
                        p.what = name + fn;
                        if (end.mod) {
                            std::string op = u8(end.mod->path);
                            const Overlay* ov = overlayOf(op);
                            const SignInfo& os = sig(end.mod->path);
                            Place opl = placeOf(op, C.javaHome);
                            p.owner = u8(end.mod->name);
                            // Chromium's chrome_elf watches DLL loads this way to block unwanted ones; only with libcef.dll next to it
                            bool cef = iequals(p.what, "ntdll.dll!NtMapViewOfSection") && iequals(p.owner, "chrome_elf.dll") &&
                                       fileExists(wide(op.substr(0, op.find_last_of('\\') + 1) + "libcef.dll"));
                            if (ov) p.v = V::None, p.owner += " (" + std::string(ov->label) + ")";
                            else if (cef) p.v = V::None, p.owner += " (Chromium Embedded, blocks unwanted DLLs; normal for MCEF)";
                            else if (os.valid()) p.v = V::None, p.owner += " (" + os.text() + ")";
                            else if (opl == Place::Windows || opl == Place::ProgramFiles) p.v = V::Check, p.owner += " (not signed)";
                            else p.v = V::Suspicious, p.owner += " (not signed, " + std::string(placeText(opl)) + ")";
                            for (uint64_t hop : end.path)
                                if (auto* b = C.blockAt(hop); b && !b->known) b->known = true, b->what = "hook relay stubs for " + u8(end.mod->name);
                        } else if (end.hidden) {
                            end.hidden->hookRefs++;
                            end.hidden->refs.push_back(p.what + " is hooked and jumps into this hidden DLL");
                            p.v = V::Strong, p.owner = "hidden DLL " + fileName(end.hidden->path);
                        } else if (end.block) {
                            // a few bytes is all a hook needs; "empty" only means no one used the block
                            if (end.block->what == "empty") end.block->known = false, end.block->what.clear();
                            end.block->hookRefs++;
                            end.block->refs.push_back(p.what + " is hooked and jumps here (" + addr(end.addr) + ")");
                            p.v = end.block->known ? V::Check : V::Strong;
                            p.owner = end.block->known ? end.block->what : "code that belongs to no file at " + addr(end.addr);
                        } else if (native::findModule(C.mods, target) == &m) {
                            o = e;
                            continue;   // jump inside the same DLL: hot-patch slot or a relocated branch, not a hook
                        } else {
                            p.v = V::Check, p.owner = "unreadable address " + addr(target);
                        }
                        patches.push_back(p);
                    } else {
                        if (std::all_of(&disk[o], &disk[e], [](uint8_t b) { return b == 0xCC || b == 0x90 || b == 0x66 || b == 0x00; }))
                            intoPadding += e - o;
                        loose += e - o;
                        longest = std::max(longest, e - o);
                    }
                    o = e;
                }
            }
            bool windowsFile = place == Place::Windows && si.microsoft();
            for (auto& p : patches) {
                hookNotes.push_back(p.what + " -> " + p.owner);
                // Windows tells programs whether input came from a real device or from SendInput through these. Nothing
                // legit rewrites them; autoclickers do, so their clicks pass as real mouse clicks.
                if (iequals(p.what, "user32.dll!GetCurrentInputMessageSource") || iequals(p.what, "user32.dll!GetCIMSSM")) {
                    bool signedEnd = p.v == V::None;
                    Finding f = mk("Hooks", signedEnd ? V::Suspicious : V::Strong, signedEnd ? 4 : 5,
                                   "Input source is faked: " + p.what + " is hooked",
                                   "Windows uses this function to tell a program whether a click or key press came from a real mouse / "
                                   "keyboard or was generated by software (SendInput). It was overwritten, so the game is told that "
                                   "generated input is real. Autoclickers do this to hide their clicks. Overlays, drivers and mods "
                                   "never touch it.");
                    f.path = path;
                    f.field("Hooked function", p.what + fmt("  (%s)", addr(m.base + p.rva).c_str()));
                    f.field("Jumps to", p.owner);
                    f.verify = "PE-sieve (pe-sieve64.exe /pid " + std::to_string(C.t.pid) + ") lists the same hook in user32.dll. Or x64dbg "
                               "attached read-only: go to user32.GetCurrentInputMessageSource, the first instruction is a jmp.";
                    put(std::move(f));
                    row.v = std::max(row.v, signedEnd ? V::Suspicious : V::Strong), row.note = "input source faked";
                    continue;
                }
                if (p.v == V::None) continue;
                bool viaBlock = p.owner.rfind("code that belongs to no file", 0) == 0 || p.owner.rfind("hidden DLL", 0) == 0;
                if (viaBlock) {   // reported with the memory block / hidden DLL it leads into, linked by refs
                    row.v = V::Strong, row.note = "hooked into fileless code";
                    continue;
                }
                Finding f = mk("Hooks", p.v, p.v == V::Suspicious ? 4 : 2, "Function hooked: " + p.what + " -> " + p.owner,
                               "The start of this function was overwritten with a jump into another DLL, so every call goes there first. "
                               "Overlays (Discord, OBS, Steam, NVIDIA) do this to draw on the game and are signed. A hook into an "
                               "unsigned DLL is how injected cheats draw menus, read input or change what the game does.");
                f.path = path;
                f.field("Hooked function", p.what + fmt("  (%s)", addr(m.base + p.rva).c_str()));
                f.field("Jumps to", p.owner);
                f.verify = "System Informer > javaw.exe > Modules: check the DLL the hook leads to (signature, folder). Or: x64dbg attached "
                           "read-only / PE-sieve (pe-sieve64.exe /pid <pid>) lists the same hook.";
                put(std::move(f));
                if (p.v > row.v) row.v = p.v, row.note = "hooked";
            }
            if (loose && loose == intoPadding && kGpuGl.match(lname) && si.valid()) {
                row.note = "graphics driver writes its own OpenGL stubs (normal)";
            } else if (windowsFile ? longest >= 512 : loose >= 64) {
                V v = windowsFile || place == Place::ProgramFiles ? V::Suspicious : V::Strong;
                addFinding(v, v == V::Strong ? 5 : 4, "Code of " + name + " was changed in memory",
                           fmt("%zu bytes of this DLL's code in memory don't match the file on disk (longest changed run: %zu bytes), and the "
                               "changes are not simple jumps to an overlay. Patching a loaded DLL's code, or overwriting a harmless DLL with "
                               "cheat code (module stomping), leaves exactly this.", loose, longest));
            }
        }

        // ---- identity checks (Windows files are trusted when Microsoft signed them)
        if (place == Place::Windows) { if (row.note.empty()) row.note = si.microsoft() ? "Windows file" : ""; C.modRows.push_back(row); continue; }
        if (jdk) { if (row.note.empty()) row.note = "part of Java"; C.modRows.push_back(row); continue; }
        if (!_wcsicmp(m.path.c_str(), C.t.image.c_str())) { if (row.note.empty()) row.note = "the game's Java program"; C.modRows.push_back(row); continue; }

        std::vector<std::string> ex = pe ? pe->exports() : std::vector<std::string>{};
        bool agentDll = std::any_of(ex.begin(), ex.end(), [](const std::string& e) { return e.find("Agent_OnAttach") != std::string::npos || e.find("Agent_OnLoad") != std::string::npos; });
        const Known* known = nullptr;
        for (auto& k : knownNatives()) if (k.name.match(lname)) { known = &k; break; }
        bool knownOk = false, knownFake = false;
        if (known) {
            if (!*known->needs || ex.empty()) knownOk = true;
            else {
                knownOk = std::any_of(ex.begin(), ex.end(), [&](const std::string& e) { return e.find(known->needs) != std::string::npos; });
                knownFake = !knownOk;
            }
        }
        const Overlay* ov = overlayOf(path);
        bool inLauncher = place == Place::Launcher;
        bool hijack = !kRuntime.match(lname) && !si.microsoft() && !knownOk &&
                      (fileExists(wide(sys32 + name)) || fileExists(wide(wow64 + name)));
        auto jni = [&]() {
            std::set<std::string> pk;
            for (auto& e : ex)
                if (istarts(e, "Java_")) {
                    std::string s = e.substr(5);
                    size_t a = s.find('_'), b = a == std::string::npos ? a : s.find('_', a + 1);
                    pk.insert(s.substr(0, b));
                }
            return join(std::vector<std::string>(pk.begin(), pk.end()), ", ");
        };

        if (agentDll) {
            bool trusted = si.valid() || inLauncher || place == Place::ProgramFiles;
            addFinding(trusted ? V::Suspicious : V::Strong, trusted ? 4 : 5, "Native Java agent DLL inside the game: " + name,
                       "This DLL exports Agent_OnAttach / Agent_OnLoad, so it is built to plug straight into Java (JVMTI) and change or add "
                       "game code while it runs. Many injected clients load their classes this way, with no .jar file. Profilers use it "
                       "too, but players don't run profilers on Minecraft." +
                       std::string(trusted ? " It is signed or sits in an installed folder, so find out which program it belongs to." : ""));
        } else if (si.state == SignState::BadHash) {
            addFinding(V::Suspicious, 4, "Signed DLL was edited: " + name,
                       "This DLL has a digital signature, but the file doesn't match it anymore. Someone changed the file after it was "
                       "signed, for example to hide cheat code inside a normal-looking DLL.");
        } else if (knownFake) {
            addFinding(known->sure ? V::Suspicious : V::Check, known->sure ? 4 : 2, "DLL uses a well-known name but is not that library: " + name,
                       std::string("This file is named like ") + known->label + ", but it doesn't have the functions the real library always "
                       "has. Cheats copy the names of normal Minecraft libraries so nobody looks twice." +
                       (known->sure ? "" : " (This library changed between versions, so double-check before acting.)"));
        } else if (hijack) {
            addFinding(V::Suspicious, 4, "Copy of a Windows DLL loaded from the wrong folder: " + name,
                       "A DLL with this exact name is a real Windows file in System32, but the game loaded a different copy from the " +
                       std::string(placeText(place)) + ". Dropping a fake Windows DLL next to Java makes it load automatically when the game "
                       "starts (DLL hijacking). Real Windows DLLs only come from the Windows folder.");
        } else if (knownOk) {
            row.note = known->label;
        } else if (ov) {
            row.note = std::string("overlay: ") + ov->label;
        } else if (si.valid()) {
            row.note = "signed";
        } else if (place == Place::ProgramFiles) {
            row.note = "installed program (not signed)";
        } else if (place == Place::JavaHome) {
            addFinding(V::Suspicious, 4, "Extra DLL inside the Java folder: " + name,
                       "This DLL sits in the Java installation that runs the game, but it is not part of Java and not signed. Java folders "
                       "don't contain extra DLLs, so something was added there to make Java load it.");
        } else if (riskyPlace(place)) {
            addFinding(V::Suspicious, 4, "Unsigned DLL from the " + std::string(placeText(place)) + " loaded into the game: " + name,
                       "The game loaded this DLL from the " + std::string(placeText(place)) + ". It is not signed and not one of the normal "
                       "libraries Minecraft, launchers or overlays use. Injectors often drop their DLL there.");
        } else if (inLauncher) {
            V v = row.threads && !kLauncherApp.match(path) ? V::Suspicious : V::Check;
            addFinding(v, v == V::Suspicious ? 3 : 2, "Unsigned DLL from a launcher / .minecraft folder: " + name,
                       "This DLL is in a launcher or .minecraft folder and isn't signed. Mods and launchers sometimes ship their own DLLs, so "
                       "it is often fine. If the player says they use no mods, ask about it." +
                       std::string(v == V::Suspicious ? " It is also running its own thread(s), so it is actively doing something." : ""));
        } else {
            addFinding(V::Suspicious, 3, "Unsigned DLL from an unusual folder: " + name,
                       "The game loaded this DLL from a folder that doesn't belong to Windows, Java, an installed program or a launcher, and "
                       "it isn't signed. Overlays and recording programs are normally signed. Ask the player what program it belongs to.");
        }
        std::string pk = jni();
        if (!pk.empty() && row.v >= V::Check) {
            C.out->edit([&](std::vector<Finding*>& all) {
                for (auto* f : all) if (f->path == path && f->area == "DLLs") f->field("Java code it talks to", pk);
            });
        }
        C.modRows.push_back(row);
    }

    if (!hookNotes.empty()) {
        Finding f = mk("Hooks", V::None, 2, fmt("%zu hooked function%s in the game (overview)", hookNotes.size(), hookNotes.size() == 1 ? "" : "s"),
                       "Every function whose start jumps into another DLL or memory block. Overlays and recorders make most of these. "
                       "Anything that leads into an unsigned DLL or fileless memory is listed again as its own finding.");
        for (size_t k = 0; k < hookNotes.size() && k < 40; k++) f.field(fmt("Hook %zu", k + 1), hookNotes[k]);
        put(std::move(f));
    }
}

} // namespace ss
