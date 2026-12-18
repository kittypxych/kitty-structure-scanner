// Scan PC: what the rest of the computer remembers, not the game. Program paths in the memory of Windows services,
// DMA cards and programmable input boards, mouse macros and clickers, and jars outside the game.
#include "scan.h"
#include "common/jar.h"
#include "common/signature.h"

#include <cfgmgr32.h>
#include <knownfolders.h>
#include <string_view>
#include <unordered_map>

namespace ss {

namespace {

const size_t npos = std::string::npos;

// ================================================================ names and content

// Public cheat clients by file name (name without extension). Renamed files won't match; the content checks catch those.
const Rx kClientName(R"((^|[^a-z0-9])(vape([ _-]?(v4|lite))?|slinky|koid|novoline|liquid[ _-]?bounce|wurst[ _-]?client|meteor[ _-]?client|rusher[ _-]?hack|aristois|future[ _-]?client|rise[ _-]?client|drip[ _-]?(lite|client)|doomsday[ _-]?client|akrien|sigma[ _-]?jello)([^a-z0-9]|$))");
const Rx kToolName(R"((auto|jitter|butterfly|drag|speed|macro)[ _-]?click(er|ing)?([^a-z]|$)|(^|[^a-z])clicker([^a-z]|$)|ghost[ _-]?client|self[ _-]?destruct|kill[ _-]?aura|aim[ _-]?assist|trigger[ _-]?bot|reach[ _-]?hack)");
const Rx kNotTool(R"(cookie|heroes|idle|presentation|clicker[ _-]?(game|simulator)|\\steamapps\\)");
const Rx kInjectorName(R"((^|[^a-z])(dll[ _-]?)?injector([^a-z]|$)|^xenos(64)?$)");
const Rx kMacroToolName(R"(tinytask|pulover|macro[ _-]?recorder|jitbit|mouse[ _-]?recorder|perfect[ _-]?automation)");

enum class Name { None, Macro, Injector, Tool, Client };

Name nameKind(const std::string& stem, const std::string& path) {
    std::string l = lower(stem);
    if (kClientName.match(l)) return Name::Client;
    if (kToolName.match(l) && !kNotTool.match(lower(path))) return Name::Tool;
    if (kInjectorName.match(l)) return Name::Injector;
    if (kMacroToolName.match(l)) return Name::Macro;
    return Name::None;
}

// Text a clicker / cheat program shows or uses. Searched in the file with zero bytes dropped, so UTF-16 text matches too.
const char* kClickText[] = { "autoclicker", "auto clicker", "auto-clicker", "jitterclick", "jitter click", "butterfly click",
                             "clicks per second", "min cps", "max cps", "random cps", "cps range", "drag click" };
const char* kCheatText[] = { "killaura", "kill aura", "aimassist", "aim assist", "triggerbot", "trigger bot", "selfdestruct",
                             "self destruct", "self-destruct", "reach hack", "ghost client", "hitbox expand", "antiknockback",
                             "anti knockback" };

std::string squeeze(const std::string& raw) {
    std::string s;
    s.reserve(raw.size());
    for (unsigned char c : raw)
        if (c) s += (char)tolower(c);
    return s;
}

std::string normWord(std::string w) {
    w.erase(std::remove_if(w.begin(), w.end(), [](char c) { return c == ' ' || c == '-'; }), w.end());
    return w;
}

struct Content {
    std::set<std::string> click, cheat;
    bool mc = false, input = false, hook = false, ahk = false;
    bool detector = false;   // an SS tool / anticheat: it lists cheat names to look for them
    std::string ahkScript;   // script text of a compiled AutoHotkey exe, if it is stored plain
};

// Words a scanner uses to report what it found. Cheats don't talk like this; every SS tool tested has 3+.
const char* kDetectorText[] = { "virustotal", "system informer", "process hacker", "screenshare", "screen share", "detected",
                                "detection", "flagged", "suspicious", "scanning" };

Content readContent(const std::string& raw) {
    Content c;
    std::string s = squeeze(raw);
    for (auto* w : kClickText) if (s.find(w) != npos) c.click.insert(normWord(w));
    for (auto* w : kCheatText) if (s.find(w) != npos) c.cheat.insert(normWord(w));
    // the Minecraft window class (LWJGL on 1.8, GLFW30 on newer) or javaw.exe: the program aims its clicks at the game
    c.mc = s.find("lwjgl") != npos || s.find("glfw30") != npos || s.find("javaw.exe") != npos;
    c.input = s.find("sendinput") != npos || s.find("mouse_event") != npos;
    c.hook = s.find("getasynckeystate") != npos || s.find("setwindowshookex") != npos;
    c.ahk = s.find(">autohotkey script<") != npos;
    c.detector = std::count_if(std::begin(kDetectorText), std::end(kDetectorText), [&](const char* w) { return s.find(w) != npos; }) >= 3;
    if (c.ahk) {
        // Ahk2Exe stores the script as a plain resource that starts with "; <COMPILER: v1.1.x>"
        size_t p = raw.find("<COMPILER: v");
        if (p != npos) {
            size_t e = raw.find(std::string("\0\0", 2), p);
            c.ahkScript = raw.substr(p, std::min<size_t>(e == npos ? raw.size() - p : e - p, 1 << 20));
        }
    }
    return c;
}

enum class Kind { None, Weak, Confirmed };

// One stray word proves nothing; a module list, or click text plus the code that clicks, does.
Kind contentKind(const Content& c, std::string& why) {
    std::vector<std::string> all(c.click.begin(), c.click.end());
    all.insert(all.end(), c.cheat.begin(), c.cheat.end());
    if (c.cheat.size() >= 2) { why = "Cheat module names inside: " + join(all, ", ") + "."; return Kind::Confirmed; }
    if (!c.click.empty() && (c.input || c.mc)) {
        why = "Clicker text inside (" + join(all, ", ") + ") and the code to send clicks" +
              (c.mc ? " into the Minecraft window." : " (SendInput / mouse_event).");
        return Kind::Confirmed;
    }
    if (c.mc && c.input && c.hook) {
        why = "It reads the mouse buttons (GetAsyncKeyState / mouse hook), sends clicks (SendInput / mouse_event) and looks for the "
              "Minecraft window (LWJGL / GLFW30 / javaw.exe). That is how a Minecraft autoclicker works.";
        return Kind::Confirmed;
    }
    if (!all.empty()) { why = "One clicker / cheat word inside (" + join(all, ", ") + "), without the code that clicks."; return Kind::Weak; }
    return Kind::None;
}

// AutoHotkey: a click inside a loop or timer is a clicker; tied to a mouse button it is the Minecraft kind.
V ahkVerdict(const std::string& text, std::string& why) {
    static const Rx click(R"((^|[^\w])(Click|MouseClick|ControlClick)\b|\{\s*(LButton|Click)|Send(Input|Play|Event)?\s*,?\s*\{?\s*(LButton|Click))");
    static const Rx loop(R"((^|[^\w])(Loop|SetTimer|While)\b)");
    static const Rx hold(R"x((LButton|XButton[12])\s*::|GetKeyState\s*\(\s*"(LButton|XButton[12])"|GetKeyState\s*,\s*\w+\s*,\s*(LButton|XButton[12]))x");
    bool c = click.match(text), l = loop.match(text), h = hold.match(text);
    if (c && l && h) { why = "The script clicks in a loop while a mouse button is held or pressed: an autoclicker. Line: " + click.around(text, 120); return V::Suspicious; }
    if (c && l) { why = "The script clicks in a loop. Line: " + click.around(text, 120); return V::Check; }
    return V::None;
}

// Logitech G HUB / LGS Lua: PressMouseButton(1) is the left button.
V luaVerdict(const std::string& text, std::string& why) {
    static const Rx lmb(R"(Press(AndRelease)?MouseButton\s*\(\s*1\s*\))");
    static const Rx move(R"(MoveMouseRelative\s*\()");
    static const Rx sleep(R"(\bSleep\s*\()");
    static const Rx loop(R"(\b(repeat|while|for)\b)");
    static const Rx held(R"(IsMouseButtonPressed\s*\(\s*[1-5]\s*\))");
    // only look around the calls: settings.db is large and mostly not Lua
    auto windows = [&](const char* needle) {
        std::string out;
        for (size_t p = text.find(needle); p != npos && out.size() < 64 * 1024; p = text.find(needle, p + 1)) {
            size_t a = p > 3000 ? p - 3000 : 0;
            out += text.substr(a, 6000) + "\n";
            p += 3000;
        }
        return out;
    };
    std::string w = windows("MouseButton(");
    if (!w.empty() && lmb.match(w) && sleep.match(w) && loop.match(w)) {
        why = "A mouse Lua script presses the left mouse button in a loop: a clicker built into the mouse software. " +
              (held.match(w) ? std::string("It runs while a mouse button is held. ") : std::string()) + "Code: " + lmb.around(w, 140);
        return V::Suspicious;
    }
    std::string m = windows("MoveMouseRelative");
    if (!m.empty() && move.match(m) && sleep.match(m) && loop.match(m) && held.match(m)) {
        why = "A mouse Lua script moves the mouse in a loop while a button is held (recoil / jitter script). Code: " + move.around(m, 140);
        return V::Check;
    }
    return V::None;
}

V pythonVerdict(const std::string& text, std::string& why) {
    static const Rx click(R"(\b(pyautogui|pydirectinput|mouse|autoit|win32api)\.(click|mouse_event|press|mouseDown)|SendInput|mouse_event)");
    static const Rx loop(R"(\b(while|for)\b)");
    static const Rx target(R"(lwjgl|glfw30|javaw|minecraft|GetAsyncKeyState|is_pressed|on_click)");
    if (!click.match(text) || !loop.match(text)) return V::None;
    why = "The script clicks in a loop. Line: " + click.around(text, 120);
    return target.match(text) ? V::Suspicious : V::Check;
}

// Scripts that wipe what an SS looks at.
V bypassVerdict(const std::string& text, std::string& why) {
    static const Rx svc(R"((sc(\.exe)?\s+(stop|config)|net\s+stop|Stop-Service|Set-Service)[^\r\n]{0,80}(pcasvc|\bdps\b|eventlog|\bbam\b|dusmsvc|appinfo))");
    static const Rx logs(R"(wevtutil(\.exe)?\s+(cl|clear-log)\b|Clear-EventLog|Remove-EventLog)");
    static const Rx journal(R"(fsutil(\.exe)?\s+usn\s+deletejournal)");
    static const Rx prefetch(R"((del|erase|Remove-Item|rd|rmdir)\b[^\r\n]{0,80}\\prefetch)");
    static const Rx reg(R"((reg(\.exe)?\s+delete|Remove-Item(Property)?)[^\r\n]{0,160}(bam\\state|userassist|shellbags|bagmru|compatibility assistant|muicache|recentdocs|appcompatcache))");
    std::vector<std::string> hits;
    std::string hard;
    if (svc.match(text)) hits.push_back("stops / disables a service an SS reads: " + svc.around(text, 100));
    if (logs.match(text)) hits.push_back("clears event logs: " + logs.around(text, 100));
    if (journal.match(text)) hits.push_back("deletes the USN journal: " + journal.around(text, 100)), hard = "y";
    if (prefetch.match(text)) hits.push_back("deletes Prefetch: " + prefetch.around(text, 100)), hard = "y";
    if (reg.match(text)) hits.push_back("deletes execution history from the registry: " + reg.around(text, 100)), hard = "y";
    if (hits.empty()) return V::None;
    why = "The script " + join(hits, "\n");
    // debloat / "gaming tweak" scripts stop services and clear logs too; wiping the journal, Prefetch or BAM is SS-specific
    return hits.size() >= 2 && !hard.empty() ? V::Suspicious : V::Check;
}

// ================================================================ strings in service memory

enum : uint32_t {
    sDps = 1, sPca = 2, sSysMain = 4, sAppinfo = 8, sDiag = 16, sDusm = 32, sExplorer = 64,
    sRunning = 128, sRecent = 256, sJvm = 512,
};
// sources that mean "this program ran", not only "a path was seen"
const uint32_t kRanBits = sDps | sPca | sSysMain | sAppinfo | sDiag | sDusm | sRunning | sJvm;

std::string srcText(uint32_t s) {
    std::vector<std::string> v;
    if (s & sRunning) v.push_back("running now");
    if (s & sJvm) v.push_back("running in Java");
    if (s & sPca) v.push_back("PcaSvc");
    if (s & sDps) v.push_back("DPS");
    if (s & sSysMain) v.push_back("SysMain");
    if (s & sAppinfo) v.push_back("Appinfo (ran as admin)");
    if (s & sDiag) v.push_back("DiagTrack");
    if (s & sDusm) v.push_back("DusmSvc (used the network)");
    if (s & sExplorer) v.push_back("explorer");
    if (s & sRecent) v.push_back("recent file");
    return join(v, ", ");
}

const char* svcOf(uint32_t s) {
    if (s & sPca) return "PcaSvc";
    if (s & sDps) return "DPS";
    if (s & sSysMain) return "SysMain";
    if (s & sAppinfo) return "Appinfo";
    if (s & sDiag) return "DiagTrack";
    if (s & sDusm) return "DusmSvc";
    return nullptr;
}

const char* kExt[] = { "exe", "jar", "dll", "bat", "cmd", "ps1", "ahk", "vbs", "py", "pyw", "scr", "com", "msi", "lua" };

// Cheat sellers / clients by domain, for the DNS cache. Browsers using their own DNS (DoH) skip the cache.
const struct { const char* d; const char* what; V v; } kDomains[] = {
    { "vape.gg", "Vape (cheat client)", V::Suspicious }, { "intent.store", "Intent store (sells Vape)", V::Suspicious },
    { "slinky.gg", "Slinky (clicker)", V::Suspicious }, { "liquidbounce.net", "LiquidBounce", V::Suspicious },
    { "wurstclient.net", "Wurst", V::Suspicious }, { "meteorclient.com", "Meteor Client", V::Suspicious },
    { "rusherhack.org", "RusherHack", V::Suspicious }, { "futureclient.net", "Future", V::Suspicious },
    { "riseclient.com", "Rise", V::Suspicious }, { "novoline.wtf", "Novoline", V::Suspicious }, { "aristois.net", "Aristois", V::Suspicious },
    { "unknowncheats.me", "UnknownCheats (cheat forum)", V::Check }, { "mpgh.net", "MPGH (cheat forum)", V::Check },
    { "cheatengine.org", "Cheat Engine", V::Check },
};

struct PathHit { std::string path; uint32_t src = 0; };
struct DpsHit { std::string name, built; };

struct Collector {
    std::unordered_map<std::string, PathHit> paths;   // lower path -> hit
    std::map<std::string, DpsHit> dps;                // lower name -> hit
    std::map<std::string, std::string> domains;       // domain -> the string it sat in

    void take(const char* p, size_t n, uint32_t src, bool dns) {
        std::string_view v(p, n);
        if (dns) { if (v.find('.') != npos) domainsIn(std::string(v)); return; }
        bool slash = v.find('\\') != npos, bang = (src & sDps) && v.find("!!") != npos;
        if (!slash && !bang) return;
        std::string s(v);
        if (bang) dpsIn(s);
        if (slash) pathsIn(s, src);
    }

    void domainsIn(const std::string& s) {
        std::string l = lower(s);
        for (auto& d : kDomains) {
            size_t dl = strlen(d.d);
            for (size_t p = l.find(d.d); p != npos; p = l.find(d.d, p + 1)) {
                auto word = [&](size_t i) { return isalnum((unsigned char)l[i]) || l[i] == '-'; };
                size_t e = p + dl;
                if (p > 0 && word(p - 1)) continue;   // "notvape.gg"
                if (e < l.size() && (word(e) || (l[e] == '.' && e + 1 < l.size() && isalnum((unsigned char)l[e + 1])))) continue;   // "vape.gg.example.com"
                if (!domains.count(d.d)) domains[d.d] = shorten(s, 160);
                break;
            }
        }
    }

    // DPS keeps "!!name.exe!YYYY/MM/DD:HH:MM:SS!" for programs run this session; the date is the exe's build time.
    void dpsIn(const std::string& s) {
        for (size_t p = s.find("!!"); p != npos; p = s.find("!!", p + 2)) {
            size_t n = s.find('!', p + 2);
            if (n == npos || n == p + 2 || n - p - 2 > 200 || n + 20 >= s.size() || s[n + 20] != '!') continue;
            std::string name = s.substr(p + 2, n - p - 2), date = s.substr(n + 1, 19);
            if (date[4] != '/' || date[7] != '/' || date[10] != ':' || !isdigit((unsigned char)date[0])) continue;
            if (name.find_first_of("\\/:*?\"<>|") != npos || name.find('.') == npos) continue;
            dps.emplace(lower(name), DpsHit{ name, date });
        }
    }

    void pathsIn(const std::string& s, uint32_t src) {
        if (paths.size() > 60000) return;
        std::string l = lower(s);
        for (size_t dot = l.find('.'); dot != npos; dot = l.find('.', dot + 1)) {
            size_t e = dot + 1;
            while (e < l.size() && isalnum((unsigned char)l[e])) e++;
            std::string ext = l.substr(dot + 1, e - dot - 1);
            if (std::none_of(std::begin(kExt), std::end(kExt), [&](const char* x) { return ext == x; })) continue;
            size_t start = npos, drv = l.rfind(":\\", dot), dev = l.rfind("\\device\\harddiskvolume", dot);
            if (drv != npos && drv >= 1 && isalpha((unsigned char)l[drv - 1]) && (drv < 2 || !isalnum((unsigned char)l[drv - 2]))) start = drv - 1;
            if (dev != npos && (start == npos || dev > start)) start = dev;
            if (start == npos || e - start > 300) continue;
            std::string lp = l.substr(start, e - start);
            if (lp.find_first_of("<>\"|?*\t") != npos || lp.find(':', start == dev ? 0 : 2) != npos) continue;
            // "C:\a\b.exe --x c.jar" is two things, not one path
            bool joined = false;
            for (auto* x : kExt) {
                size_t q = lp.find(std::string(".") + x + " ");
                if (q != npos && q < lp.size() - ext.size() - 1) joined = true;
            }
            if (joined) continue;
            std::string path = s.substr(start, e - start);
            if (start == dev) {
                std::string dos = u8(native::devicePathToDos(wide(path)));
                if (dos.empty() || dos == path) continue;
                path = dos;
            }
            auto& h = paths[lower(path)];
            if (h.path.empty()) h.path = path;
            h.src |= src;
        }
    }
};

// Reads the private memory of one process and hands every text run (ASCII and UTF-16) to the collector.
uint64_t readStrings(DWORD pid, uint32_t src, bool dns, Collector& col, uint64_t cap, DWORD msCap, std::string& err) {
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) { err = native::win32Error(GetLastError()); return 0; }
    auto regs = native::regions(h);
    const size_t chunk = 4u << 20, over = 4096;
    std::vector<uint16_t> store((chunk + over) / 2);
    auto* d = (uint8_t*)store.data();
    uint64_t total = 0;
    DWORD t0 = GetTickCount();
    for (auto& r : regs) {
        if (!r.committed() || r.type != MEM_PRIVATE || !r.readable() || (r.protect & PAGE_GUARD)) continue;
        for (uint64_t off = 0; off < r.size; off += chunk) {
            if (C.cancel || total >= cap || GetTickCount() - t0 > msCap) { CloseHandle(h); return total; }
            size_t got = native::readMemory(h, r.base + off, d, (size_t)std::min<uint64_t>(chunk + over, r.size - off));
            if (got < 16) continue;
            size_t lim = std::min(got, chunk);   // runs that start past this belong to the next chunk
            total += lim;
            size_t a = SIZE_MAX;
            for (size_t i = 0; i <= got; i++) {
                if (i < got && d[i] >= 0x20 && d[i] < 0x7F) { if (a == SIZE_MAX) a = i; continue; }
                if (a != SIZE_MAX && a < lim && i - a >= 8) col.take((const char*)d + a, i - a, src, dns);
                a = SIZE_MAX;
            }
            // UTF-16: ASCII, Latin and Cyrillic, so paths under non-English user names still come through
            const uint16_t* w = store.data();
            size_t n16 = got / 2;
            a = SIZE_MAX;
            bool useful = false;
            for (size_t i = 0; i <= n16; i++) {
                uint16_t c = i < n16 ? w[i] : 0;
                if ((c >= 0x20 && c < 0x7F) || (c >= 0xA0 && c < 0x250) || (c >= 0x400 && c < 0x500)) {
                    if (a == SIZE_MAX) a = i, useful = false;
                    if (c == '\\' || c == '!' || c == '.') useful = true;
                    continue;
                }
                if (a != SIZE_MAX && useful && a * 2 < lim && i - a >= 8) {
                    std::string s = u8(std::wstring((const wchar_t*)w + a, i - a));
                    col.take(s.data(), s.size(), src, dns);
                }
                a = SIZE_MAX;
            }
        }
    }
    CloseHandle(h);
    return total;
}

const wchar_t* kStateText[] = { L"", L"stopped", L"starting", L"stopping", L"running", L"continuing", L"pausing", L"paused" };

std::string minutesText(Time t) {
    long long m = (long long)(t / 600000000LL);
    return m >= 60 ? fmt("%lld h %lld min", m / 60, m % 60) : fmt("%lld min", m);
}

void scanServices(Collector& col) {
    struct Svc { const wchar_t* name; uint32_t src; V stopped, late; const char* what; };
    // V::None = Windows starts it on demand, so not running / starting late is normal
    const Svc svcs[] = {
        { L"PcaSvc", sPca, V::Suspicious, V::Suspicious, "remembers programs started this session (full paths)" },
        { L"DPS", sDps, V::Suspicious, V::Suspicious, "remembers programs run this session (name and build date)" },
        { L"EventLog", 0, V::Suspicious, V::Suspicious, "Windows event logs" },
        { L"SysMain", sSysMain, V::Check, V::Check, "Superfetch, paths of programs run" },
        { L"DiagTrack", sDiag, V::Check, V::Check, "telemetry, paths of programs run" },
        { L"DusmSvc", sDusm, V::Check, V::Check, "data usage, programs that used the network" },
        { L"Dnscache", 0, V::Check, V::Check, "DNS cache, websites looked up" },
        { L"Appinfo", sAppinfo, V::None, V::None, "programs started as admin" },
    };
    auto procs = native::snapshot();
    std::map<DWORD, Time> started;
    for (auto& p : procs) started[p.pid] = p.created;
    Time boot = bootTime();

    struct Job { DWORD pid; uint32_t src; bool dns; std::string label; };
    std::vector<Job> jobs;
    std::vector<std::string> unreadable, windows;
    for (auto& s : svcs) {
        auto st = native::service(s.name);
        std::string n = u8(s.name);
        if (!st.exists) continue;
        if (st.state != SERVICE_RUNNING || !st.pid) {
            if (s.stopped == V::None) continue;
            bool disabled = st.startType == SERVICE_DISABLED;
            auto f = mk("Services", s.stopped, 5, n + " is not running" + (disabled ? " (disabled)" : ""),
                        n + " (" + s.what + ") is " + u8(kStateText[std::min<DWORD>(st.state, 7)]) +
                        ". Windows runs it all the time; stopping it means nothing is recorded, and stopping it wipes what it had. "
                        "Bypass tools and \"SS cleaners\" do this. Some \"performance tweak\" packs disable it too, so ask.");
            f.field("Service", n).field("State", u8(kStateText[std::min<DWORD>(st.state, 7)])).field("Start type", disabled ? "Disabled" : st.startType == SERVICE_DEMAND_START ? "Manual" : st.startType == SERVICE_AUTO_START ? "Automatic" : fmt("%lu", st.startType));
            f.verify = "Open services.msc (or System Informer > Services), find " + n + " and look at its status and startup type.";
            put(std::move(f));
            continue;
        }
        Time t = started.count(st.pid) ? started[st.pid] : 0;
        if (t && boot && t > boot + 10ll * 600000000LL && s.late != V::None) {
            auto f = mk("Services", s.late, 4, n + " was restarted " + minutesText(t - boot) + " after Windows started",
                        n + " (" + s.what + ") normally starts with Windows. Restarting it wipes its memory, so anything run before " +
                        clockText(t) + " is no longer in it. Bypass tools restart these services on purpose; a crash or an update can too, so ask.");
            f.field("Service", n).field("Windows started", timeText(boot)).field("Service started", timeText(t));
            f.verify = "System Informer > Services > " + n + " > Go to process > General tab: compare 'Started' with the start time of System (PID 4).";
            put(std::move(f));
        }
        if (s.src || !wcscmp(s.name, L"Dnscache")) {
            auto it = std::find_if(jobs.begin(), jobs.end(), [&](auto& j) { return j.pid == st.pid; });
            if (it == jobs.end()) jobs.push_back({ st.pid, s.src, !wcscmp(s.name, L"Dnscache"), n });
            else it->src |= s.src, it->label += ", " + n;
            if (s.src) windows.push_back(n + " since " + (t ? clockText(t) : std::string("?")));
        }
    }
    for (auto& p : procs)
        if (!_wcsicmp(p.name.c_str(), L"explorer.exe")) jobs.push_back({ p.pid, sExplorer, false, fmt("explorer (PID %lu)", p.pid) });

    uint64_t total = 0;
    DWORD t0 = GetTickCount();
    for (size_t i = 0; i < jobs.size() && !C.cancel; i++) {
        auto& j = jobs[i];
        C.setStatus("Reading strings from " + j.label, 0.05f + 0.45f * i / jobs.size());
        std::string err;
        bool explorer = j.src == sExplorer;
        uint64_t got = readStrings(j.pid, j.src, j.dns, col, explorer ? 1536ull << 20 : 768ull << 20, explorer ? 25000 : 15000, err);
        total += got;
        if (!got) unreadable.push_back(j.label + (err.empty() ? "" : " (" + err + ")"));
    }

    auto f = mk("Services", V::None, 2, fmt("Searched %s of service and explorer memory", sizeText(total).c_str()),
                "Program paths, DPS entries and cheat websites were pulled out of the memory of the services below. Each one only "
                "remembers since it started.");
    f.field("Read", fmt("%zu processes in %.1f s", jobs.size(), (GetTickCount() - t0) / 1000.0));
    if (!windows.empty()) f.field("Remembers", join(windows, "\n"));
    f.field("Found", fmt("%zu program / script paths, %zu DPS entries", col.paths.size(), col.dps.size()));
    if (!unreadable.empty()) f.field("Could not read", join(unreadable, "\n"));
    f.note("csrss and lsass are not read: csrss is protected by Windows, and reading lsass looks like password theft to antivirus.");
    if (!isAdmin()) f.note("Not running as admin, so service memory couldn't be read. Run the scanner as admin.");
    put(std::move(f));

    for (auto& [d, sample] : col.domains) {
        auto* k = std::find_if(std::begin(kDomains), std::end(kDomains), [&](auto& x) { return d == x.d; });
        auto g = mk("Services", k->v, 3, std::string("Cheat website in the DNS cache: ") + d,
                    std::string("This PC looked up ") + d + " (" + k->what + ") recently. It shows the site was visited or a program "
                    "connected to it, not what was downloaded.");
        g.field("Domain", d).field("Found in", sample);
        g.verify = std::string("Run 'ipconfig /displaydns | findstr ") + d + "' in cmd, or System Informer > Services > Dnscache > Go to process > Memory > Strings > filter " + d + ".";
        put(std::move(g));
    }
}

// ================================================================ evaluating each file

struct Case {
    std::string path, built;   // built: exe build date from DPS
    uint32_t src = 0;
    bool nameOnly = false;     // DPS gives a name, not a folder
};

bool driveGone(const std::string& p) {
    if (p.size() < 3 || p[1] != ':') return false;
    char root[4] = { p[0], ':', '\\', 0 };
    return GetDriveTypeA(root) == DRIVE_NO_ROOT_DIR;
}

std::string verifyFor(const Case& c, const std::string& name, bool exists) {
    std::string v;
    if (const char* s = svcOf(c.src))
        v = std::string("System Informer (as admin) > Services > right-click ") + s + " > Go to process > double-click the svchost > Memory > "
            "Strings (minimum length 5) > Filter, contains: " + name + ". ";
    else if (c.src & sExplorer)
        v = "System Informer (as admin) > explorer.exe > Properties > Memory > Strings (minimum length 5) > Filter, contains: " + name + ". ";
    if (c.src & sRunning) v += "It is running now: find it in Task Manager > Details, right-click > Open file location. ";
    if (exists) v += "The file is still there: check Properties > Digital Signatures and search its SHA-256 on virustotal.com (never run it).";
    else if (!c.nameOnly) v += "The file is gone: look for it in the Recycle Bin and with Everything / the USN journal (Journal Trace).";
    return v;
}

struct Budget { int files = 0; DWORD t0 = GetTickCount(); bool ok() const { return files < 200 && GetTickCount() - t0 < 45000; } };

void evaluate(const Case& c, Budget& budget, std::vector<std::string>& gone) {
    std::string name = fileName(c.path);
    size_t dot = name.rfind('.');
    std::string stem = dot == npos ? name : name.substr(0, dot), ext = dot == npos ? "" : lower(name.substr(dot + 1));
    std::wstring w = wide(c.path);
    Place pl = c.nameOnly ? Place::Unknown : placeOf(c.path);
    bool exists = !c.nameOnly && fileExists(w);
    bool running = c.src & (sRunning | sJvm), ran = c.src & kRanBits;
    Name nk = nameKind(stem, c.path);
    bool mine = pl == Place::Windows || pl == Place::ProgramFiles || pl == Place::Launcher || pl == Place::JavaHome;

    V v = V::None;
    std::string title, why, rowNote;
    Finding f;
    auto raise = [&](V nv, const std::string& t, const std::string& wy) {
        if (nv > v) v = nv, title = t, why = wy;
    };

    switch (nk) {
    case Name::Client:
        raise(ran ? V::Strong : V::Suspicious, (ran ? "A cheat client ran: " : "Cheat client file: ") + name,
              "The file name is a known cheat client's. " + std::string(ran ? "Windows recorded it running this session." : "It was seen, not recorded running."));
        break;
    case Name::Tool:
        raise(V::Suspicious, (ran ? "A clicker / cheat tool ran: " : "Clicker / cheat tool file: ") + name,
              "The file name is a clicker's / cheat tool's. " + std::string(ran ? "Windows recorded it running this session." : "It was seen, not recorded running."));
        if (ran && !exists && !c.nameOnly) raise(V::Strong, "A clicker / cheat tool ran and was deleted: " + name,
                                                 "The file name is a clicker's / cheat tool's, Windows recorded it running this session, and the file is gone now.");
        break;
    case Name::Injector:
        raise(ran && !exists && !c.nameOnly ? V::Suspicious : V::Check, "DLL injector: " + name,
              "The file name is a DLL injector's. Injectors load cheat DLLs into games; some mod tools use them too.");
        break;
    case Name::Macro:
        raise(running ? V::Suspicious : V::Check, "Macro recorder: " + name,
              "A macro recorder / player can replay clicks. " + std::string(running ? "It is running now." : ""));
        break;
    default: break;
    }

    // content
    uint64_t size = exists ? fileSize(w) : 0;
    bool exe = ext == "exe" || ext == "dll" || ext == "scr" || ext == "com";
    bool script = ext == "ahk" || ext == "py" || ext == "pyw" || ext == "lua" || ext == "bat" || ext == "cmd" || ext == "ps1" || ext == "vbs";
    if (exists && budget.ok() && (!mine || nk != Name::None)) {
        if (exe && size && size <= (64u << 20)) {
            SignInfo si = checkSignature(w);
            if (!si.valid() || nk != Name::None) {
                budget.files++;
                std::string raw;
                if (readFile(w, raw, 64u << 20)) {
                    Content ct = readContent(raw);
                    std::string cw;
                    Kind k = ct.detector ? Kind::None : contentKind(ct, cw);
                    if (ct.detector) rowNote = "SS / anticheat tool (has cheat names to look for them)";
                    if (k == Kind::Confirmed) raise(ran ? V::Strong : V::Suspicious, (ran ? "A clicker / cheat program ran: " : "Clicker / cheat program: ") + name, cw);
                    else if (k == Kind::Weak) raise(V::Check, "Program with a clicker / cheat word: " + name, cw);
                    if (ct.ahk) {
                        std::string aw;
                        V av = ct.ahkScript.empty() ? V::None : ahkVerdict(ct.ahkScript, aw);
                        if (av != V::None) raise(running && av == V::Suspicious ? V::Strong : av, "Compiled AutoHotkey clicker: " + name, aw);
                        else raise(running ? V::Check : V::None, "Compiled AutoHotkey program running: " + name,
                                   "It is an AutoHotkey script packed into an exe. Its script couldn't be read (packed), so ask what it does.");
                    }
                    if (si.valid() && v < V::Strong) f.note("The file is signed (" + si.signer + ").");
                }
            }
        } else if (script && size <= (4u << 20)) {
            budget.files++;
            std::string text, sw;
            if (readFile(w, text, 4u << 20)) {
                V sv = V::None;
                if (ext == "ahk") sv = ahkVerdict(text, sw);
                else if (ext == "lua") sv = luaVerdict(text, sw);
                else if (ext == "py" || ext == "pyw") sv = pythonVerdict(text, sw);
                else sv = bypassVerdict(text, sw);
                if (running && sv == V::Suspicious && (ext == "ahk" || ext == "py" || ext == "pyw")) sv = V::Strong;
                std::string what = ext == "ahk" ? "AutoHotkey" : ext == "lua" ? "Lua" : ext == "py" || ext == "pyw" ? "Python" : "Script";
                if (sv != V::None) raise(sv, what + (ext == "bat" || ext == "cmd" || ext == "ps1" || ext == "vbs" ? " that wipes SS traces: " : " clicker script: ") + name, sw);
            }
        } else if (ext == "jar" && size && size <= (256u << 20)) {
            budget.files++;
            JarInfo j = analyzeJar(w, 20000, 256u << 20);
            if (j.ok) {
                Finding jf;
                V jv = jarContent(jf, j);
                int classWords = 0;
                bool anticheat = false;
                for (auto& s : j.cheatWords) {
                    if (s.find(" (class ") != npos) classWords++;
                    std::string l = lower(s);
                    if (l.find("check") != npos || l.find("anticheat") != npos || l.find("detect") != npos) anticheat = true;
                }
                if (anticheat) {
                    jv = j.hiddenPe.empty() ? V::None : V::Suspicious;
                    rowNote = "anticheat (class names are its checks)";
                } else if (classWords >= 2) {
                    jv = V::Strong;
                } else if (jv == V::Check && classWords == 0 && j.hiddenPe.empty() && !j.cheatWords.empty()) {
                    // one cheat word as plain text ("Auto clicker" in a minigame mod): fine for a jar lying around
                    jv = V::None;
                    rowNote = "one cheat word as text: " + j.cheatWords[0];
                }
                if (j.has(ref::Robot) && j.manifest.count("Main-Class") && j.classes < 400) {
                    jf.note("Uses java.awt.Robot, which can click and type for the user (or take screenshots).");
                    if (jv < V::Check) jv = V::Check;
                }
                if (jv != V::None) {
                    raise(jv, (running ? "Cheat jar running: " : jv == V::Strong ? "Cheat jar: " : "Jar to look at: ") + name,
                          jv == V::Strong ? "The jar is a cheat client: it has several classes named after cheat modules."
                                          : "What is inside the jar is listed below.");
                    for (auto& kv : jf.fields) f.fields.push_back(kv);
                    for (auto& n : jf.notes) f.notes.push_back(n);
                }
            }
        }
    }

    // the Programs tab
    if (pl != Place::Windows || v != V::None) {
        ExecRow r;
        r.name = name;
        r.path = c.nameOnly ? "(DPS gives only the name)" : c.path;
        r.seen = srcText(c.src);
        r.place = c.nameOnly ? "" : placeText(pl);
        r.disk = c.nameOnly ? "" : exists ? "yes" : driveGone(c.path) ? "drive gone" : "deleted";
        r.note = c.built.empty() ? rowNote : "built " + c.built + (rowNote.empty() ? "" : "; " + rowNote);
        r.v = v;
        if (C.execRows.size() < 8000) C.execRows.push_back(std::move(r));
    }

    if (v == V::None) {
        bool risky = pl == Place::Downloads || pl == Place::Desktop || pl == Place::Removable || pl == Place::RecycleBin;
        if (!c.nameOnly && !exists && ran && (risky || driveGone(c.path)) && (exe || script || ext == "jar"))
            gone.push_back(c.path + (driveGone(c.path) ? "   (that drive is not plugged in now)" : ""));
        return;
    }
    Finding g = mk("Programs", v, running ? 5 : ran ? 4 : 3, title, why);
    g.path = c.nameOnly ? "" : c.path;
    g.field("File", c.nameOnly ? name : c.path).field("Found in", srcText(c.src));
    if (!c.built.empty()) g.field("Built (from DPS)", c.built);
    if (!c.nameOnly) g.field("Place", placeText(pl));
    for (auto& kv : f.fields) g.fields.push_back(kv);
    if (!c.nameOnly) fileFacts(g, c.path);
    for (auto& n : f.notes) g.note(n);
    g.verify = verifyFor(c, name, exists);
    put(std::move(g));
}

// ================================================================ processes, Java programs, recent jars

void scanProcesses(std::map<std::string, Case>& cases) {
    static const Rx ahkScript(R"x(([a-z]:\\[^"]*?\.ahk))x");
    static const Rx jarArg(R"x(-jar\s+"([^"]+\.jar)")x"), jarArg2(R"x(-jar\s+([^\s"]+\.jar))x");
    DWORD self = GetCurrentProcessId();
    std::vector<std::string> ahk;
    for (auto& p : native::snapshot()) {
        if (p.pid <= 4 || p.pid == self) continue;
        std::string img = u8(native::imagePath(p.pid));
        if (img.empty()) continue;
        auto& c = cases[lower(img)];
        if (c.path.empty()) c.path = img;
        c.src |= sRunning;
        std::string n = lower(u8(p.name));
        if (n.rfind("autohotkey", 0) == 0) {
            std::string cmd = u8(native::commandLine(p.pid));
            std::string sc = ahkScript.group(cmd, 1);
            ahk.push_back(fmt("%s (PID %lu)%s", u8(p.name).c_str(), p.pid, sc.empty() ? "" : (": " + sc).c_str()));
            if (!sc.empty()) {
                auto& s = cases[lower(sc)];
                if (s.path.empty()) s.path = sc;
                s.src |= sRunning;
            }
        }
    }
    if (!ahk.empty()) {
        auto f = mk("Macros", V::Check, 4, "AutoHotkey is running",
                    "AutoHotkey runs scripts that can click and press keys. The script is checked separately; if it clicks in a loop it is "
                    "listed as a clicker. Ask what it is for.");
        f.field("Running", join(ahk, "\n"));
        f.verify = "Task Manager > Details > AutoHotkey > right-click the tray icon > Edit Script, or open the .ahk file in Notepad.";
        put(std::move(f));
    }

    // other Java programs (the game itself is the game scan's job)
    std::vector<std::string> other;
    for (auto& t : findJvms()) {
        if (t.minecraft) continue;
        std::string jar = jarArg.group(t.cmd, 1);
        if (jar.empty()) jar = jarArg2.group(t.cmd, 1);
        other.push_back(fmt("%s (PID %lu): %s", u8(t.name).c_str(), t.pid, shorten(t.cmd, 220).c_str()));
        if (jar.empty()) continue;
        if (jar.size() < 3 || jar[1] != ':') continue;   // relative to its working folder: can't resolve it safely
        auto& c = cases[lower(jar)];
        if (c.path.empty()) c.path = jar;
        c.src |= sJvm;
    }
    if (!other.empty()) {
        auto f = mk("Jars", V::None, 2, fmt("%zu other Java program%s running", other.size(), other.size() == 1 ? "" : "s"),
                    "Java programs besides the game. Their jars are checked; a Java clicker or loader would run like this.");
        f.field("Running", join(other, "\n"));
        put(std::move(f));
    }
}

void recentJars(std::map<std::string, Case>& cases) {
    Time cutoff = now() - 14ll * 24 * 3600 * 10000000LL;
    int n = 0;
    auto take = [&](const std::wstring& p, const WIN32_FIND_DATAW& fd) {
        if (n >= 80 || !iends(u8(p), ".jar")) return;
        Time t = std::max(fromFileTime(fd.ftLastWriteTime), fromFileTime(fd.ftCreationTime));
        if (t < cutoff) return;
        std::string s = u8(p);
        if (placeOf(s) == Place::Launcher) return;
        auto& c = cases[lower(s)];
        if (c.path.empty()) c.path = s;
        c.src |= sRecent;
        n++;
    };
    for (auto* id : { &FOLDERID_Downloads, &FOLDERID_Desktop, &FOLDERID_Documents }) {
        std::wstring d = knownFolder(*id);
        if (!d.empty()) walk(d, 3, 20000, take);
    }
    walk(env(L"TEMP"), 2, 20000, take);
    // deleted jars waiting in the Recycle Bin ($R... holds the file, $I... the original name)
    std::wstring bin = systemDrive() + L"\\$Recycle.Bin";
    listDir(bin, [&](const std::wstring& sid, const WIN32_FIND_DATAW& fd) {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) listDir(sid, take);
    });
}

// ================================================================ devices

struct Dev {
    std::string bus, id, name;
    bool present = false, mouse = false, keyboard = false, noDriver = false;
};

std::vector<Dev> enumBus(const wchar_t* bus) {
    std::map<std::string, Dev> groups;
    std::wstring base = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\") + bus;
    for (auto& hw : regSubkeys(HKEY_LOCAL_MACHINE, base)) {
        std::string id = u8(hw);
        std::transform(id.begin(), id.end(), id.begin(), ::toupper);
        if (id.rfind("VID_", 0) != 0 && id.rfind("VEN_", 0) != 0) continue;
        std::string key = id.substr(0, std::min<size_t>(17, id.size()));   // VID_xxxx&PID_yyyy / VEN_xxxx&DEV_yyyy
        Dev& d = groups[key];
        d.bus = u8(bus);
        d.id = key;
        for (auto& inst : regSubkeys(HKEY_LOCAL_MACHINE, base + L"\\" + hw)) {
            std::wstring k = base + L"\\" + hw + L"\\" + inst, s, svc;
            if (d.name.empty() && (regString(HKEY_LOCAL_MACHINE, k, L"FriendlyName", s) || regString(HKEY_LOCAL_MACHINE, k, L"DeviceDesc", s))) {
                std::string n = u8(s);
                size_t semi = n.rfind(';');
                d.name = semi == npos ? n : n.substr(semi + 1);
            }
            regString(HKEY_LOCAL_MACHINE, k, L"Service", svc);
            std::string sv = lower(u8(svc));
            if (sv == "mouhid") d.mouse = true;
            if (sv == "kbdhid") d.keyboard = true;
            std::wstring instId = std::wstring(bus) + L"\\" + hw + L"\\" + inst;
            DEVINST dn = 0;
            if (CM_Locate_DevNodeW(&dn, (DEVINSTID_W)instId.c_str(), CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS) {
                d.present = true;
                if (sv.empty()) d.noDriver = true;
            }
        }
    }
    std::vector<Dev> out;
    for (auto& [k, d] : groups) out.push_back(d);
    return out;
}

// Chips that let a PC (or a second PC) pose as a mouse / keyboard. Custom keyboards use some of them too.
const struct { const char* vid; const char* pid; const char* what; } kBoards[] = {
    { "VID_2341", nullptr, "Arduino" }, { "VID_2A03", nullptr, "Arduino" }, { "VID_1B4F", nullptr, "SparkFun board (Arduino Pro Micro)" },
    { "VID_16C0", nullptr, "Teensy / V-USB board" }, { "VID_239A", nullptr, "Adafruit board" }, { "VID_2E8A", nullptr, "Raspberry Pi Pico (RP2040)" },
    { "VID_303A", nullptr, "ESP32 board" }, { "VID_1A86", "PID_E129", "CH9329 serial-to-mouse/keyboard chip (KMBox-style)" },
    { "VID_1A86", "PID_7523", "CH340 USB-serial chip" }, { "VID_1A86", "PID_5523", "CH341 USB-serial chip" },
    { "VID_1A86", "PID_55D3", "CH343 USB-serial chip" },
};

void scanDevices() {
    C.setStatus("Checking PCI and USB devices", 0.62f);
    std::vector<DeviceRow> rows;
    auto add = [&](const Dev& d, const char* kind, V v, const std::string& note) {
        DeviceRow r;
        r.bus = d.bus; r.id = d.id; r.name = d.name; r.kind = kind; r.present = d.present; r.v = v; r.note = note;
        rows.push_back(std::move(r));
    };
    auto finding = [&](const Dev& d, V v, const std::string& title, const std::string& why, const std::string& verify) {
        auto f = mk("Devices", v, d.present ? 5 : 3, title, why);
        f.field("Device", d.name.empty() ? "(no name)" : d.name).field("ID", d.bus + "\\" + d.id)
            .field("Connected now", d.present ? "YES" : "no (seen before)");
        f.verify = verify;
        put(std::move(f));
    };
    const char* vDev = "Device Manager > View > Show hidden devices; find the device and open Properties > Details > Hardware Ids. "
                       "For one that is gone, Events tab / 'Last arrival date' shows when it was plugged in.";

    for (auto& d : enumBus(L"PCI")) {
        std::string ven = d.id.substr(4, 4);
        V v = V::None;
        std::string note;
        if (ven == "10EE") {
            bool pcileech = d.id.find("DEV_0666") != npos;
            v = pcileech || d.present ? V::Strong : V::Suspicious;
            note = pcileech ? "PCILeech's default ID: a DMA cheat card" : "Xilinx FPGA: what DMA cheat cards are built on";
            finding(d, v, std::string(d.present ? "DMA card in this PC: " : "A DMA card was in this PC: ") + note,
                    "A PCIe card with a Xilinx FPGA lets a second PC read and change the game's memory without anything running on "
                    "this one. Gaming PCs have no other reason to carry one. Most DMA cards hide behind a fake ID; this one didn't.", vDev);
        } else if (ven == "1204" || ven == "1172") {
            v = d.present ? V::Suspicious : V::Check;
            note = ven == "1204" ? "Lattice FPGA" : "Altera / Intel FPGA";
            finding(d, v, note + " PCIe device" + (d.present ? "" : " (seen before)"),
                    "An FPGA PCIe card can be a DMA cheat card. Some capture / developer cards use these chips, so ask what it is.", vDev);
        } else if (d.present && d.noDriver && ven != "8086" && ven != "1022" && ven != "1002" && ven != "10DE" && ven != "1414" && ven != "15AD" && ven != "80EE") {
            v = V::Check;
            note = "no driver";
            finding(d, v, "PCIe device with no driver: " + (d.name.empty() ? d.id : d.name),
                    "DMA cheat cards often pose as a network or sound card but have no working driver, since nothing on this PC talks to them. "
                    "An unconfigured card reader or controller looks the same, so check what it is.", vDev);
        }
        add(d, "PCI", v, note);
    }

    auto boardOf = [](const std::string& id) -> const char* {
        for (auto& b : kBoards)
            if (id.rfind(b.vid, 0) == 0 && (!b.pid || id.find(b.pid) != npos)) return b.what;
        return nullptr;
    };
    for (auto& d : enumBus(L"HID")) {
        if (!d.mouse && !d.keyboard) continue;
        const char* kind = d.mouse && d.keyboard ? "mouse + keyboard" : d.mouse ? "mouse" : "keyboard";
        const char* b = boardOf(d.id);
        bool wch = d.id.rfind("VID_1A86", 0) == 0;
        V v = V::None;
        std::string note;
        if (b || wch) {
            bool hard = b && !wch;
            v = d.present ? (hard || d.id.find("PID_E129") != npos ? V::Suspicious : V::Check) : V::Check;
            note = std::string(b ? b : "WCH chip") + " acting as a " + kind;
            finding(d, v, std::string("Programmable board acting as a ") + kind + (d.present ? "" : " (seen before)") + ": " + (b ? b : "WCH chip"),
                    "Microcontroller boards that pose as a mouse or keyboard are how hardware clickers, KMBox-style passthroughs and "
                    "Arduino aim / click devices work: the clicks come from the board, so nothing shows on the PC. Hobby keyboards and "
                    "macro pads use the same chips, so look at what is plugged in.", vDev);
        }
        add(d, kind, v, note);
    }
    for (auto& d : enumBus(L"USB")) {
        V v = V::None;
        std::string note;
        if (d.id == "VID_0403&PID_601E" || d.id == "VID_0403&PID_601F") {
            v = d.present ? V::Check : V::None;
            note = "FTDI FT60x: the USB 3 end of a DMA card";
            if (d.present) finding(d, v, "FTDI FT60x USB 3 bridge connected", "This chip is how a DMA card sends memory to the second PC. "
                                   "On the game PC it means this PC may be someone's second (cheat) PC; some capture hardware uses it too.", vDev);
        } else if (const char* b = boardOf(d.id)) {
            note = b;
            if (d.present) {
                v = V::Check;
                finding(d, v, std::string("Microcontroller board plugged in: ") + b,
                        "A serial microcontroller board on its own is harmless (3D printers, hobby projects), but it is also how "
                        "PC-controlled clickers and mouse passthroughs get their commands. Ask what it is.", vDev);
            }
        }
        add(d, "USB", v, note);
    }
    std::stable_sort(rows.begin(), rows.end(), [](auto& a, auto& b) {
        if (a.v != b.v) return a.v > b.v;
        return a.present > b.present;
    });
    C.devices = std::move(rows);
}

// ================================================================ mouse software macros

void scanMacros() {
    C.setStatus("Checking mouse software macros", 0.7f);
    std::wstring local = env(L"LOCALAPPDATA"), roaming = env(L"APPDATA");

    // Logitech G HUB / LGS: Lua scripts (settings.db holds G HUB's)
    std::vector<std::wstring> lua;
    auto collect = [&](const std::wstring& p, const WIN32_FIND_DATAW& fd) {
        std::string s = lower(u8(p));
        if (fd.nFileSizeLow > (32u << 20) || fd.nFileSizeHigh) return;
        if (iends(s, ".lua") || iends(s, "settings.db") || iends(s, "settings.json") || (s.find("logitech gaming software") != npos && iends(s, ".xml")))
            lua.push_back(p);
    };
    walk(local + L"\\LGHUB", 5, 5000, collect);
    walk(local + L"\\Logitech\\Logitech Gaming Software\\profiles", 2, 2000, collect);
    for (auto& p : lua) {
        std::string text, why;
        if (!readFile(p, text, 32u << 20)) continue;
        V v = luaVerdict(text, why);
        if (v == V::None) continue;
        auto f = mk("Macros", v, 4, std::string(v == V::Suspicious ? "Logitech mouse clicker script" : "Logitech mouse movement script"), why);
        f.path = u8(p);
        f.field("File", u8(p)).field("Modified", timeText(fileWriteTime(p)));
        f.verify = "Open G HUB (or LGS) > the game / desktop profile > Scripting (Lua) and read the script. Ask the player to show it running.";
        put(std::move(f));
    }

    // Corsair iCUE: macros set to repeat
    std::vector<std::string> repeats;
    for (auto* dir : { L"\\Corsair\\CUE5", L"\\Corsair\\CUE4", L"\\Corsair\\CUE" }) {
        walk(roaming + dir, 4, 5000, [&](const std::wstring& p, const WIN32_FIND_DATAW&) {
            std::string s = lower(u8(p));
            if (!iends(s, ".cueprofiledata") && !iends(s, ".cueprofile")) return;
            std::string text;
            if (!readFile(p, text, 16u << 20)) return;
            std::set<std::string> modes;
            for (size_t q = text.find("<repeatMode>"); q != npos; q = text.find("<repeatMode>", q + 1)) {
                size_t e = text.find('<', q + 12);
                if (e == npos || e - q > 60) continue;
                std::string m = text.substr(q + 12, e - q - 12);
                if (m != "NoRepeat") modes.insert(m);
            }
            if (!modes.empty()) repeats.push_back(u8(p) + "   (" + join(std::vector<std::string>(modes.begin(), modes.end()), ", ") + ")");
        });
    }
    if (!repeats.empty()) {
        auto f = mk("Macros", V::Check, 3, "Corsair iCUE macro set to repeat",
                    "An iCUE macro that repeats while a button is held, or toggles on, clicks by itself. Check which button it is on.");
        f.field("Profiles", join(repeats, "\n"));
        f.verify = "Open iCUE > the mouse > Key Assignments: look for a macro on a mouse button with 'Repeat' set.";
        put(std::move(f));
    }

    // Bloody (A4Tech): its mice have clicker modes built in
    for (auto* var : { L"ProgramFiles(x86)", L"ProgramFiles" }) {
        std::wstring pf = env(var);
        for (auto* b : { L"\\Bloody7", L"\\Bloody6", L"\\Bloody5" }) {
            if (pf.empty() || !dirExists(pf + b)) continue;
            auto f = mk("Macros", V::Check, 3, "Bloody mouse software installed",
                        "A4Tech Bloody mice have clicker / burst modes (\"Ultra Core\") built in, and its macros run in the mouse. "
                        "Ask to see the software and which mode is on.");
            f.path = u8(pf + b);
            f.field("Folder", u8(pf + b));
            f.verify = "Open the Bloody software and look at the Core mode and the macro list for the left button.";
            put(std::move(f));
        }
    }
}

} // namespace

// Checks the parsers and rules on known samples. Run with --selftest; exit code 0 = all passed,
// otherwise bit N is set for the Nth failed check (it's a window app, so no console to print to).
int pcSelfTest() {
    int bad = 0, n = 0;
    auto expect = [&](bool ok, const char*) { if (!ok) bad |= 1 << n; n++; };
    std::string why;
    expect(ahkVerdict("~LButton::\nLoop {\n if !GetKeyState(\"LButton\",\"P\")\n break\n Click\n Sleep 60\n}", why) == V::Suspicious, "ahk clicker");
    expect(ahkVerdict("^j::Send, my email address", why) == V::None, "ahk hotkey");
    expect(luaVerdict("function OnEvent(e,a) repeat PressAndReleaseMouseButton(1) Sleep(40) until not IsMouseButtonPressed(1) end", why) == V::Suspicious, "lua clicker");
    expect(luaVerdict("function OnEvent(event, arg) OutputLogMessage(\"event = %s\", event) end", why) == V::None, "lua default");
    expect(bypassVerdict("sc stop pcasvc\r\nfsutil usn deletejournal /d c:", why) == V::Suspicious, "bypass bat");
    expect(bypassVerdict("sc config diagtrack start= disabled", why) == V::None, "debloat bat");
    expect(nameKind("Vape Lite", "") == Name::Client && nameKind("OP AutoClicker", "") == Name::Tool, "names");
    expect(nameKind("Cookie Clicker", "c:\\games\\cookie clicker\\cookie clicker.exe") == Name::None && nameKind("discord", "") == Name::None, "not names");
    Collector col;
    std::string a = "x \"C:\\Users\\p\\Downloads\\clicker.exe\" --y c.jar";
    col.take(a.data(), a.size(), sPca, false);
    std::string b = "!!vape.exe!2023/04/05:13:21:45!0!";
    col.take(b.data(), b.size(), sDps, false);
    std::string d = "api.vape.gg notvape.gg";
    col.take(d.data(), d.size(), 0, true);
    expect(col.paths.size() == 1 && col.paths.count("c:\\users\\p\\downloads\\clicker.exe"), "path");
    expect(col.dps.count("vape.exe") && col.dps["vape.exe"].built == "2023/04/05:13:21:45", "dps");
    expect(col.domains.size() == 1 && col.domains.count("vape.gg"), "domain");
    Content c = readContent(std::string("Auto Clicker\0SendInput\0", 23));
    expect(contentKind(c, why) == Kind::Confirmed, "content clicker");
    expect(readContent("virustotal detected suspicious killaura aimassist").detector, "detector");
    return bad;
}

void scanPc() {
    C.execRows.clear();
    C.devices.clear();
    native::enableDebugPrivilege();

    Collector col;
    scanServices(col);
    if (C.cancel) return;

    C.setStatus("Looking at running programs", 0.52f);
    std::map<std::string, Case> cases;
    for (auto& [k, h] : col.paths) {
        auto& c = cases[k];
        if (c.path.empty()) c.path = h.path;
        c.src |= h.src;
    }
    scanProcesses(cases);
    C.setStatus("Looking for recent jars", 0.56f);
    recentJars(cases);
    if (C.cancel) return;

    // DPS gives names only: attach them to a known path with that name, keep the rest name-only
    std::map<std::string, Case*> caseByName;
    for (auto& [k, c] : cases) caseByName[lower(fileName(c.path))] = &c;
    for (auto& [n, d] : col.dps) {
        if (auto it = caseByName.find(n); it != caseByName.end()) {
            it->second->src |= sDps;
            it->second->built = d.built;
        } else {
            auto& c = cases["dps:" + n];
            c.path = d.name;
            c.src = sDps;
            c.built = d.built;
            c.nameOnly = true;
        }
    }

    scanDevices();
    scanMacros();
    if (C.cancel) return;

    Budget budget;
    std::vector<std::string> gone;
    size_t i = 0;
    for (auto& [k, c] : cases) {
        if (C.cancel) return;
        if ((i++ & 31) == 0) C.setStatus(fmt("Checking %zu programs and files", cases.size()), 0.75f + 0.24f * i / cases.size());
        evaluate(c, budget, gone);
    }
    if (!gone.empty()) {
        auto f = mk("Programs", V::Check, 3, fmt("%zu program%s ran this session from Downloads / Desktop / USB and %s gone now", gone.size(),
                                                    gone.size() == 1 ? "" : "s", gone.size() == 1 ? "is" : "are"),
                    "Windows recorded these running, and the files are not there anymore (or the USB drive they ran from is unplugged). "
                    "Installers do this too; a deleted program from a USB stick right before an SS is what to ask about.");
        if (gone.size() > 25) gone.resize(25);
        f.field("Files", join(gone, "\n"));
        f.verify = "Search the names in the Recycle Bin and with Everything / Journal Trace to see when they were deleted.";
        put(std::move(f));
    }
    if (!budget.ok()) {
        put(mk("Programs", V::None, 2, "File content check stopped early",
               fmt("%d files were opened before the time / file limit; the rest were checked by name only.", budget.files)));
    }
    std::stable_sort(C.execRows.begin(), C.execRows.end(), [](auto& a, auto& b) {
        if (a.v != b.v) return a.v > b.v;
        return (a.disk != "yes") > (b.disk != "yes");
    });
}

} // namespace ss
