// How the game was started: command line, Java's own record of its options (hsperfdata), the game's
// environment block, Java agents, and agents / debuggers attached later.
#include "scan.h"
#include "common/jar.h"
#include "common/signature.h"

#include <shellapi.h>

namespace ss {

namespace {

typedef LONG(NTAPI* NtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);

struct ProcParams {
    std::map<std::string, std::string> env;   // upper-case name -> value
    std::string cwd;
    bool ok = false;
};

// Reads the game's environment block and current folder straight from its memory (PEB -> process parameters).
ProcParams readParams() {
    ProcParams p;
    static auto q = (NtQIP)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    struct { LONG exit; PVOID peb; ULONG_PTR aff; LONG pri; ULONG_PTR pid, parent; } pbi{};
    if (!q || q(C.h, 0, &pbi, sizeof(pbi), nullptr) < 0 || !pbi.peb) return p;
    uint64_t params = 0;
    if (native::readMemory(C.h, (uint64_t)pbi.peb + 0x20, &params, 8) != 8 || !params) return p;
    uint8_t pp[0x400]{};
    if (!native::readMemory(C.h, params, pp, sizeof(pp))) return p;
    uint64_t envPtr, envSize, cwdBuf;
    uint16_t cwdLen;
    memcpy(&cwdLen, pp + 0x38, 2);
    memcpy(&cwdBuf, pp + 0x40, 8);
    memcpy(&envPtr, pp + 0x80, 8);
    memcpy(&envSize, pp + 0x3F0, 8);
    if (cwdBuf && cwdLen && cwdLen < 0x8000) {
        std::wstring w(cwdLen / 2, L'\0');
        if (native::readMemory(C.h, cwdBuf, w.data(), cwdLen)) p.cwd = u8(w);
    }
    if (!envPtr) return p;
    if (!envSize || envSize > (1u << 20)) envSize = 64 * 1024;
    std::wstring e(envSize / 2, L'\0');
    size_t got = native::readMemory(C.h, envPtr, e.data(), envSize & ~1ull);
    if (!got) return p;
    for (size_t i = 0; i < e.size() && e[i];) {
        size_t z = e.find(L'\0', i);
        if (z == std::wstring::npos) break;
        std::string kv = u8(e.substr(i, z - i));
        size_t eq = kv.find('=', 1);
        if (eq != std::string::npos) {
            std::string k = kv.substr(0, eq);
            for (auto& c : k) c = (char)toupper((unsigned char)c);
            p.env[k] = kv.substr(eq + 1);
        }
        i = z + 1;
    }
    p.ok = !p.env.empty();
    return p;
}

std::vector<std::string> splitArgs(const std::string& s) {
    std::vector<std::string> out;
    if (trim(s).empty()) return out;
    int n = 0;
    wchar_t** a = CommandLineToArgvW(wide(s).c_str(), &n);
    if (!a) return out;
    for (int i = 0; i < n; i++) out.push_back(u8(a[i]));
    LocalFree(a);
    return out;
}

// ---------------------------------------------------------------- hsperfdata

using Perf = std::map<std::string, std::string>;

bool parsePerf(const std::string& d, Perf& out) {
    if (d.size() < 32 || (uint8_t)d[0] != 0xCA || (uint8_t)d[1] != 0xFE || (uint8_t)d[2] != 0xC0 || (uint8_t)d[3] != 0xC0) return false;
    if (d[4] != 1) return false;   // little-endian only (always on Windows)
    auto i32 = [&](size_t o) { int32_t v = 0; if (o + 4 <= d.size()) memcpy(&v, d.data() + o, 4); return v; };
    auto i64 = [&](size_t o) { int64_t v = 0; if (o + 8 <= d.size()) memcpy(&v, d.data() + o, 8); return v; };
    auto cstr = [&](size_t o, size_t max) {
        std::string s;
        for (size_t k = o; k < d.size() && k < o + max && d[k]; k++) s += d[k];
        return s;
    };
    size_t off = (size_t)i32(24);
    int num = i32(28);
    for (int i = 0; i < num && i < 100000; i++) {
        if (!off || off + 20 > d.size()) break;
        int elen = i32(off), nameOff = i32(off + 4), vlen = i32(off + 8), dataOff = i32(off + 16);
        char type = d[off + 12];
        if (elen <= 0) break;
        std::string name = cstr(off + nameOff, 256);
        if (!name.empty()) {
            if (type == 'B' && vlen > 0) out[name] = cstr(off + dataOff, vlen);
            else if (type == 'J' && vlen == 0) out[name] = std::to_string(i64(off + dataOff));
        }
        off += elen;
    }
    return !out.empty();
}

bool readPerf(const ProcParams& pp, Perf& perf, std::string& source) {
    std::vector<std::wstring> users, dirs;
    auto add = [](std::vector<std::wstring>& v, const std::wstring& s) { if (!s.empty() && std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s); };
    if (pp.env.count("USERNAME")) add(users, wide(pp.env.at("USERNAME")));
    add(users, env(L"USERNAME"));
    for (auto k : { "TEMP", "TMP" }) if (pp.env.count(k)) add(dirs, wide(pp.env.at(k)));
    add(dirs, env(L"TEMP"));
    add(dirs, windowsDir() + L"\\Temp");
    std::wstring pid = std::to_wstring(C.t.pid);
    for (auto& d : dirs)
        for (auto& u : users) {
            std::wstring f = d + L"\\hsperfdata_" + u + L"\\" + pid;
            std::string data;
            if (fileExists(f) && readFile(f, data, 4 << 20) && parsePerf(data, perf)) { source = u8(f); return true; }
        }
    // The file can be locked; the same bytes are in a named shared memory section.
    for (auto& u : users) {
        std::wstring name = L"hsperfdata_" + u + L"_" + pid;
        HANDLE m = OpenFileMappingW(FILE_MAP_READ, FALSE, name.c_str());
        if (!m) continue;
        void* v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
        if (v) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(v, &mbi, sizeof(mbi))) {
                std::string data((const char*)v, std::min<size_t>(mbi.RegionSize, 4 << 20));
                if (parsePerf(data, perf)) source = "shared memory " + u8(name);
            }
            UnmapViewOfFile(v);
        }
        CloseHandle(m);
        if (!source.empty()) return true;
    }
    return false;
}

std::string norm(std::string p) {
    p = trim(p);
    if (p.size() >= 2 && p.front() == '"' && p.back() == '"') p = p.substr(1, p.size() - 2);
    std::replace(p.begin(), p.end(), '/', '\\');
    return lower(p);
}

// "-javaagent:C:\x\agent.jar=options" -> "C:\x\agent.jar"
std::string specPath(const std::string& spec, const char* ext) {
    std::string s = spec;
    size_t e = lower(s).find(std::string(".") + ext);
    if (e != std::string::npos) s = s.substr(0, e + strlen(ext) + 1);
    else if (size_t eq = s.find('='); eq != std::string::npos) s = s.substr(0, eq);
    if (s.size() >= 2 && s.front() == '"') s = s.substr(1);
    if (!s.empty() && s.back() == '"') s.pop_back();
    return s;
}

bool rooted(const std::string& p) { return p.size() > 2 && (p[1] == ':' || (p[0] == '\\' && p[1] == '\\')); }

std::string resolve(const std::string& p, const std::vector<std::string>& bases) {
    if (rooted(p)) return p;
    for (auto& b : bases) {
        if (b.empty()) continue;
        std::string full = b + (b.back() == '\\' ? "" : "\\") + p;
        if (fileExists(wide(full)) || dirExists(wide(full))) return full;
    }
    return "";
}

// Adds what is inside the jar. Returns true if it has cheat module names or hidden programs in it.
bool addJarFacts(Finding& f, const std::string& path) {
    if (path.empty() || !fileExists(wide(path))) return false;
    JarInfo j = analyzeJar(wide(path), 4000);
    if (!j.ok) return false;
    for (auto k : { "Premain-Class", "Agent-Class", "Launcher-Agent-Class", "Main-Class" })
        if (j.manifest.count(k)) f.field(k, j.manifest.at(k));
    f.field("Classes inside", std::to_string(j.classes));
    if (!j.cheatWords.empty()) f.field("Cheat words inside", join(std::vector<std::string>(j.cheatWords.begin(), j.cheatWords.begin() + std::min<size_t>(8, j.cheatWords.size())), "\n"));
    std::vector<std::string> refs;
    for (auto& [k, v] : j.refs) refs.push_back(k);
    if (!refs.empty()) f.field("Uses", join(refs, ", "));
    if (!j.hiddenPe.empty()) f.field("Programs hidden inside", join(j.hiddenPe, "\n"));
    return !j.cheatWords.empty() || !j.hiddenPe.empty();
}

const Rx kLauncherApp(R"(\\modrinthapp\\meta\\|\\\.lunarclient\\|\\lunar client\\|\\badlion client\\|\\\.badlion|\\\.?feather[^\\]*\\|\\labymod|\\salwyrr)");
const char* kVerifyCmd = "System Informer > javaw.exe > General tab shows the command line. Or in PowerShell:\n"
                         "Get-CimInstance Win32_Process -Filter \"ProcessId=PID\" | Select-Object -ExpandProperty CommandLine";

} // namespace

void scanLaunch() {
    C.setStatus("Checking how the game was started", 0.70f);
    std::string verifyCmd = replaceAll(kVerifyCmd, "PID", std::to_string(C.t.pid));
    ProcParams pp = readParams();
    std::vector<std::string> tokens = splitArgs(C.t.cmd);

    // Java 9+ @argfiles
    std::vector<std::string> args;
    std::vector<std::string> argFiles;
    for (size_t i = 0; i < tokens.size(); i++) {
        if (i > 0 && tokens[i].size() > 1 && tokens[i][0] == '@') {
            std::string af = tokens[i].substr(1);
            if (!rooted(af) && !pp.cwd.empty()) af = pp.cwd + "\\" + af;
            std::string text;
            if (readFile(wide(af), text, 4 << 20)) {
                argFiles.push_back(af);
                for (auto& x : splitArgs(replaceAll(replaceAll(text, "\r", " "), "\n", " "))) args.push_back(x);
                continue;
            }
        }
        args.push_back(tokens[i]);
    }

    std::vector<std::string> agents, agentPaths, agentLibs, bootCp, classPath;
    bool allowSelf = false, dynAgents = false, noAttach = false, noVerify = false;
    static const std::set<std::string> valueOpts = { "-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path",
                                                     "--add-modules", "--add-opens", "--add-exports", "--add-reads", "--patch-module",
                                                     "--limit-modules", "--enable-native-access", "--source" };
    for (size_t i = 1; i < args.size(); i++) {
        const std::string& t = args[i];
        std::string tl = lower(t);
        if (valueOpts.count(tl)) {
            if ((tl == "-cp" || tl == "-classpath" || tl == "--class-path") && i + 1 < args.size())
                for (auto& x : split(args[i + 1], ';')) classPath.push_back(x);
            i++;
            continue;
        }
        if (tl == "-jar") { if (i + 1 < args.size()) classPath.push_back(args[i + 1]); break; }
        if (tl == "-m" || tl == "--module" || t.empty() || t[0] != '-') break;   // main class reached
        if (istarts(t, "-javaagent:")) agents.push_back(specPath(t.substr(11), "jar"));
        else if (istarts(t, "-agentpath:")) agentPaths.push_back(specPath(t.substr(11), "dll"));
        else if (istarts(t, "-agentlib:")) agentLibs.push_back(t.substr(10, t.find('=') == std::string::npos ? std::string::npos : t.find('=') - 10));
        else if (istarts(t, "-Xbootclasspath/a:") || istarts(t, "-Xbootclasspath/p:")) for (auto& x : split(t.substr(18), ';')) bootCp.push_back(x);
        else if (istarts(t, "-Djava.class.path=")) for (auto& x : split(t.substr(18), ';')) classPath.push_back(x);
        else if (tl == "-djdk.attach.allowattachself=true") allowSelf = true;
        else if (tl == "-xx:+enabledynamicagentloading") dynAgents = true;
        else if (tl == "-xx:+disableattachmechanism") noAttach = true;
        else if (tl == "-noverify" || tl == "-xverify:none") noVerify = true;
    }

    // ---- Java's own record of how it was started
    Perf perf;
    std::string perfSource;
    if (readPerf(pp, perf, perfSource) && perf.count("sun.rt.createVmBeginTime") && C.t.started) {
        // stale files from a crashed game can reuse the PID: make sure it is this one
        int64_t ms = _atoi64(perf["sun.rt.createVmBeginTime"].c_str());
        Time vm = ms * 10000 + 116444736000000000LL;
        if (std::llabs(vm - C.t.started) > 3 * kMinute) perf.clear(), perfSource.clear();
    }
    for (auto& [k, v] : perf) v = hideSecrets(v);   // sun.rt.javaCommand repeats the game args, token included
    std::string vmArgs = perf.count("java.rt.vmArgs") ? perf["java.rt.vmArgs"] : "";

    // ---- the game's environment (what this process really got, not only what the registry says)
    std::vector<std::tuple<std::string, std::string, std::string>> envHits;   // name, value, where
    for (auto n : { "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS" }) {
        std::wstring regUser, regMachine;
        regString(HKEY_CURRENT_USER, L"Environment", wide(n), regUser);
        regString(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", wide(n), regMachine);
        std::string live = pp.env.count(n) ? pp.env.at(n) : "";
        if (!live.empty())
            envHits.emplace_back(n, live, regUser.empty() && regMachine.empty() ? "only in the game's own environment (set by whatever started it)"
                                                                                  : "Windows environment variable");
        else if (!regUser.empty() || !regMachine.empty())
            envHits.emplace_back(n, u8(regUser.empty() ? regMachine : regUser), "Windows environment variable (not in this game's environment)");
    }
    bool envAgent = false;
    static Rx agentOpt(R"(-javaagent:|-agentpath:|-agentlib:|-Xbootclasspath)");
    for (auto& [n, v, where] : envHits) {
        bool inGame = where.rfind("only", 0) == 0 || where == "Windows environment variable";
        if (agentOpt.match(v)) {
            envAgent = envAgent || inGame;
            Finding f = mk("Launch", inGame ? V::Suspicious : V::Check, 4, "Java agent forced through the " + n + " variable",
                           "The " + n + " variable adds options to every Java program that sees it, including Minecraft. This one loads an "
                           "agent or extra core code without it showing in the launcher or the game's command line. Normal setups don't "
                           "have this." + std::string(where.rfind("only", 0) == 0 ? " It is not set in Windows, only in the game's own environment, so the program that started the game added it on purpose." : ""));
            f.field("Variable", n);
            f.field("Value", v);
            f.field("Where", where);
            f.verify = "Run in cmd: echo %" + n + "%   and check System Informer > javaw.exe > Environment tab.";
            put(std::move(f));
        } else {
            Finding f = mk("Launch", V::None, 2, "Java options set through " + n,
                           "This variable adds options to every Java program. It doesn't load an agent, so it isn't suspicious by itself.");
            f.field("Value", v);
            f.field("Where", where);
            put(std::move(f));
        }
    }

    std::vector<std::string> bases = { C.gameDir, pp.cwd, u8(C.t.image.substr(0, C.t.image.find_last_of(L'\\'))), u8(env(L"APPDATA")) };

    // ---- agents in Java's record that the command line doesn't show
    std::set<std::string> cmdAgents;
    for (auto& a : agents) cmdAgents.insert(norm(a)), cmdAgents.insert(lower(fileName(norm(a))));
    if (!vmArgs.empty()) {
        std::regex re(R"(-javaagent:(.+?\.jar)(?=[=\s]|$))", std::regex::icase);
        for (auto it = std::sregex_iterator(vmArgs.begin(), vmArgs.end(), re); it != std::sregex_iterator(); ++it) {
            std::string a = (*it)[1].str();
            if (cmdAgents.count(norm(a)) || cmdAgents.count(lower(fileName(norm(a))))) continue;
            agents.push_back(a);
            cmdAgents.insert(norm(a));
            bool viaEnv = false;
            for (auto& [n, v, w] : envHits) if (icontains(v, fileName(a))) viaEnv = true;
            if (viaEnv) continue;   // already reported with the variable
            V v = kLauncherApp.match(norm(a)) ? V::Check : V::Suspicious;
            Finding f = mk("Launch", v, 4, "Java agent hidden from the command line: " + fileName(a),
                           "Java's own record of how it was started (hsperfdata) lists this agent, but the command line Windows shows for the "
                           "game doesn't. Either the command line was changed after start to hide it, or it came in some other hidden way.");
            f.field("Agent", a);
            f.field("Java's record", perfSource);
            addJarFacts(f, resolve(a, bases));
            f.verify = "Compare: jcmd " + std::to_string(C.t.pid) + " VM.command_line (from a JDK) shows Java's own view; " + verifyCmd;
            put(std::move(f));
        }
        std::regex ap(R"(-agentpath:(.+?\.dll)(?=[=\s]|$))", std::regex::icase), al(R"(-agentlib:([^=\s]+))", std::regex::icase);
        for (auto it = std::sregex_iterator(vmArgs.begin(), vmArgs.end(), ap); it != std::sregex_iterator(); ++it) {
            std::string a = (*it)[1].str();
            if (std::none_of(agentPaths.begin(), agentPaths.end(), [&](auto& x) { return norm(x) == norm(a); })) agentPaths.push_back(a);
        }
        for (auto it = std::sregex_iterator(vmArgs.begin(), vmArgs.end(), al); it != std::sregex_iterator(); ++it)
            if (std::find(agentLibs.begin(), agentLibs.end(), (*it)[1].str()) == agentLibs.end()) agentLibs.push_back((*it)[1].str());
    }

    // ---- the command line Windows shows vs what Java recorded (in-game code can rewrite the visible one)
    if (perf.count("sun.rt.javaCommand")) {
        auto jc = splitArgs(perf["sun.rt.javaCommand"]);
        if (!jc.empty() && !icontains(C.t.cmd, jc[0]) && argFiles.empty()) {
            Finding f = mk("Launch", V::Suspicious, 4, "The game's command line was changed after it started",
                           "Java recorded that it started '" + jc[0] + "', but the command line Windows shows now doesn't contain it. The "
                           "visible command line sits in the game's own memory and can be overwritten, which hides agents and options from "
                           "SS tools. Launchers don't do this.");
            f.field("Java recorded", shorten(perf["sun.rt.javaCommand"], 400));
            f.field("Windows shows", shorten(C.t.cmd, 400));
            f.verify = verifyCmd;
            put(std::move(f));
        }
    }

    // ---- each -javaagent
    std::set<std::string> done;
    for (auto& a : agents) {
        if (!done.insert(norm(a)).second) continue;
        std::string res = resolve(a, bases), file = fileName(norm(a));
        std::string shown = res.empty() ? a : res;
        Finding f;
        if (istarts(file, "authlib-injector")) {
            f = mk("Launch", V::None, 2, "Started with authlib-injector",
                   "authlib-injector is used to log in through offline / third-party account servers (like Ely.by). Not a cheat, but the "
                   "account is not a normal Microsoft login.");
        } else if (!res.empty() && !fileExists(wide(res))) {
            f = mk("Launch", V::Strong, 5, "Java agent file was deleted after the game started: " + file,
                   "The game was started with this Java agent (a .jar that can change any game code), but the file is gone. An agent is "
                   "only needed at start, so deleting it afterwards only makes sense to hide what it was.");
        } else if (kLauncherApp.match(norm(a)) || kLauncherApp.match(norm(res))) {
            // in a launcher folder AND its entry class is the launcher's own package: that's the launcher
            static Rx launcherMain(R"(^(com\.modrinth\.theseus|com\.moonsworth|net\.labymod)\.)");
            JarInfo j = res.empty() ? JarInfo{} : analyzeJar(wide(res), 4000);
            std::string pm = j.manifest.count("Premain-Class") ? j.manifest.at("Premain-Class") : "";
            bool sure = j.ok && launcherMain.match(pm) && j.cheatWords.empty() && j.hiddenPe.empty();
            f = mk("Launch", sure ? V::None : V::Check, 2, "Started with a launcher agent: " + file,
                   "-javaagent makes Java run a .jar before Minecraft starts, and it can change game code. Modrinth App, Lunar, Badlion, "
                   "Feather and LabyMod start the game with their own agent from their own folder. " +
                       std::string(sure ? "This one is in the launcher's folder and its Premain-Class is the launcher's own code."
                                        : "This one is in a launcher folder, so it is probably the launcher. Check the name and Premain-Class match the launcher."));
        } else {
            f = mk("Launch", V::Suspicious, 4, "Game was started with a Java agent: " + file,
                   "-javaagent makes Java run this .jar before Minecraft starts, and it can change any game code while the game runs. "
                   "Normal Minecraft doesn't need one, and it is a common way to load a cheat client. Open the jar in Recaf / Luyten "
                   "and read the Premain-Class.");
        }
        f.path = shown;
        f.field("Agent", a);
        if (!res.empty() && res != a) f.field("Found at", res);
        addJarFacts(f, res);
        if (!res.empty()) fileFacts(f, res);
        f.verify = verifyCmd;
        put(std::move(f));
    }
    for (auto& a : agentPaths) {
        if (!done.insert(norm(a)).second) continue;
        Finding f = mk("Launch", V::Suspicious, 4, "Game was started with a native agent DLL: " + fileName(a),
                       "-agentpath loads a DLL into Java at start-up that can read and change all game code (JVMTI). Launchers and mods "
                       "don't use this; only developer profilers do.");
        f.path = a;
        f.field("Agent DLL", a);
        fileFacts(f, a);
        f.verify = verifyCmd;
        put(std::move(f));
    }
    for (auto& l : agentLibs) {
        if (iequals(l, "hprof")) continue;
        bool jdwp = iequals(l, "jdwp");
        Finding f = mk("Launch", jdwp ? V::Check : V::Suspicious, jdwp ? 3 : 4,
                       jdwp ? "Game is running in debug mode (JDWP)" : "Game was started with a Java agent library: " + l,
                       jdwp ? "Debug mode lets another program pause the game and change values and code while it runs. Mod developers use "
                              "it for testing; players don't need it. Ask why it is on."
                            : "-agentlib loads a native agent into Java at start-up that can read and change game code. Normal launchers don't use this.");
        f.field("Option", "-agentlib:" + l);
        f.verify = verifyCmd;
        put(std::move(f));
    }
    if (!bootCp.empty()) {
        Finding f = mk("Launch", V::Suspicious, 4, "Extra code added in front of Java itself (-Xbootclasspath)",
                       "-Xbootclasspath puts extra classes in front of Java's own core classes, so they load before anything else and can "
                       "replace Java code. Launchers don't normally use this.");
        for (size_t i = 0; i < bootCp.size(); i++) f.field(fmt("Entry %zu", i + 1), bootCp[i]);
        f.verify = verifyCmd;
        put(std::move(f));
    }
    std::set<std::string> cpDone;
    for (auto& cp : classPath) {
        if (cp.empty() || !cpDone.insert(norm(cp)).second) continue;
        Place k = placeOf(cp, C.javaHome);
        if (k != Place::Downloads && k != Place::Desktop && k != Place::RecycleBin && k != Place::Temp && k != Place::Removable) continue;
        bool temp = k == Place::Temp;
        Finding f = mk("Launch", temp ? V::Check : V::Suspicious, temp ? 2 : 4,
                       "Game loads code from the " + std::string(placeText(k)) + ": " + fileName(cp),
                       temp ? "The game's class path includes a file in Temp. A few launchers unpack files there, so this can be normal; check the name."
                            : "The game's class path (the places Java loads code from) includes a file in the " + std::string(placeText(k)) +
                                  ". Launchers keep their files in their own folders.");
        f.path = cp;
        f.field("Entry", cp);
        if (addJarFacts(f, cp) && temp) {
            f.sev = Sev::Suspicious, f.score = 4;
            f.note("The jar has cheat module names inside, so it is not just a launcher file.");
        }
        put(std::move(f));
    }
    auto flag = [&](bool on, V v, int score, const char* title, const char* why, const char* opt) {
        if (!on) return;
        Finding f = mk("Launch", v, score, title, why);
        f.field("Option", opt);
        f.verify = verifyCmd;
        put(std::move(f));
    };
    flag(allowSelf, V::Check, 2, "Game is allowed to attach agents to itself",
         "-Djdk.attach.allowAttachSelf=true lets code inside the game load a Java agent into it while it runs. A few mods need it; most setups don't.",
         "-Djdk.attach.allowAttachSelf=true");
    flag(dynAgents, V::Check, 2, "Loading agents at runtime is switched on",
         "-XX:+EnableDynamicAgentLoading lets agents attach while the game runs, without Java's warning. Some launchers add it; it matters if other findings point to an agent.",
         "-XX:+EnableDynamicAgentLoading");
    flag(noVerify, V::None, 2, "Java bytecode checking is off (-noverify)", "Old launchers and OptiFine setups use this for speed. Not evidence of anything.", "-noverify / -Xverify:none");
    flag(noAttach, V::None, 2, "Attach API is disabled for this game",
         "The launcher used -XX:+DisableAttachMechanism, so no program can attach an agent later. Some launchers do this as protection.",
         "-XX:+DisableAttachMechanism");

    // ---- agents / debuggers that arrived after start
    auto loaded = [&](const wchar_t* n) -> std::string {
        for (auto& m : C.mods) if (!_wcsicmp(m.name.c_str(), n)) return u8(m.path);
        return "";
    };
    std::string instrument = loaded(L"instrument.dll"), jdwpDll = loaded(L"jdwp.dll"), attachDll = loaded(L"attach.dll");
    bool agentAtStart = !agents.empty() || envAgent;
    // for the class check: what the game was allowed to load
    C.agentAtStart = agentAtStart || !agentPaths.empty() || !agentLibs.empty();
    C.lateAgent = !instrument.empty() && !agentAtStart;
    C.bootAppend = !bootCp.empty();
    for (auto& a : agents) { std::string r = resolve(norm(a), bases); C.agentJars.push_back(r.empty() ? norm(a) : r); }
    for (auto& cp : classPath)
        for (auto& x : split(cp, ';')) { std::string r = resolve(norm(x), bases); if (!trim(x).empty()) C.classPath.push_back(r.empty() ? norm(x) : r); }
    // Java on Windows starts its Attach Listener with the game; one created later means a program connected afterwards.
    Time attachAt = 0;
    for (auto& t : C.threads) if (t.name == "Attach Listener") attachAt = t.created;
    bool lateAttach = attachAt && C.t.started && attachAt > C.t.started + 2 * kMinute;
    if (!instrument.empty() && !agentAtStart) {
        Finding f = mk("Agents", V::Suspicious, 4, "Java agent was attached while the game was running",
                       "Java's agent system (instrument.dll) is loaded, but the game wasn't started with any Java agent. So something attached "
                       "an agent after start through Java's Attach API. That is exactly how many injected clients load (they inject a .jar "
                       "into the running game).");
        f.field("instrument.dll", instrument);
        f.field("Agents at start", "none (command line" + std::string(perfSource.empty() ? "" : " and Java's own record") + " checked)");
        if (lateAttach) f.field("Attach Listener started", timeText(attachAt) + " (the game started " + timeText(C.t.started) + ")");
        f.verify = "System Informer > javaw.exe > Modules tab: instrument.dll is listed. Threads tab: look for a thread named 'Attach Listener'.";
        if (lateAttach) f.time = attachAt;
        put(std::move(f));
    } else if (lateAttach) {
        Finding f = mk("Agents", V::Check, 3, "A program connected to Java's Attach API at " + clockText(attachAt),
                       "Java's 'Attach Listener' thread was created " + ageText(attachAt) + ", long after the game started, so a program "
                       "connected to the game through the Attach API then. jcmd, VisualVM and some SS tools do this, and so do agent "
                       "injectors. If you ran one of those at that time, ignore it; otherwise ask what connected.");
        f.field("Attach Listener started", timeText(attachAt));
        f.field("Game started", timeText(C.t.started));
        f.time = attachAt;
        f.verify = "System Informer > javaw.exe > Threads tab: find 'Attach Listener' and look at its Created time.";
        put(std::move(f));
    }
    bool javaNames = std::any_of(C.threads.begin(), C.threads.end(), [](auto& t) { return t.name == "Reference Handler" || t.name == "Signal Dispatcher"; });
    if (!attachAt && javaNames && !noAttach) {
        Finding f = mk("Agents", V::Check, 3, "Java's Attach Listener thread is missing",
                       "On Windows, Java starts a thread called 'Attach Listener' together with the game and it runs until the game closes. "
                       "Here it is gone, and the game wasn't started with the option that turns it off. Killing it blocks SS tools that "
                       "connect to Java to list loaded classes, so some injected clients do it.");
        f.verify = "System Informer > javaw.exe > Threads tab: sort by Name. 'Reference Handler' and 'Signal Dispatcher' are there, 'Attach Listener' is not.";
        put(std::move(f));
    }
    if (!jdwpDll.empty() && std::none_of(agentLibs.begin(), agentLibs.end(), [](auto& l) { return iequals(l, "jdwp"); })) {
        Finding f = mk("Agents", V::Suspicious, 4, "Java debugger was loaded while the game was running",
                       "The Java debugger (jdwp.dll) is loaded, but the game wasn't started in debug mode, so a debugger was attached later. A "
                       "debugger can pause the game and change values and code at any time.");
        f.field("jdwp.dll", jdwpDll);
        put(std::move(f));
    }
    if (!attachDll.empty()) {
        Finding f = mk("Agents", V::Check, 2, "The game used the Attach API itself",
                       "attach.dll is loaded inside the game, so code in the game used Java's Attach API, usually to load an agent into itself. "
                       "Some mods do this; check it together with the other agent findings.");
        f.field("attach.dll", attachDll);
        put(std::move(f));
    }

    // ---- the Java process itself
    std::string image = u8(C.t.image);
    Place ik = placeOf(image, C.javaHome);
    if (riskyPlace(ik)) {
        Finding f = mk("Launch", V::Check, 2, "The game's Java runs from the " + std::string(placeText(ik)),
                       "Launchers keep Java in their own folder or Program Files. Running it from here is unusual but not proof of anything; "
                       "portable launchers sometimes do it.");
        f.path = image;
        f.field("Java", image);
        put(std::move(f));
    }
    std::string exe = lower(fileName(image));
    if (exe != "java.exe" && exe != "javaw.exe") {
        Finding f = mk("Launch", V::Check, 2, "Java is running under a different name: " + fileName(image),
                       "This process runs Java (jvm.dll is loaded) but isn't called java.exe or javaw.exe. Some launchers do this (Lunar's "
                       "own runtime, Badlion). It also hides the game from tools that only look for javaw.exe.");
        f.path = image;
        put(std::move(f));
    }
    if (C.t.wow64) put(mk("Launch", V::None, 2, "This is 32-bit Java", "The game runs on old 32-bit Java. Stack and hook checks are skipped on 32-bit Java."));
    if (perfSource.empty())
        put(mk("Launch", V::None, 2, "Java's own launch record could not be read",
               "Java normally keeps a small file (hsperfdata) with its real start options; it wasn't available (some launchers turn it off "
               "with -XX:-UsePerfData). The command line was still checked."));

    Finding info = mk("Launch", V::None, 1, "Game process: " + C.t.label + (C.t.version.empty() ? "" : " " + C.t.version),
                      "What was scanned.");
    info.field("PID", std::to_string(C.t.pid));
    info.field("Java", image);
    info.field("Java folder", C.javaHome);
    info.field("Started", timeText(C.t.started) + " (" + ageText(C.t.started) + ")");
    info.field("Game folder", C.gameDir);
    info.field("Working folder", pp.cwd);
    info.field("Java's record", perfSource.empty() ? "not found" : perfSource);
    info.field("Attach Listener", attachAt ? "started " + timeText(attachAt) : "not seen");
    info.field("Command line", C.t.cmd.size() > 20000 ? C.t.cmd.substr(0, 20000) + "..." : C.t.cmd);
    if (!vmArgs.empty()) info.field("JVM options (Java's record)", vmArgs);
    put(std::move(info));
}

} // namespace ss
