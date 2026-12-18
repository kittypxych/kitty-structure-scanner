// Target discovery, opening the process, and the finding helpers every step uses.
#include "scan.h"
#include "common/signature.h"

#include <psapi.h>

namespace ss {

Ctx C;

void Ctx::setStatus(const std::string& s, float p) {
    std::lock_guard<std::mutex> g(statusMutex);
    status = s;
    if (p >= 0) progress = p;
}

ExecBlock* Ctx::blockAt(uint64_t a) {
    for (auto& b : blocks)
        if (a >= b.base && a < b.base + b.size) return &b;
    return nullptr;
}

HiddenImage* Ctx::hiddenAt(uint64_t a) {
    for (auto& b : hidden)
        if (a >= b.base && a < b.base + b.size) return &b;
    return nullptr;
}

bool Ctx::inJit(uint64_t a) const {
    for (auto& b : blocks)
        if (a >= b.base && a < b.base + b.size) return b.known;
    return false;
}

static Sev sevOf(V v) {
    switch (v) {
    case V::Strong: return Sev::Critical;
    case V::Suspicious: return Sev::Suspicious;
    case V::Check: return Sev::Review;
    default: return Sev::Info;
    }
}

V verdictOf(const Finding& f) {
    switch (f.sev) {
    case Sev::Critical: return V::Strong;
    case Sev::Suspicious: return V::Suspicious;
    case Sev::Review: return V::Check;
    default: return V::None;
    }
}

std::string verdictLabel(const Finding& f) {
    switch (f.sev) {
    case Sev::Critical: return "STRONG";
    case Sev::Suspicious: return "SUSPICIOUS";
    case Sev::Review: return "CHECK";
    default: return f.score >= 2 ? "NOTE" : "OK";
    }
}

Finding mk(const char* area, V v, int score, const std::string& title, const std::string& why) {
    Finding f;
    f.area = area;
    f.sev = sevOf(v);
    f.score = score;
    f.title = title;
    f.why = why;
    f.time = now();
    return f;
}

void put(Finding f) {
    if (C.out) C.out->add(std::move(f));
}

std::string addr(uint64_t a) { return fmt("0x%llX", (unsigned long long)a); }

std::string sizeText(uint64_t b) {
    if (b >= (1ull << 20)) return fmt("%.1f MB", b / 1048576.0);
    return fmt("%llu KB", (unsigned long long)((b + 1023) / 1024));
}

std::string placeName(const std::string& path) { return placeText(placeOf(path, C.javaHome)); }

void fileFacts(Finding& f, const std::string& path) {
    std::wstring w = wide(path);
    if (!fileExists(w)) { f.field("On disk", "NO - the file is not there anymore"); return; }
    f.field("Signature", checkSignature(w).text());
    f.field("Size", sizeText(fileSize(w)));
    WIN32_FILE_ATTRIBUTE_DATA a{};
    if (GetFileAttributesExW(w.c_str(), GetFileExInfoStandard, &a)) {
        f.field("Created", timeText(fromFileTime(a.ftCreationTime)));
        f.field("Modified", timeText(fromFileTime(a.ftLastWriteTime)));
    }
    std::string h = sha256File(w);
    if (!h.empty()) f.field("SHA-256", h + "   (search it on virustotal.com)");
}

// ================================================================ discovery

static std::string launcherGuess(const std::string& cmd, const std::string& image) {
    std::string c = lower(cmd + " " + image);
    static const std::pair<const char*, const char*> table[] = {
        { "lunarclient", "Lunar Client" }, { "lunar client", "Lunar Client" }, { "com.moonsworth", "Lunar Client" },
        { "badlion", "Badlion Client" }, { "feather", "Feather Client" }, { "labymod", "LabyMod" }, { "salwyrr", "Salwyrr" },
        { "prismlauncher", "Prism Launcher" }, { "multimc", "MultiMC" }, { "polymc", "PolyMC" }, { "modrinth", "Modrinth App" },
        { "curseforge", "CurseForge" }, { "tlauncher", "TLauncher" }, { "sklauncher", "SKLauncher" }, { "atlauncher", "ATLauncher" },
        { "gdlauncher", "GDLauncher" }, { "hmcl", "HMCL" }, { "fabric", "Fabric" }, { "neoforge", "NeoForge" }, { "forge", "Forge" },
        { "fml", "Forge" }, { "optifine", "OptiFine" }, { "minecraft", "Minecraft" },
    };
    for (auto& [k, v] : table)
        if (c.find(k) != std::string::npos) return v;
    return "Java program";
}

static bool isMinecraft(const std::string& cmd, const std::string& image) {
    static Rx rx(R"(net\.minecraft|minecraft|--assetsdir|--gamedir|--accesstoken|lunarclient|com\.moonsworth|badlion|feather|labymod|launchwrapper|fabric-loader|knotclient|salwyrr)");
    return rx.match(cmd + " " + image);
}

std::vector<Target> findJvms() {
    native::enableDebugPrivilege();
    std::vector<Target> out;
    DWORD self = GetCurrentProcessId();
    for (auto& p : native::snapshot()) {
        if (p.pid <= 4 || p.pid == self) continue;
        HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, p.pid);
        if (!h) continue;
        std::wstring jvm;
        std::vector<HMODULE> mods(1024);
        DWORD need = 0;
        if (EnumProcessModulesEx(h, mods.data(), (DWORD)(mods.size() * sizeof(HMODULE)), &need, LIST_MODULES_ALL)) {
            size_t n = std::min<size_t>(need / sizeof(HMODULE), mods.size());
            wchar_t name[MAX_PATH];
            for (size_t i = 0; i < n && jvm.empty(); i++) {
                if (GetModuleBaseNameW(h, mods[i], name, MAX_PATH) && !_wcsicmp(name, L"jvm.dll")) {
                    wchar_t full[32768];
                    DWORD len = GetModuleFileNameExW(h, mods[i], full, 32768);
                    jvm.assign(full, len);
                }
            }
        }
        BOOL wow = FALSE;
        IsWow64Process(h, &wow);
        CloseHandle(h);
        if (jvm.empty()) continue;
        Target t;
        t.pid = p.pid;
        t.name = p.name;
        t.image = native::imagePath(p.pid);
        t.jvmDll = jvm;
        t.cmd = hideSecrets(u8(native::commandLine(p.pid)));
        t.started = p.created;
        t.wow64 = wow;
        t.minecraft = isMinecraft(t.cmd, u8(t.image));
        t.label = launcherGuess(t.cmd, u8(t.image));
        static Rx ver(R"(--version\s+"?([^\s"]+))");
        t.version = ver.group(t.cmd, 1);
        out.push_back(std::move(t));
    }
    std::sort(out.begin(), out.end(), [](const Target& a, const Target& b) {
        return a.minecraft != b.minecraft ? a.minecraft : a.started > b.started;
    });
    return out;
}

bool openTarget(std::string& error) {
    native::enableDebugPrivilege();
    C.h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, C.t.pid);
    if (!C.h) {
        error = "Could not open the game process (" + native::win32Error(GetLastError()) +
                "). Run the tool as administrator and make sure the game is still open.";
        return false;
    }
    DWORD code = 0;
    if (GetExitCodeProcess(C.h, &code) && code != STILL_ACTIVE) {
        error = "The game closed before the scan started.";
        return false;
    }
    C.mods = native::modules(C.h);
    if (C.mods.empty()) {
        error = "Windows did not return the DLL list for this process. It may be starting or closing; wait a few seconds and scan again.";
        return false;
    }
    C.regs = native::regions(C.h);

    // Java home = the folder above bin\ (jvm.dll lives in bin\server\ or bin\client\).
    std::string j = u8(C.t.jvmDll);
    for (int up = 0; up < 2; up++) {
        size_t s = j.find_last_of('\\');
        if (s != std::string::npos) j.resize(s);
    }
    size_t s = j.find_last_of('\\');
    if (s != std::string::npos && iequals(j.substr(s + 1), "bin")) j.resize(s);
    C.javaHome = lower(j) + "\\";

    static Rx gd(R"~(--gameDir\s+(?:"([^"]+)"|(\S+)))~");
    C.gameDir = gd.group(C.t.cmd, 1);
    if (C.gameDir.empty()) C.gameDir = gd.group(C.t.cmd, 2);
    return true;
}

void closeTarget() {
    if (C.h) CloseHandle(C.h);
    C.h = nullptr;
}

} // namespace ss
