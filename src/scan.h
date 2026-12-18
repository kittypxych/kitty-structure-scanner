// Structure scanner: shared state for one scan of one Java process.
#pragma once
#include "common/kitty.h"
#include "common/native.h"

namespace kitty { struct JarInfo; }

namespace ss {

using namespace kitty;

// How strong a finding is. Mapped onto Sev: Strong = Critical, Suspicious = Suspicious, Check = Review.
enum class V { None, Check, Suspicious, Strong };

struct Target {
    DWORD pid = 0;
    std::wstring name, image, jvmDll;
    std::string cmd;
    Time started = 0;
    bool wow64 = false;
    bool minecraft = false;
    std::string label;      // "Lunar Client", "Fabric", "Java program" ...
    std::string version;    // from --version
};
// Every running process that has jvm.dll loaded. Minecraft first, newest first.
std::vector<Target> findJvms();

struct ThreadRow {
    DWORD tid = 0;
    uint64_t start = 0;
    std::string name;       // thread description, if Java set one
    std::string kind;       // module, hidden-image, private, mapped, free, loadlibrary, unknown, transient, unreadable
    std::string where;      // module name or what the memory is
    Time created = 0;
    uint64_t teb = 0;
    V v = V::None;
};

struct ModuleRow {
    std::string name, path, place, sign, note;
    V v = V::None;
    int threads = 0;
};

// An executable allocation that belongs to no file.
struct ExecBlock {
    uint64_t base = 0, size = 0, execBytes = 0;
    uint32_t type = 0;      // MEM_PRIVATE / MEM_MAPPED
    std::string what;       // "Java JIT code cache", "libffi closures", "Detours hook trampolines", "" = unknown
    bool known = false;     // legit owner identified
    bool pe = false;        // has a PE header or clear PE leftovers
    std::string peDetail;
    size_t nonZero = 0;     // non-zero bytes in the first MB (empty blocks don't matter)
    std::vector<std::string> strings;   // interesting strings found inside
    std::vector<std::string> refs;      // threads / stacks / hooks that point here
    int threadStarts = 0, stackRefs = 0, hookRefs = 0;
};

// A DLL mapped into the game that is missing from Windows' list of loaded DLLs.
struct HiddenImage {
    uint64_t base = 0, size = 0;
    std::string path, prot;
    std::vector<std::string> refs;
    int threadStarts = 0, stackRefs = 0, hookRefs = 0;
};

// A cheat string found in the game's memory (Strings tab).
struct StringRow {
    std::string text, what, sample, where;
    int count = 0;
    uint64_t first = 0;
    V v = V::None;
};

// A program / script / jar the PC scan found a trace of (Programs tab).
struct ExecRow {
    std::string name, path, seen, place, disk, note;
    V v = V::None;
};

// A PCI / USB / HID device Windows has seen (Devices tab).
struct DeviceRow {
    std::string bus, id, name, kind, note;
    bool present = false;
    V v = V::None;
};

struct Ctx {
    Target t;
    FindingList* out = nullptr;
    HANDLE h = nullptr;
    std::vector<native::Module> mods;
    std::vector<native::Region> regs;
    std::vector<ExecBlock> blocks;
    std::vector<HiddenImage> hidden;
    std::vector<ThreadRow> threads;
    std::vector<ModuleRow> modRows;
    std::vector<StringRow> strings;   // worst first
    std::string javaHome;   // lower case, ends with '\'
    std::string gameDir;
    bool attachListener = false;
    // filled by scanLaunch / scanJars for the class check
    bool agentAtStart = false, lateAgent = false, bootAppend = false;
    std::vector<std::string> agentJars, classPath, openJars;
    // filled by scanPc (separate from the game scan, kept until the next PC scan)
    std::vector<ExecRow> execRows;      // worst first
    std::vector<DeviceRow> devices;     // worst first

    std::atomic<bool> cancel{ false };
    std::mutex statusMutex;
    std::string status;
    std::atomic<float> progress{ 0 };
    void setStatus(const std::string& s, float p);

    ExecBlock* blockAt(uint64_t a);
    HiddenImage* hiddenAt(uint64_t a);
    bool inJit(uint64_t a) const;
};
extern Ctx C;

Finding mk(const char* area, V v, int score, const std::string& title, const std::string& why);
void put(Finding f);
V verdictOf(const Finding& f);
std::string verdictLabel(const Finding& f);
std::string addr(uint64_t a);
std::string sizeText(uint64_t b);
// Signature, size, dates and SHA-256 of a file, as detail lines.
void fileFacts(Finding& f, const std::string& path);
std::string placeName(const std::string& path);
// True if the bytes before a return address are a call instruction.
bool callBefore(uint64_t ret);

// The scan steps, in order.
bool openTarget(std::string& error);   // scan.cpp
void scanMemory();                      // memory.cpp: hidden DLLs, manual maps, fileless code
void scanThreads();                     // memory.cpp: thread starts, stacks
void reportMemory();                    // memory.cpp: findings for the above, after hooks are known
void scanModules();                     // modules.cpp: every DLL + in-memory code changes (hooks)
void scanLaunch();                      // launch.cpp: command line, Java's own record, agents
void scanJars();                        // jars.cpp: jars the game has open, mods folder
void scanStrings();                     // jars.cpp: known cheat client names in the game's memory
void scanClasses();                     // classes.cpp: every loaded Java class, read through the JVM's own tables
void scanOpeners();                     // classes.cpp: other programs with access to the game's memory
void closeTarget();

// Adds what is inside a jar to a finding. Returns how bad the content looks on its own (jars.cpp).
V jarContent(Finding& f, const JarInfo& j);
// The whole PC instead of the game: program traces in Windows services' memory, DMA / input hardware,
// macros and clickers, jars outside the game (pc.cpp).
void scanPc();
int pcSelfTest();   // pc.cpp: failures, 0 = all passed

} // namespace ss
