// Reads jars without running them: entry list, manifest, mod metadata, and what the classes reference.
#pragma once
#include "kitty.h"
#include <unordered_set>

namespace kitty {

struct JarInfo {
    bool ok = false;
    std::string error;
    int entries = 0;
    int classes = 0;
    int shortNamedClasses = 0;          // a.class, Ab.class ... (obfuscation)
    int nativeMethods = 0;
    std::map<std::string, std::string> manifest;
    std::vector<std::string> nestedJars;
    std::vector<std::string> nativeLibs; // .dll / .so / .dylib inside the jar
    std::vector<std::string> hiddenPe;   // entries that are really PE files under another name
    std::string modLoader;               // fabric / forge / quilt / neoforge
    std::string modId, modName;
    // indicator -> first class that has it
    std::map<std::string, std::string> refs;
    std::vector<std::string> cheatWords; // "killaura (in a/b/KillAura.class)"
    std::vector<std::string> urls;
    Time newestEntry = 0;                // newest timestamp stored inside the zip

    bool has(const char* ref) const { return refs.count(ref) > 0; }
};

bool zipLooksLikeJar(const std::wstring& path);
// maxClasses / maxBytes bound the work on huge modpacks.
JarInfo analyzeJar(const std::wstring& path, int maxClasses = 20000, size_t maxBytes = 512u << 20);
// Adds the internal name (a/b/C) of every class in the jar and in jars nested inside it.
// The cheat module word in a class name ("KillAura" -> "killaura"), or nullptr.
const char* cheatWordIn(const std::string& ident);
bool listJarClasses(const std::wstring& path, std::unordered_set<std::string>& out);

// Reference names used in JarInfo::refs.
namespace ref {
constexpr const char* DefineClass = "defineClass";            // ClassLoader.defineClass(byte[]...)
constexpr const char* HiddenClass = "defineHiddenClass";      // Lookup.defineHiddenClass / defineAnonymousClass
constexpr const char* Unsafe = "Unsafe";
constexpr const char* Instrument = "java.lang.instrument";
constexpr const char* Attach = "attach API";                  // com.sun.tools.attach / VirtualMachine.attach
constexpr const char* Exec = "Runtime.exec / ProcessBuilder";
constexpr const char* LoadLibrary = "System.load / loadLibrary";
constexpr const char* Jna = "JNA (native calls)";
constexpr const char* UrlLoader = "URLClassLoader";
constexpr const char* Reflection = "setAccessible (reflection)";
constexpr const char* Webhook = "Discord webhook";
constexpr const char* TokenPaths = "browser / Discord token paths";
constexpr const char* Base64 = "Base64 decoding";
constexpr const char* Crypto = "Cipher (decryption)";
constexpr const char* Robot = "java.awt.Robot (input)";
constexpr const char* Mixin = "Mixin";
}

} // namespace kitty
