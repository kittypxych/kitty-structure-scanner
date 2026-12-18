// Java classes, read from outside through HotSpot's own tables (the ones Java's debugger jhsdb uses):
// classes that came from no jar, classes that were rewritten while running, JVMTI use, threads that
// native code attached to Java. Plus other programs that hold access to the game's memory.
#include "scan.h"
#include "jvm.h"
#include "common/jar.h"
#include "common/signature.h"

#include <unordered_map>
#include <unordered_set>

namespace ss {

namespace {

// ---------------------------------------------------------------- what Java itself ships

// Class names inside Java's lib\modules file (jimage format, Java 9+).
void listJimage(const std::wstring& path, std::unordered_set<std::string>& out) {
    std::string d;
    if (!readFile(path, d, 512u << 20) || d.size() < 28) return;
    auto u4 = [&](size_t o) { uint32_t v = 0; if (o + 4 <= d.size()) memcpy(&v, d.data() + o, 4); return v; };
    if (u4(0) != 0xCAFEDADA) return;
    uint32_t table = u4(16), locSize = u4(20), strSize = u4(24);
    size_t offsets = 28 + (size_t)table * 4, locs = offsets + (size_t)table * 4, strs = locs + locSize;
    if (strs + strSize > d.size()) return;
    auto str = [&](uint64_t o) { return o < strSize ? std::string(d.data() + strs + o) : std::string(); };
    for (uint32_t i = 0; i < table; i++) {
        size_t p = locs + u4(offsets + (size_t)i * 4);
        uint64_t attr[8]{};
        while (p < strs) {
            uint8_t b = (uint8_t)d[p++];
            int kind = b >> 3, len = (b & 7) + 1;
            if (!kind) break;
            uint64_t v = 0;
            for (int k = 0; k < len && p < strs; k++) v = (v << 8) | (uint8_t)d[p++];
            if (kind < 8) attr[kind] = v;
        }
        if (str(attr[4]) != "class") continue;   // 1 module, 2 parent, 3 base, 4 extension
        std::string parent = str(attr[2]), base = str(attr[3]);
        out.insert(parent.empty() ? base : parent + "/" + base);
    }
}

// ---------------------------------------------------------------- classes Java makes at run time

bool hiddenName(const std::string& n) { return n.find("+0x") != std::string::npos || n.find("/0x") != std::string::npos; }

bool generated(const std::string& n) {
    static const Rx rx(R"(\$\$Lambda|^java/lang/invoke/(LambdaForm\$|BoundMethodHandle\$Species_)|^(jdk/internal|sun)/reflect/Generated|)"
                       R"(^(jdk/proxy\d+|com/sun/proxy)/\$Proxy\d+$|/\$Proxy\d+$|^org/spongepowered/asm/synthetic/|ASMEventHandler_)");
    return rx.match(n);
}

std::string simpleName(const std::string& n) {
    std::string s = n.substr(n.find_last_of('/') + 1);
    return s.substr(0, s.find('$'));
}
std::string packageOf(const std::string& n) {
    size_t s = n.find_last_of('/');
    return s == std::string::npos ? "(no package)" : n.substr(0, s);
}

const char* kJdkPrefixes[] = { "java/", "javax/", "jdk/", "sun/", "com/sun/", "org/ietf/", "org/w3c/", "org/xml/", "org/jcp/",
                               "netscape/", "com/oracle/", "org/omg/", "apple/", "com/apple/" };
bool jdkPackage(const std::string& n) {
    for (auto* p : kJdkPrefixes) if (n.rfind(p, 0) == 0) return true;
    return false;
}

std::string loaderText(const jvm::Loader& l) {
    if (l.boot) return "Java's core loader (bootstrap)";
    std::string t = l.type;
    std::replace(t.begin(), t.end(), '/', '.');
    return t.empty() ? "unknown loader" : t;
}

// Class loaders Java really has. A loader that does define classes from memory and is named like Java but is not one of
// these is a renamed cheat loader, or Java itself was modified to carry one.
bool realJdkLoader(const std::string& t) {
    static const std::set<std::string> s = {
        "java/lang/ClassLoader", "java/security/SecureClassLoader", "java/net/URLClassLoader",
        "jdk/internal/loader/BuiltinClassLoader", "jdk/internal/loader/ClassLoaders$AppClassLoader",
        "jdk/internal/loader/ClassLoaders$PlatformClassLoader", "jdk/internal/loader/Loader",
        "jdk/internal/reflect/DelegatingClassLoader", "sun/reflect/DelegatingClassLoader", "sun/reflect/misc/MethodUtil",
        "sun/misc/Launcher$AppClassLoader", "sun/misc/Launcher$ExtClassLoader",
        "com/sun/tools/javac/launcher/Main$MemoryClassLoader", "com/sun/tools/javac/launcher/MemoryClassLoader",   // java File.java
        "jdk/jshell/execution/DefaultLoaderDelegate$RemoteClassLoader",
        "jdk/nashorn/internal/runtime/ScriptLoader", "jdk/nashorn/internal/runtime/StructureLoader",
        "jdk/nashorn/internal/runtime/linker/JavaAdapterClassLoader",
    };
    return s.count(t) > 0;
}

// "IMPLEMENTOR_VERSION, JAVA_VERSION_DATE" from Java's release file, and whether that date is after today.
std::string javaRelease(bool& future) {
    future = false;
    std::string text;
    if (!readFile(wide(C.javaHome + "release"), text, 64 << 10)) return "";
    static const Rx impl(R"x(IMPLEMENTOR_VERSION="([^"]*)")x"), rt(R"x(JAVA_RUNTIME_VERSION="([^"]*)")x"), date(R"x(JAVA_VERSION_DATE="(\d{4}-\d\d-\d\d)")x");
    std::string who = impl.group(text, 1), ver = rt.group(text, 1), d = date.group(text, 1);
    // early-access builds carry their planned release date, so only a final build dated in the future is fake
    if (!d.empty() && ver.find("-ea") == std::string::npos) future = d > timeText(now()).substr(0, 10);
    return (who.empty() ? ver : who) + (d.empty() ? "" : ", dated " + d);
}

// Closed clients that may load their own code from encrypted files; classes with no jar are less telling there.
bool closedClient() {
    return C.t.label == "Lunar Client" || C.t.label == "Badlion Client" || C.t.label == "Feather Client" || C.t.label == "Salwyrr";
}

bool filelessCode() {
    if (!C.hidden.empty()) return true;
    for (auto& b : C.blocks) if (!b.known && (b.pe || b.threadStarts || b.hookRefs || b.nonZero >= 65536)) return true;
    return false;
}

const char* kSi = "System Informer (run as admin) > double-click javaw.exe > ";

// ---------------------------------------------------------------- Java threads started by native code

void javaThreads(const jvm::Vm& vm, const native::Module* jvmMod, std::vector<std::string>& attached, V& worst) {
    std::vector<uint64_t> jts;
    if (uint64_t la = vm.staticAddr("ThreadsSMRSupport", "_java_thread_list")) {
        uint64_t list = vm.ptr(la);
        int64_t oLen = vm.off("ThreadsList", "_length"), oArr = vm.off("ThreadsList", "_threads");
        if (list && oLen >= 0 && oArr >= 0) {
            uint32_t n = std::min<uint32_t>(vm.u32(list + oLen), 4096);
            uint64_t arr = vm.ptr(list + oArr);
            jts.resize(n);
            if (n && native::readMemory(vm.h, arr, jts.data(), n * 8) != n * 8) jts.clear();
        }
    } else if (uint64_t ha = vm.staticAddr("Threads", "_thread_list")) {   // Java 8
        int64_t oNext = vm.off("JavaThread", "_next");
        for (uint64_t t = vm.ptr(ha); t && oNext >= 0 && jts.size() < 4096; t = vm.ptr(t + oNext)) jts.push_back(t);
    }
    int64_t oOs = vm.off("JavaThread", "_osthread"), oTid = vm.off("OSThread", "_thread_id");
    if (jts.empty() || oOs < 0 || oTid < 0) return;
    std::set<DWORD> tids;
    for (uint64_t t : jts) if (DWORD tid = vm.u32(vm.ptr(t + oOs) + oTid)) tids.insert(tid);

    // Java starts threads through the C runtime, so the start address says nothing. The bottom of the stack does:
    // a thread Java made has jvm.dll (or the launcher, for the main thread) among its first frames.
    auto sysDll = [](const std::string& n) {
        return n == "ntdll.dll" || n == "kernel32.dll" || n == "kernelbase.dll" || n == "ucrtbase.dll" || n == "msvcrt.dll" ||
               istarts(n, "vcruntime") || istarts(n, "msvcp");
    };
    for (auto& r : C.threads) {
        if (!tids.count(r.tid) || !r.teb) continue;
        uint64_t tib[3]{};
        if (native::readMemory(vm.h, r.teb, tib, sizeof(tib)) != sizeof(tib) || tib[1] <= tib[2]) continue;
        uint64_t hi = tib[1], lo = std::max(tib[2], hi - 0x4000);
        std::vector<uint64_t> st((size_t)((hi - lo) / 8));
        if (st.empty() || !native::readMemory(vm.h, lo, st.data(), st.size() * 8)) continue;
        bool java = false, any = false;
        std::string first;   // outermost frame that isn't Windows / the C runtime
        int frames = 0;
        for (size_t k = st.size(); k-- > 0 && frames < 10;) {
            uint64_t v = st[k];
            const native::Module* m = native::findModule(C.mods, v);
            auto* b = m ? nullptr : C.blockAt(v);
            if ((!m && !(b && !b->known) && !C.hiddenAt(v)) || !callBefore(v)) continue;
            frames++;
            any = true;
            if (!m) { if (first.empty()) first = "code with no file at " + addr(v); continue; }
            std::string mn = lower(u8(m->name));
            if (m == jvmMod || mn == "jli.dll" || mn == "java.exe" || mn == "javaw.exe" || m->path == C.t.image) { java = true; break; }
            if (first.empty() && !sysDll(mn)) first = u8(m->name);
        }
        if (java || !any) continue;
        V v = V::Check;
        std::string why;
        if (first.rfind("code with no file", 0) == 0 || r.kind == "private" || r.kind == "mapped" || r.kind == "hidden-image") v = V::Strong, why = "runs code with no file";
        else if (first.empty()) v = V::Suspicious, why = "only Windows functions below it, a common way to hide who started it";
        else if (auto* m = native::findModule(C.mods, r.start); m && !checkSignature(m->path).valid() && placeOf(u8(m->path), C.javaHome) != Place::JavaHome)
            v = V::Suspicious, why = "started by an unsigned DLL";
        worst = std::max(worst, v);
        attached.push_back(fmt("Thread %lu%s, started by %s, start address %s", r.tid, r.name.empty() ? "" : (" \"" + r.name + "\"").c_str(),
                               first.empty() ? "?" : first.c_str(), r.where.c_str()) + (why.empty() ? "" : "  (" + why + ")"));
    }
}

} // namespace

void scanClasses() {
    C.setStatus("Reading every class loaded in Java", 0.86f);
    const native::Module* jm = nullptr;
    for (auto& m : C.mods) if (!_wcsicmp(m.name.c_str(), L"jvm.dll")) jm = &m;
    jvm::Vm vm;
    std::string err;
    if (!jm || C.t.wow64 || !vm.open(C.h, jm->base, jm->path, err)) {
        Finding f = mk("Classes", V::None, 2, "Couldn't read Java's class list",
                       "This check reads the list of loaded classes straight from Java's memory. It didn't work for this Java (" +
                       (C.t.wow64 ? std::string("32-bit Java") : err.empty() ? "no jvm.dll" : err) + "), so it was skipped. The other checks still ran.");
        put(std::move(f));
        return;
    }
    auto loaders = jvm::loaders(vm, 400000, err);
    size_t total = 0;
    for (auto& l : loaders) total += l.classes.size();
    if (total < 50) {
        put(mk("Classes", V::None, 2, "Couldn't read Java's class list",
               "Java's class table was found but came back " + std::string(err.empty() ? "nearly empty" : err) +
                   ". This Java version may store it differently. The other checks still ran."));
        return;
    }

    // ---- everything the game may load from disk
    C.setStatus("Indexing the classes in every jar the game uses", 0.87f);
    std::unordered_map<std::string, uint16_t> where;   // class -> index into sources
    std::vector<std::string> sources;
    std::vector<std::string> dirs;
    std::set<std::string> done;
    auto addJar = [&](const std::string& p) {
        if (p.empty() || !done.insert(lower(p)).second || sources.size() >= 60000) return;
        std::unordered_set<std::string> names;
        if (!listJarClasses(wide(p), names)) return;
        uint16_t id = (uint16_t)sources.size();
        sources.push_back(p);
        for (auto& n : names) where.emplace(n, id);
    };
    for (auto& p : C.classPath) {
        if (dirExists(wide(p))) dirs.push_back(p + (p.back() == '\\' ? "" : "\\"));
        else addJar(p);
    }
    for (auto& p : C.agentJars) addJar(p);
    for (auto& p : C.openJars) addJar(p);
    if (!C.gameDir.empty()) {
        std::string g = C.gameDir + (C.gameDir.back() == '\\' ? "" : "\\");
        listDir(wide(g + "mods\\"), [&](const std::wstring& full, const WIN32_FIND_DATAW& fd) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && iends(u8(full), ".jar")) addJar(u8(full));
        });
        // Fabric keeps the remapped game jar and unpacked jar-in-jar mods here
        std::function<void(const std::wstring&, int)> walk = [&](const std::wstring& d, int depth) {
            listDir(d, [&](const std::wstring& full, const WIN32_FIND_DATAW& fd) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (depth < 4) walk(full + L"\\", depth + 1); }
                else if (iends(u8(full), ".jar")) addJar(u8(full));
            });
        };
        walk(wide(g + ".fabric\\"), 0);
    }
    std::unordered_set<std::string> jdk;
    listJimage(wide(C.javaHome + "lib\\modules"), jdk);
    if (jdk.empty())   // Java 8: rt.jar and friends
        for (auto sub : { "lib\\", "lib\\ext\\" })
            listDir(wide(C.javaHome + sub), [&](const std::wstring& full, const WIN32_FIND_DATAW&) {
                if (iends(u8(full), ".jar")) listJarClasses(full, jdk);
            });
    auto onDisk = [&](const std::string& n) -> std::string {
        auto it = where.find(n);
        if (it != where.end()) return sources[it->second];
        if (jdk.count(n)) return "(Java)";
        std::string win = n;
        std::replace(win.begin(), win.end(), '/', '\\');
        for (auto& d : dirs) if (fileExists(wide(d + win + ".class"))) return d;
        return "";
    };

    // ---- walk every loader
    struct Group { std::string loader, type; std::vector<std::string> names; };
    std::map<std::string, Group> fromMemory;   // loader text -> classes with no file
    std::vector<std::string> bootOutsiders, redefined, oddHidden, cheatNamed;
    std::map<std::string, int> loaderCount;
    size_t unbacked = 0, checked = 0;
    for (auto& l : loaders) {
        loaderCount[loaderText(l) + (l.mirrorHolder ? " (hidden classes)" : "")] += (int)l.classes.size();
        if (l.type == "jdk/internal/reflect/DelegatingClassLoader" || l.type == "sun/reflect/DelegatingClassLoader") continue;
        std::unordered_map<std::string, int> seen;
        for (auto& n : l.classes) {
            // Java's own JFR event classes get instrumented by Java itself
            if (++seen[n] == 2 && !hiddenName(n) && n.rfind("jdk/internal/event/", 0) && n.rfind("jdk/jfr/", 0)) redefined.push_back(n + "   (" + loaderText(l) + ")");
            if (seen[n] > 1) continue;
            if (hiddenName(n)) {
                std::string host = n.substr(0, n.find("+0x") != std::string::npos ? n.find("+0x") : n.find("/0x"));
                if (!generated(host) && host.find("$$") == std::string::npos && oddHidden.size() < 400) oddHidden.push_back(host + "   (" + loaderText(l) + ")");
                continue;
            }
            if (generated(n)) continue;
            // Mixin / MixinExtras make these at run time. Only their exact shape is allowed, so a cheat can't hide by borrowing the package.
            static const Rx mixinRef(R"(^com/llamalad7/mixinextras/sugar/impl/ref/generated/Local\w{0,10}RefImpl$)");
            static const Rx mixinAnon(R"(^(.+)\$Anonymous\$[0-9a-f]{32}$)");
            if (mixinRef.match(n)) continue;
            if (std::string outer = mixinAnon.group(n, 1); !outer.empty() && !onDisk(outer).empty()) continue;
            // Sodium builds its vertex serializers at run time, next to the factory class that makes them
            static const Rx sodium(R"(^(.+/sodium/client/render/vertex/serializers/generated)/VertexSerializer\$Impl\$[\w$]{1,80}$)");
            if (std::string pkg = sodium.group(n, 1); !pkg.empty() && !onDisk(pkg + "/VertexSerializerFactory").empty()) continue;
            if (const char* w = cheatWordIn(simpleName(n)); w && cheatNamed.size() < 200) {
                std::string src = onDisk(n);
                cheatNamed.push_back(n + "   (" + w + ", " + (src.empty() ? "no file" : src.back() == '\\' ? src : fileName(src)) + ")");
            }
            if (l.boot || l.type == "jdk/internal/loader/ClassLoaders$PlatformClassLoader" || l.type == "sun/misc/Launcher$ExtClassLoader") {
                if (jdk.empty()) continue;
                if (!jdk.count(n) && (l.boot || !jdkPackage(n)) && onDisk(n).empty()) bootOutsiders.push_back(n + "   (" + loaderText(l) + ")");
                continue;
            }
            checked++;
            if (!onDisk(n).empty()) continue;
            unbacked++;
            auto& g = fromMemory[loaderText(l)];
            g.loader = loaderText(l);
            g.type = l.type;
            g.names.push_back(n);
        }
    }

    std::vector<jvm::Flag> vmFlags = jvm::flags(vm);
    // Java 23+ sets the hotswap bit itself at startup unless -XX:-AlwaysRecordEvolDependencies
    bool selfHotswap = std::any_of(vmFlags.begin(), vmFlags.end(), [](const jvm::Flag& f) { return f.name == "AlwaysRecordEvolDependencies" && f.value == "true"; });
    bool jvmtiOn = false;
    std::vector<std::string> jvmti;
    for (auto [field, meaning] : { std::pair{ "_can_hotswap_or_post_breakpoint", "rewrite loaded classes or set breakpoints" },
                                   std::pair{ "_can_walk_any_space", "walk every object in memory (heap inspection)" },
                                   std::pair{ "_can_access_local_variables", "read local variables of running code (debugger)" },
                                   std::pair{ "_can_post_on_exceptions", "watch exceptions (debugger)" } }) {
        if (selfHotswap && std::string_view(field) == "_can_hotswap_or_post_breakpoint") continue;
        if (uint64_t a = vm.staticAddr("JvmtiExport", field); a && vm.u8at(a)) {
            jvmtiOn = true;
            jvmti.push_back(std::string(field) + ": something got permission to " + meaning);
        }
    }
    bool explained = C.agentAtStart;   // an agent from the launch options asks for these rights itself

    // ---- findings
    if (!fromMemory.empty() && unbacked) {
        size_t shortNames = 0;
        std::vector<std::string> sample;
        std::map<std::string, int> pkgs;
        for (auto& [k, g] : fromMemory)
            for (auto& n : g.names) {
                shortNames += simpleName(n).size() <= 3;
                pkgs[packageOf(n)]++;
            }
        bool obfuscated = shortNames * 2 >= unbacked && unbacked >= 5;
        bool closed = closedClient();
        std::vector<std::string> fakeJava, insideJava;   // loaders named like Java's own that aren't
        for (auto& [k, g] : fromMemory)
            if (jdkPackage(g.type) && !realJdkLoader(g.type)) (jdk.count(g.type) ? insideJava : fakeJava).push_back(g.loader);
        // one or two classes alone could be a library quirk; with JVMTI rights or rewritten classes next to them it's an injection pattern
        bool backedUp = (jvmtiOn && !explained) || !redefined.empty() || filelessCode();
        V v = (unbacked >= 3 || backedUp) && !closed ? V::Strong : V::Suspicious;
        if (closed && unbacked < 20) v = V::Check;
        if (!fakeJava.empty() || !insideJava.empty()) v = V::Strong;
        Finding f = mk("Classes", v, v == V::Strong ? 5 : 4,
                       !insideJava.empty() ? fmt("Java itself was modified: it loads %zu hidden class%s from memory", unbacked, unbacked == 1 ? "" : "es")
                                           : fmt("%zu Java class%s loaded from memory, not from any file", unbacked, unbacked == 1 ? " was" : "es were"),
                       "Every class in a normal game comes from a jar on disk: the game jar, a library, a mod or Java itself. These classes "
                       "exist in the game but in none of the jars the game uses, its mods folder or Java's own files. Code that defines "
                       "classes from bytes in memory (JNI DefineClass, defineClass from a byte array) is how injected clients get their "
                       "Java code into the game without leaving a jar behind, and the classes stay loaded after the injector cleans up.");
        if (closed) f.note(C.t.label + " is a closed client that may load some of its own code from encrypted files. Compare with a clean "
                           "install of the same client before treating this as proof.");
        if (obfuscated) f.note(fmt("%zu of these %zu classes have 1-3 letter names (obfuscated), which hides what they do.", shortNames, unbacked));
        if (!insideJava.empty()) {
            bool future = false;
            std::string rel = javaRelease(future);
            f.note("The class loader " + join(insideJava, ", ") + " is inside this Java's own files (lib\\modules), but no real Java has "
                   "it. Someone rebuilt the Java the game runs on so it loads a client from memory. SS tools trust Java's own files, which "
                   "is the point of the trick. A clean Java from Adoptium, Azul, Microsoft or the launcher doesn't have this.");
            f.field("Modified Java", C.javaHome + (rel.empty() ? "" : "  (" + rel + ")"));
            if (future) f.note("This Java claims a release date after today, so it is not an official download.");
        }
        if (!fakeJava.empty())
            f.note("The class loader " + join(fakeJava, ", ") + " is named like part of Java, but Java has no such loader. Cheat loaders "
                   "use Java-looking names so a staff member reading the class list skips past them.");
        f.field("Classes checked", fmt("%zu loaded classes in game loaders, compared with %zu jars", checked, sources.size()));
        for (auto& [k, g] : fromMemory) f.field("Loader", fmt("%s: %zu", k.c_str(), g.names.size()));
        int i = 0;
        for (auto& [p, c] : pkgs) { if (i++ >= 12) break; f.field(fmt("Package %d", i), fmt("%s (%d class%s)", p.c_str(), c, c == 1 ? "" : "es")); }
        i = 0;
        for (auto& [k, g] : fromMemory)
            for (auto& n : g.names) { if (i >= 40) break; f.field(fmt("Class %d", ++i), n); }
        if (unbacked > 40) f.field("Classes", fmt("... and %zu more", unbacked - 40));
        f.verify = "From a JDK on the same PC: jcmd " + std::to_string(C.t.pid) + " VM.class_hierarchy -s  (or System Informer > javaw.exe > "
                   "Memory > Strings, filter for a class name above). Then search the game's jars and mods for the same name: it isn't in any. "
                   "Java's own debugger (jhsdb clhsdb --pid " + std::to_string(C.t.pid) + ", command 'classes') lists them too.";
        put(std::move(f));
    }

    if (!bootOutsiders.empty()) {
        V v = C.bootAppend || C.agentAtStart ? V::Check : V::Strong;
        Finding f = mk("Classes", v, v == V::Strong ? 5 : 3,
                       fmt("%zu class%s added to Java's own core loader", bootOutsiders.size(), bootOutsiders.size() == 1 ? "" : "es"),
                       "Java's core loader (bootstrap) only holds Java's own classes, all of which are listed in Java's lib\\modules file. These "
                       "are not. Defining classes into the core loader from native code (DefineClass with no loader) hides them from mod "
                       "loaders and makes them visible to every part of the game.");
        if (v == V::Check) f.note("The game was started with -Xbootclasspath or a Java agent, which can add classes here legitimately. Check what that option points to.");
        for (size_t i = 0; i < bootOutsiders.size() && i < 40; i++) f.field(fmt("Class %zu", i + 1), bootOutsiders[i]);
        f.verify = "From a JDK: jcmd " + std::to_string(C.t.pid) + " VM.classloader_stats and VM.class_hierarchy show which loader holds these classes.";
        put(std::move(f));
    }

    if (!redefined.empty()) {
        bool game = std::any_of(redefined.begin(), redefined.end(), [](const std::string& n) { return n.rfind("net/minecraft/", 0) == 0 || n.rfind("com/mojang/", 0) == 0; });
        V v = explained && !game ? V::Check : (game || !explained) ? V::Strong : V::Suspicious;
        Finding f = mk("Classes", v, v == V::Strong ? 5 : 3,
                       fmt("%zu class%s rewritten while the game was running", redefined.size(), redefined.size() == 1 ? " was" : "es were"),
                       "These classes show up twice in Java's class list. That happens when a class is redefined after it was loaded "
                       "(JVMTI RedefineClasses / Instrumentation.retransformClasses): Java builds the new version next to the old one. "
                       "Mod loaders change classes while loading them and never need this. Changing game classes after load is how "
                       "injected clients hook into Minecraft (for example the methods that handle attacks or rendering).");
        if (explained) f.note("The game was started with a Java agent; some agents (profilers, the launcher's own) do this. Check which agent it is.");
        for (size_t i = 0; i < redefined.size() && i < 40; i++) f.field(fmt("Class %zu", i + 1), redefined[i]);
        f.verify = "jcmd " + std::to_string(C.t.pid) + " VM.class_hierarchy lists the class; jhsdb clhsdb --pid " + std::to_string(C.t.pid) +
                   " > 'classes' shows the same name twice.";
        put(std::move(f));
    }

    if (jvmtiOn) {
        V v = explained ? V::Check : (!fromMemory.empty() || !redefined.empty() || filelessCode()) ? V::Strong : V::Suspicious;
        Finding f = mk("Classes", v, v == V::Strong ? 5 : v == V::Suspicious ? 4 : 2,
                       "Something took Java's permission to change running code (JVMTI)",
                       "Java only hands out these rights to a tool that asks through JVMTI, the interface debuggers, profilers and Java "
                       "agents use. A normal game, with or without Fabric / Forge mods, never asks for them. Native injected clients do: "
                       "they use JVMTI to list the game's classes and to rewrite game methods. The flags stay set until the game closes, "
                       "even after the injected code removed itself.");
        if (explained) f.note("The game was started with a Java agent (see the Launch findings), which explains these rights if it is a legit one.");
        else if (C.lateAgent) f.note("A Java agent was attached after start (see the Agents findings); that is where these rights came from.");
        for (size_t i = 0; i < jvmti.size(); i++) f.field(fmt("Flag %zu", i + 1), jvmti[i]);
        f.field("Read from", u8(jm->path) + " (JvmtiExport, through Java's vmStructs table)");
        f.verify = "From a JDK: jcmd " + std::to_string(C.t.pid) + " VM.info, section 'JVMTI agents' (newer Java), or jhsdb clhsdb --pid " +
                   std::to_string(C.t.pid) + " > 'flags' and 'inspect' on JvmtiExport. On a clean game of the same version these are all false.";
        put(std::move(f));
    }

    if (!cheatNamed.empty()) {
        Finding f = mk("Classes", V::Suspicious, 4, fmt("%zu loaded class%s named like cheat modules", cheatNamed.size(), cheatNamed.size() == 1 ? " is" : "es are"),
                       "These classes are loaded in the game right now (so they were used this session, not just stored on the PC) and their "
                       "names match cheat modules. A name is never proof on its own: open the jar listed next to it and read what the class does.");
        for (size_t i = 0; i < cheatNamed.size() && i < 30; i++) f.field(fmt("Class %zu", i + 1), cheatNamed[i]);
        f.verify = "Open the jar named next to the class in Recaf or Luyten (on your PC, never run it) and read that class.";
        put(std::move(f));
    }

    if (!oddHidden.empty()) {
        std::sort(oddHidden.begin(), oddHidden.end());
        oddHidden.erase(std::unique(oddHidden.begin(), oddHidden.end()), oddHidden.end());
        Finding f = mk("Classes", V::Check, 2, fmt("%zu hidden class type%s that aren't lambdas", oddHidden.size(), oddHidden.size() == 1 ? "" : "s"),
                       "Hidden classes have no name other code can look up and never show in class lists that tools usually read. Java uses "
                       "them for lambdas; some libraries (ByteBuddy, Mixin extras) make their own. Code that hides its classes this way "
                       "would show up here.");
        for (size_t i = 0; i < oddHidden.size() && i < 30; i++) f.field(fmt("Class %zu", i + 1), oddHidden[i]);
        f.verify = "jcmd " + std::to_string(C.t.pid) + " VM.class_hierarchy -s lists hidden classes with /0x... after the name.";
        put(std::move(f));
    }

    // ---- Java threads that native code created and attached
    std::vector<std::string> attached;
    V worst = V::None;
    javaThreads(vm, jm, attached, worst);
    if (!attached.empty()) {
        Finding f = mk("Threads", worst, worst == V::Strong ? 5 : worst == V::Suspicious ? 4 : 2,
                       fmt("%zu Java thread%s started by native code, not by Java", attached.size(), attached.size() == 1 ? " was" : "s were"),
                       "Java starts its own threads from jvm.dll. These Java threads were created somewhere else and then joined Java "
                       "(JNI AttachCurrentThread). Native libraries do this for callbacks (Discord, audio, JNA). Injected native clients do it "
                       "to run their code inside Java, often with a fake start address in a Windows DLL.");
        for (size_t i = 0; i < attached.size() && i < 20; i++) f.field(fmt("Thread %zu", i + 1), attached[i]);
        f.verify = std::string(kSi) + "Threads tab: the Start address of a thread Java made is in jvm.dll. Compare with the threads listed here.";
        put(std::move(f));
    }

    // ---- JVM flags changed while running, and flags that blind SS tools
    std::vector<std::string> live;
    for (auto& fl : vmFlags) {
        if (fl.origin == 4 || fl.origin == 6) live.push_back(fl.name + " = " + fl.value + "  (" + jvm::originText(fl.origin) + ")");
    }
    if (!live.empty()) {
        Finding f = mk("Classes", V::Check, 3, fmt("%zu Java option%s changed while the game was running", live.size(), live.size() == 1 ? " was" : "s were"),
                       "Java records where each of its options came from. These were changed after start by a program that connected to the "
                       "game (jcmd VM.set_flag or the management API). Launchers and mods don't do this.");
        for (size_t i = 0; i < live.size() && i < 20; i++) f.field(fmt("Option %zu", i + 1), live[i]);
        f.verify = "From a JDK: jcmd " + std::to_string(C.t.pid) + " VM.flags -all shows the origin of every option.";
        put(std::move(f));
    }

    Finding s = mk("Classes", V::None, 1, fmt("Read %zu loaded classes from %zu class loaders", total, loaders.size()),
                   "Every class Java has loaded was read from Java's own tables and compared with the jars the game uses.");
    int i = 0;
    for (auto& [k, c] : loaderCount) if (c && i++ < 25) s.field(shorten(k, 90), std::to_string(c));
    s.field("Jars indexed", std::to_string(sources.size()));
    s.field("Java's own classes", jdk.empty() ? "not readable (boot check skipped)" : std::to_string(jdk.size()));
    put(std::move(s));
}

// ---------------------------------------------------------------- other programs with access to the game

void scanOpeners() {
    C.setStatus("Checking which programs can reach into the game", 0.87f);
    auto list = native::openers(C.t.pid);
    if (list.empty()) {
        if (!isAdmin()) put(mk("Access", V::None, 2, "Couldn't check which programs have access to the game", "Needs admin rights."));
        return;
    }
    auto procs = native::snapshot();
    DWORD parent = 0;
    for (auto& p : procs) if (p.pid == C.t.pid) parent = p.parentPid;
    std::map<DWORD, uint32_t> byPid;
    for (auto& o : list) byPid[o.pid] |= o.access;

    std::vector<std::string> overview;
    for (auto& [pid, acc] : byPid) {
        const uint32_t write = PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE;
        bool canWrite = acc & write, canRead = acc & PROCESS_VM_READ;
        if (!canWrite && !canRead) continue;   // query-only handles (Task Manager, Discord game detection)
        const native::Process* p = nullptr;
        for (auto& x : procs) if (x.pid == pid) p = &x;
        std::string path = u8(native::imagePath(pid));
        std::string name = p ? u8(p->name) : path.empty() ? fmt("PID %lu", pid) : fileName(path);
        std::string rights = std::string(canWrite ? "write / run code in" : "read") + fmt(" (access 0x%X)", acc);
        Place pl = placeOf(path, C.javaHome);
        SignInfo si = path.empty() ? SignInfo{} : checkSignature(wide(path));
        bool msWin = pl == Place::Windows && si.microsoft();
        std::string line = name + " (PID " + std::to_string(pid) + "): " + rights + ", " + (path.empty() ? "path unknown" : si.text());
        static const std::set<std::string> kSystem = { "system", "csrss.exe", "smss.exe", "wininit.exe", "services.exe", "lsass.exe",
                                                       "svchost.exe", "msmpeng.exe", "audiodg.exe", "dwm.exe", "winlogon.exe" };
        bool sysProc = path.empty() && kSystem.count(lower(name));   // protected; Windows won't give their path without admin
        if (pid == 4 || msWin || sysProc || pid == parent || (si.valid() && !path.empty())) {
            overview.push_back(line + (pid == parent ? "  (the launcher that started the game)" : ""));
            continue;
        }
        V v = path.empty() ? V::Check : canWrite ? V::Strong : V::Suspicious;
        Finding f = mk("Access", v, v == V::Strong ? 5 : v == V::Suspicious ? 4 : 2,
                       std::string(canWrite ? "Unsigned program can change the game's memory: " : "Unsigned program can read the game's memory: ") + name,
                       std::string("This program has a handle to the game that lets it ") +
                           (canWrite ? "write into its memory and start code inside it. That is what injectors and external cheats (reach, "
                                       "velocity editors) need. Overlays and recorders that do this are signed by their vendor."
                                     : "read its memory. External cheats (ESP, aim assist) read the game's memory from their own process "
                                       "instead of injecting, so the game itself stays clean.") +
                           " It is running right now.");
        if (path.empty()) f.note("Windows didn't give the program's path (it may have just closed, or it is protected).");
        f.path = path;
        f.field("Program", path.empty() ? name : path);
        f.field("Access", rights);
        if (p) f.field("Started", timeText(p->created));
        if (!path.empty()) fileFacts(f, path);
        f.verify = "System Informer (admin) > Find Handles or DLLs (Ctrl+F) > type the game's PID or 'javaw' and look for Process handles "
                   "owned by " + name + ". Then check that program's file: signature, location, and what it is.";
        put(std::move(f));
    }
    if (!overview.empty()) {
        Finding f = mk("Access", V::None, 1, fmt("%zu signed program%s have access to the game", overview.size(), overview.size() == 1 ? "" : "s"),
                       "Signed programs that hold a read or write handle to the game: launchers, overlays, recorders, antivirus. Listed so you "
                       "can see nothing odd is among them.");
        for (size_t i = 0; i < overview.size() && i < 30; i++) f.field(fmt("Program %zu", i + 1), overview[i]);
        put(std::move(f));
    }
}

} // namespace ss
