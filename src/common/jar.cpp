#include "jar.h"
#include "pe.h"

#include <miniz.h>
#include <cstdio>
#include <unordered_set>

namespace kitty {

namespace {

struct ZipFile {
    mz_zip_archive zip{};
    FILE* f = nullptr;
    bool open = false;
    ZipFile() = default;
    explicit ZipFile(const std::string& mem) { open = mz_zip_reader_init_mem(&zip, mem.data(), mem.size(), 0) != 0; }
    explicit ZipFile(const std::wstring& path) {
        f = _wfopen(path.c_str(), L"rb");
        if (!f) return;
        _fseeki64(f, 0, SEEK_END);
        long long size = _ftelli64(f);
        _fseeki64(f, 0, SEEK_SET);
        open = mz_zip_reader_init_cfile(&zip, f, (mz_uint64)size, 0) != 0;
    }
    ~ZipFile() {
        if (open) mz_zip_reader_end(&zip);
        if (f) fclose(f);
    }
};

std::string entryName(mz_zip_archive* z, mz_uint i) {
    char b[1024];
    mz_uint n = mz_zip_reader_get_filename(z, i, b, sizeof(b));
    return n ? std::string(b, n - 1) : std::string();
}

bool extract(mz_zip_archive* z, mz_uint i, std::string& out, size_t cap) {
    mz_zip_archive_file_stat st;
    if (!mz_zip_reader_file_stat(z, i, &st) || st.m_uncomp_size > cap) return false;
    out.resize((size_t)st.m_uncomp_size);
    if (out.empty()) return true;
    return mz_zip_reader_extract_to_mem(z, i, out.data(), out.size(), 0) != 0;
}

// Java class constant pool + method flags. We only need strings and the native flag.
struct ClassScan {
    std::vector<std::string> utf8;
    int nativeMethods = 0;
    bool ok = false;
};

uint16_t be16(const uint8_t* p) { return (uint16_t)(p[0] << 8 | p[1]); }
uint32_t be32(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

ClassScan scanClass(const std::string& d) {
    ClassScan cs;
    const uint8_t* b = (const uint8_t*)d.data();
    size_t n = d.size(), p = 10;
    if (n < 10 || be32(b) != 0xCAFEBABE) return cs;
    uint16_t count = be16(b + 8);
    for (uint16_t i = 1; i < count; i++) {
        if (p >= n) return cs;
        uint8_t tag = b[p++];
        switch (tag) {
        case 1: {
            if (p + 2 > n) return cs;
            uint16_t len = be16(b + p);
            p += 2;
            if (p + len > n) return cs;
            cs.utf8.emplace_back((const char*)b + p, len);
            p += len;
            break;
        }
        case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18: p += 4; break;
        case 5: case 6: p += 8; i++; break;
        case 7: case 8: case 16: case 19: case 20: p += 2; break;
        case 15: p += 3; break;
        default: return cs;   // unknown tag: stop, keep what we have
        }
    }
    // access, this, super, interfaces
    if (p + 8 > n) return cs;
    p += 6;
    uint16_t ifc = be16(b + p); p += 2 + ifc * 2;
    auto skipMembers = [&](bool methods) -> bool {
        if (p + 2 > n) return false;
        uint16_t c = be16(b + p); p += 2;
        for (uint16_t i = 0; i < c; i++) {
            if (p + 8 > n) return false;
            uint16_t acc = be16(b + p);
            if (methods && (acc & 0x0100)) cs.nativeMethods++;
            uint16_t ac = be16(b + p + 6);
            p += 8;
            for (uint16_t a = 0; a < ac; a++) {
                if (p + 6 > n) return false;
                p += 6 + be32(b + p + 2);
            }
        }
        return true;
    };
    if (skipMembers(false) && skipMembers(true)) cs.ok = true;
    return cs;
}

struct RefRule { const char* ref; const char* needle; };
const RefRule kRefs[] = {
    { ref::DefineClass, "defineClass" },
    { ref::HiddenClass, "defineHiddenClass" },
    { ref::HiddenClass, "defineAnonymousClass" },
    { ref::Unsafe, "sun/misc/Unsafe" },
    { ref::Unsafe, "jdk/internal/misc/Unsafe" },
    { ref::Instrument, "java/lang/instrument/" },
    { ref::Instrument, "retransformClasses" },
    { ref::Instrument, "redefineClasses" },
    { ref::Attach, "com/sun/tools/attach/" },
    { ref::Exec, "java/lang/ProcessBuilder" },
    { ref::LoadLibrary, "loadLibrary" },
    { ref::Jna, "com/sun/jna/" },
    { ref::UrlLoader, "java/net/URLClassLoader" },
    { ref::Reflection, "setAccessible" },
    { ref::Webhook, "discord.com/api/webhooks" },
    { ref::Webhook, "discordapp.com/api/webhooks" },
    { ref::TokenPaths, "Local Storage\\leveldb" },
    { ref::TokenPaths, "Local Storage/leveldb" },
    { ref::TokenPaths, "Login Data" },
    { ref::Base64, "java/util/Base64" },
    { ref::Crypto, "javax/crypto/Cipher" },
    { ref::Robot, "java/awt/Robot" },
    { ref::Mixin, "org/spongepowered/asm/mixin" },
};

// Words that show up in cheat module names. Matched against class names and strings,
// only as whole identifier parts, so "reachable" does not count as "reach".
// Ambiguous words (velocity, reach, freecam, nametags, esp ...) are left out on purpose: plenty of
// legit mods and libraries use them.
const char* kCheatWords[] = {
    "killaura", "aimassist", "aimbot", "autoclicker", "triggerbot", "antiknockback", "antikb",
    "reachhack", "velocityhack", "scaffold", "wallhack", "nofall", "autototem", "crystalaura",
    "anchoraura", "autocrystal", "selfdestruct", "timerhack", "speedhack", "flyhack", "keepsprint",
    "wtap", "jitterclick", "butterflyclick", "cheststealer", "backtrack", "ghostclient", "hitboxexpand",
};

bool camelHas(const std::string& ident, const char* word) {
    // Word boundary is a non-letter or a camelCase hump: "KillAura" has "aura", "Restaurant" does not.
    std::string l = lower(ident);
    size_t wl = strlen(word);
    for (size_t p = l.find(word); p != std::string::npos; p = l.find(word, p + 1)) {
        bool startOk = p == 0 || !isalpha((unsigned char)l[p - 1]) || (isupper((unsigned char)ident[p]) && islower((unsigned char)ident[p - 1]));
        size_t e = p + wl;
        bool endOk = e >= l.size() || !isalpha((unsigned char)l[e]) || isupper((unsigned char)ident[e]);
        if (startOk && endOk) return true;
    }
    return false;
}

} // namespace

const char* cheatWordIn(const std::string& ident) {
    for (auto* w : kCheatWords) if (camelHas(ident, w)) return w;
    return nullptr;
}

namespace {

void readModMeta(const std::string& name, const std::string& text, JarInfo& j) {
    auto jsonStr = [&](const char* key) -> std::string {
        Rx rx((std::string("\"") + key + R"x("\s*:\s*"([^"]{1,120})")x").c_str());
        return rx.group(text, 1);
    };
    if (name == "fabric.mod.json" || name == "quilt.mod.json") {
        j.modLoader = name == "fabric.mod.json" ? "Fabric" : "Quilt";
        j.modId = jsonStr("id");
        j.modName = jsonStr("name");
    } else if (name == "META-INF/mods.toml" || name == "META-INF/neoforge.mods.toml") {
        j.modLoader = name.find("neoforge") != std::string::npos ? "NeoForge" : "Forge";
        static Rx id(R"x(modId\s*=\s*"([^"]{1,80})")x"), dn(R"x(displayName\s*=\s*"([^"]{1,120})")x");
        j.modId = id.group(text, 1);
        j.modName = dn.group(text, 1);
    } else if (name == "mcmod.info") {
        j.modLoader = "Forge (old)";
        j.modId = jsonStr("modid");
        j.modName = jsonStr("name");
    }
}

} // namespace

bool zipLooksLikeJar(const std::wstring& path) {
    ZipFile z(path);
    if (!z.open) return false;
    mz_uint n = mz_zip_reader_get_num_files(&z.zip);
    for (mz_uint i = 0; i < n && i < 20000; i++) {
        std::string e = entryName(&z.zip, i);
        if (iends(e, ".class") || iequals(e, "META-INF/MANIFEST.MF")) return true;
    }
    return false;
}

static void analyzeZip(ZipFile& z, JarInfo& j, int maxClasses, size_t maxBytes, int depth);

JarInfo analyzeJar(const std::wstring& path, int maxClasses, size_t maxBytes) {
    JarInfo j;
    ZipFile z(path);
    if (!z.open) { j.error = "not a readable zip / jar"; return j; }
    analyzeZip(z, j, maxClasses, maxBytes, 0);
    return j;
}

static void listZip(ZipFile& z, std::unordered_set<std::string>& out, int depth) {
    mz_uint n = mz_zip_reader_get_num_files(&z.zip);
    for (mz_uint i = 0; i < n; i++) {
        std::string e = entryName(&z.zip, i);
        if (iends(e, ".class")) {
            e.resize(e.size() - 6);
            if (e.rfind("META-INF/versions/", 0) == 0) {   // multi-release jar: META-INF/versions/17/a/B.class
                size_t s = e.find('/', 18);
                if (s != std::string::npos) e = e.substr(s + 1);
            }
            out.insert(std::move(e));
        } else if (depth < 3 && iends(e, ".jar")) {
            mz_zip_archive_file_stat st{};
            std::string inner;
            if (mz_zip_reader_file_stat(&z.zip, i, &st) && st.m_uncomp_size < (128u << 20) && extract(&z.zip, i, inner, 128u << 20)) {
                ZipFile nz(inner);
                if (nz.open) listZip(nz, out, depth + 1);
            }
        }
    }
}

bool listJarClasses(const std::wstring& path, std::unordered_set<std::string>& out) {
    ZipFile z(path);
    if (!z.open) return false;
    listZip(z, out, 0);
    return true;
}

static void analyzeZip(ZipFile& z, JarInfo& j, int maxClasses, size_t maxBytes, int depth) {
    j.ok = true;
    mz_uint n = mz_zip_reader_get_num_files(&z.zip);
    j.entries = (int)n;
    size_t budget = maxBytes;
    std::set<std::string> seenWords;
    static Rx urlRx(R"(https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]{6,200})");

    for (mz_uint i = 0; i < n; i++) {
        std::string e = entryName(&z.zip, i);
        mz_zip_archive_file_stat st{};
        if (mz_zip_reader_file_stat(&z.zip, i, &st) && st.m_time > 0) {
            Time t = ((Time)st.m_time + 11644473600LL) * kSecond;
            if (t > j.newestEntry) j.newestEntry = t;
        }
        if (e.empty() || e.back() == '/') continue;
        std::string le = lower(e);
        std::string base = fileName(e);

        if (iends(le, ".jar")) j.nestedJars.push_back(e);
        if (iends(le, ".dll") || iends(le, ".so") || iends(le, ".dylib") || iends(le, ".jnilib")) j.nativeLibs.push_back(e);

        if (le == "meta-inf/manifest.mf") {
            std::string m;
            if (extract(&z.zip, i, m, 1 << 20)) {
                for (auto& line : split(replaceAll(m, "\r", ""), '\n')) {
                    size_t c = line.find(':');
                    if (c != std::string::npos && c > 0 && line[0] != ' ') j.manifest[trim(line.substr(0, c))] = trim(line.substr(c + 1));
                }
            }
            continue;
        }
        if (le == "fabric.mod.json" || le == "quilt.mod.json" || le == "meta-inf/mods.toml" || le == "meta-inf/neoforge.mods.toml" || le == "mcmod.info") {
            std::string m;
            if (extract(&z.zip, i, m, 1 << 20)) readModMeta(le == "fabric.mod.json" || le == "quilt.mod.json" || le == "mcmod.info" ? le : e, m, j);
            continue;
        }

        bool isClass = iends(le, ".class");
        if (!isClass) {
            // Small non-class entries: catch PE files renamed to something harmless.
            // Native library names (.so / .dylib / .jnilib) are skipped too: libraries like lz4-java ship their Windows DLL as .so.
            bool nativeName = iends(le, ".dll") || iends(le, ".exe") || iends(le, ".so") || iends(le, ".dylib") || iends(le, ".jnilib");
            if (st.m_uncomp_size >= 64 && st.m_uncomp_size < (16u << 20) && !nativeName && budget > st.m_uncomp_size) {
                std::string head;
                if (st.m_uncomp_size < (1u << 20) && extract(&z.zip, i, head, 1u << 20)) {
                    budget -= head.size();
                    if (looksLikePe((const uint8_t*)head.data(), head.size())) j.hiddenPe.push_back(e);
                }
            }
            continue;
        }

        j.classes++;
        std::string stem = base.substr(0, base.size() - 6);
        if (stem.find('$') == std::string::npos && stem.size() <= 2) j.shortNamedClasses++;

        for (auto* w : kCheatWords) {
            if (seenWords.count(w)) continue;
            if (camelHas(stem, w)) { seenWords.insert(w); j.cheatWords.push_back(std::string(w) + " (class " + e + ")"); }
        }

        if (j.classes > maxClasses || budget < st.m_uncomp_size) continue;
        std::string cls;
        if (!extract(&z.zip, i, cls, 8u << 20)) continue;
        budget -= cls.size();
        ClassScan cs = scanClass(cls);
        j.nativeMethods += cs.nativeMethods;
        if (cs.nativeMethods && !j.refs.count("native methods")) j.refs["native methods"] = e;
        bool execRuntime = false, execName = false;
        for (auto& s : cs.utf8) {
            for (auto& r : kRefs)
                if (!j.refs.count(r.ref) && s.find(r.needle) != std::string::npos) j.refs[r.ref] = e;
            if (s == "java/lang/Runtime") execRuntime = true;
            if (s == "exec") execName = true;
            if (s.size() >= 10 && s.size() < 400 && (s[0] == 'h' || s.find("http") != std::string::npos) && j.urls.size() < 40) {
                std::string u = urlRx.group(s, 0);
                if (!u.empty() && std::find(j.urls.begin(), j.urls.end(), u) == j.urls.end()) j.urls.push_back(u);
            }
            // only short labels made of letters, e.g. "KillAura" or "Auto Clicker" (not "$this$backtrackWhile")
            bool label = s.size() >= 3 && s.size() <= 40 &&
                         std::all_of(s.begin(), s.end(), [](char c) { return isalpha((unsigned char)c) || c == ' ' || c == '-' || c == '_'; });
            if (label) {
                std::string squashed;
                for (char c : s) if (c != ' ' && c != '-' && c != '_') squashed += c;
                for (auto* w : kCheatWords) {
                    if (seenWords.count(w)) continue;
                    // a lower-case start is a method / field name ("backtrackWhile"): only the exact word counts there
                    bool exact = lower(squashed) == w;
                    if (exact || (isupper((unsigned char)squashed[0]) && camelHas(squashed, w) && squashed.size() <= strlen(w) + 8)) {
                        seenWords.insert(w);
                        j.cheatWords.push_back(std::string(w) + " (string \"" + shorten(s, 40) + "\" in " + e + ")");
                    }
                }
            }
        }
        if (execRuntime && execName && !j.refs.count(ref::Exec)) j.refs[ref::Exec] = e;
    }

    // Jars inside the jar (Fabric / Forge jar-in-jar). The loader runs their classes too, so a cheat can sit in one.
    for (auto& nj : j.nestedJars) {
        if (depth >= 2 || budget < (1u << 20)) break;
        int idx = mz_zip_reader_locate_file(&z.zip, nj.c_str(), nullptr, 0);
        mz_zip_archive_file_stat st{};
        std::string inner;
        if (idx < 0 || !mz_zip_reader_file_stat(&z.zip, idx, &st) || st.m_uncomp_size > std::min<size_t>(budget, 128u << 20)) continue;
        if (!extract(&z.zip, idx, inner, 128u << 20)) continue;
        budget -= inner.size();
        ZipFile nz(inner);
        if (!nz.open) continue;
        JarInfo n;
        analyzeZip(nz, n, maxClasses, budget, depth + 1);
        std::string where = " in nested " + fileName(nj);
        for (auto& w : n.cheatWords) j.cheatWords.push_back(w + where);
        for (auto& p : n.hiddenPe) j.hiddenPe.push_back(p + where);
        for (auto& [k, v] : n.refs) if (!j.refs.count(k)) j.refs[k] = v + where;
        for (auto& u : n.urls) if (j.urls.size() < 40) j.urls.push_back(u);
        j.nativeMethods += n.nativeMethods;
    }
}

} // namespace kitty
