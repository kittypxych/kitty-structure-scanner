// Files the game has open (jars, DLLs), the mods folder, and known cheat client names in the game's memory.
#include "scan.h"
#include "common/jar.h"

namespace ss {

namespace {

bool deletedPath(const std::string& p) { return icontains(p, "\\$Extend\\$Deleted\\") || icontains(p, "\\$Recycle.Bin\\"); }

std::string jarSummary(const JarInfo& j) {
    std::string s;
    if (!j.modName.empty() || !j.modId.empty()) s += (j.modName.empty() ? j.modId : j.modName) + (j.modLoader.empty() ? "" : " (" + j.modLoader + " mod)");
    else if (j.manifest.count("Main-Class")) s += "Main-Class " + j.manifest.at("Main-Class");
    if (!s.empty()) s += ", ";
    s += std::to_string(j.classes) + " classes";
    return s;
}

// Adds what is inside a jar. Returns how bad the content looks on its own.
V jarContent(Finding& f, const JarInfo& j) {
    V v = V::None;
    f.field("Inside", jarSummary(j));
    if (!j.cheatWords.empty()) {
        std::vector<std::string> w(j.cheatWords.begin(), j.cheatWords.begin() + std::min<size_t>(8, j.cheatWords.size()));
        f.field("Cheat module names", join(w, "\n"));
        v = V::Suspicious;
    }
    if (!j.hiddenPe.empty()) {
        f.field("Programs hidden inside", join(j.hiddenPe, "\n"));
        v = V::Suspicious;
    }
    if (j.has(ref::Webhook) || j.has(ref::TokenPaths))
        f.note("This jar has Discord webhook / browser token paths in it. That is typical of a token logger (account stealer). "
               "Tell the player, regardless of the SS result.");
    if (j.shortNamedClasses > 50 && j.shortNamedClasses * 2 > j.classes)
        f.note(fmt("%d of %d classes have 1-2 letter names, so the jar is obfuscated. Cheats do this to hide module names; some paid mods do too.",
                   j.shortNamedClasses, j.classes));
    return v;
}

const char* kRecaf = "Open the jar in Recaf or Luyten (on your PC, never run it) and look at the class names and the main / Premain class. "
                     "Search its SHA-256 on virustotal.com.";

} // namespace

void scanJars() {
    C.setStatus("Checking files the game has open", 0.78f);
    std::string modsDir = C.gameDir.empty() ? "" : C.gameDir + (C.gameDir.back() == '\\' ? "" : "\\") + "mods\\";
    std::string modsLower = lower(modsDir);
    std::set<std::string> seen, reported;   // lower-case paths; reported = already a finding from the launch step
    C.out->edit([&](std::vector<Finding*>& all) { for (auto* f : all) if (!f->path.empty()) reported.insert(lower(f->path)); });
    int analyzed = 0;
    DWORD t0 = GetTickCount();

    auto handles = native::fileHandles(C.t.pid);
    for (auto& h : handles) {
        if (C.cancel) return;
        std::string p = u8(h.path);
        std::string pl = lower(p);
        bool jar = iends(pl, ".jar"), dll = iends(pl, ".dll") || iends(pl, ".exe");
        if ((!jar && !dll) || !seen.insert(pl).second) continue;
        if (jar) C.openJars.push_back(p);

        if (deletedPath(p) || !fileExists(h.path)) {
            bool inMods = !modsLower.empty() && pl.rfind(modsLower, 0) == 0;
            V v = jar ? V::Strong : V::Suspicious;
            Finding f = mk("Files", v, 5, std::string(jar ? "Jar" : "Program file") + " the game is using was deleted: " + fileName(p),
                           std::string("The game still has this file open, but it was deleted from the disk. Loading a cheat and then deleting "
                                       "it is a common way to hide it before an SS. ") +
                               (jar ? "Mod updaters can delete an old jar while the game runs; check if a newer version of the same mod sits next to it."
                                    : "JNA / LWJGL temp files are normally deleted only when the game closes, not while it runs."));
            f.path = p;
            f.field("File", p);
            if (inMods) f.field("Was in", "the mods folder");
            f.verify = "System Informer > javaw.exe > Handles tab, filter '" + fileName(p) + "'. A path with $Deleted in it, or one that "
                       "Explorer can't find, is a deleted file. Check the USN Journal for when it was deleted.";
            put(std::move(f));
            continue;
        }
        if (dll || reported.count(pl)) continue;   // DLL files the game reads (LWJGL / JNA natives) are normal; loaded DLLs are checked in the DLL step

        Place k = placeOf(p, C.javaHome);
        bool inMods = !modsLower.empty() && pl.rfind(modsLower, 0) == 0;
        if (k == Place::JavaHome || inMods) continue;   // Java's own files; mods are checked below
        bool library = icontains(pl, "\\libraries\\") || icontains(pl, "\\.m2\\");
        bool risky = riskyPlace(k);
        if (library && !risky) continue;
        if (analyzed >= 400 || GetTickCount() - t0 > 25000) {
            if (risky) {
                Finding f = mk("Files", k == Place::Temp ? V::Check : V::Suspicious, 3,
                               "Game uses a jar from the " + std::string(placeText(k)) + ": " + fileName(p),
                               "The game has a jar open from a place launchers don't use. (Not opened: scan time limit reached.)");
                f.path = p;
                fileFacts(f, p);
                put(std::move(f));
            }
            continue;
        }
        analyzed++;
        JarInfo j = analyzeJar(h.path, 4000);
        Finding f;
        V content = V::None;
        Finding tmp;
        if (j.ok) content = jarContent(tmp, j);
        if (k == Place::Temp && content == V::None) {
            // Mods like Essential unpack their own libraries to Temp and load them from there.
            f = mk("Files", V::None, 2, "Game uses a jar from the Temp folder: " + fileName(p),
                   "Some mods unpack libraries to Temp and load them from there (Essential does). Its classes were read and nothing "
                   "cheat-like was found in it.");
        } else if (risky) {
            f = mk("Files", V::Suspicious, 4, "Game uses a jar from the " + std::string(placeText(k)) + ": " + fileName(p),
                   "The game has this jar open, so its code is loaded or can be loaded. Launchers keep their jars in their own folders, "
                   "not in the " + std::string(placeText(k)) + ".");
        } else if (content != V::None) {
            f = mk("Files", V::Suspicious, 4, "Jar the game uses has cheat module names: " + fileName(p),
                   "The game has this jar open and it contains class names or strings used by cheat modules. A name alone isn't proof; "
                   "open it and see what those classes do.");
        } else {
            continue;
        }
        f.path = p;
        f.fields = tmp.fields;
        f.notes = tmp.notes;
        fileFacts(f, p);
        f.verify = std::string("System Informer > javaw.exe > Handles tab, filter '.jar'. ") + kRecaf;
        put(std::move(f));
    }
    if (handles.empty() && isAdmin())
        put(mk("Files", V::None, 2, "Couldn't list the files the game has open",
               "Windows didn't return the game's open file handles in time. The other checks still ran."));

    // ---- mods folder
    if (modsDir.empty() || !dirExists(wide(modsDir))) return;
    C.setStatus("Reading the mods folder", 0.84f);
    int count = 0, flagged = 0;
    listDir(wide(modsDir), [&](const std::wstring& full, const WIN32_FIND_DATAW& fd) {
        if (C.cancel || (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return;
        std::string p = u8(full);
        if (!iends(p, ".jar") && !iends(p, ".jar.disabled") && !iends(p, ".zip")) return;
        count++;
        Time mod = fromFileTime(fd.ftLastWriteTime), made = fromFileTime(fd.ftCreationTime);
        JarInfo j = analyzeJar(full, 4000);
        Finding tmp;
        V content = j.ok ? jarContent(tmp, j) : V::None;
        bool afterStart = C.t.started && std::max(mod, made) > C.t.started + kMinute;
        bool notJar = j.ok == false && !iends(p, ".zip");
        if (content == V::None && !afterStart && !notJar) return;
        flagged++;
        bool disabled = iends(p, ".disabled");
        Finding f;
        if (content != V::None)
            f = mk("Mods", disabled ? V::Check : V::Suspicious, disabled ? 3 : 4, "Mod has cheat module names: " + u8(fd.cFileName),
                   "This jar in the mods folder contains class names or strings that cheat modules use. A name alone isn't proof; open it "
                   "and look at what those classes do." +
                       std::string(disabled ? " It is renamed to .disabled, so the game didn't load it this time; it is still on the PC." : ""));
        else if (afterStart)
            f = mk("Mods", V::Check, 3, "Mod was added or changed while the game was running: " + u8(fd.cFileName),
                   "Mods are loaded when the game starts. This file was created or changed after that, so the game is not running the version "
                   "on disk now. Swapping a cheat jar for a clean one after the game loaded it is a known bypass; a mod manager updating files "
                   "for next launch is the innocent reason.");
        else
            f = mk("Mods", V::Check, 2, "File in the mods folder is not a real jar: " + u8(fd.cFileName),
                   "It is named like a mod but can't be read as a jar/zip. It may be broken, or something else renamed to look like a mod.");
        f.path = p;
        f.fields = tmp.fields;
        f.notes = tmp.notes;
        f.field("Game started", timeText(C.t.started));
        fileFacts(f, p);
        f.time = std::max(mod, made);
        f.verify = std::string("Open the mods folder, sort by Date modified. ") + kRecaf;
        put(std::move(f));
    });
    Finding f = mk("Mods", V::None, 1, fmt("Mods folder: %d jar%s, %d flagged", count, count == 1 ? "" : "s", flagged), "Every jar in the mods folder was opened and its classes read.");
    f.path = modsDir;
    put(std::move(f));
}

// ================================================================ memory strings

namespace {

struct Needle {
    std::string text;
    const char* client;
    V v;
};

// Package paths of public cheat clients as they sit in Java's class metadata (UTF-8, '/' separated).
// Obfuscated / paid ghost clients rename everything, so a miss here means nothing.
const struct { const char* pkg; const char* client; V v; } kClients[] = {
    { "meteordevelopment/meteorclient", "Meteor Client", V::Suspicious },
    { "net/wurstclient", "Wurst", V::Suspicious },
    { "net/ccbluex/liquidbounce", "LiquidBounce", V::Suspicious },
    { "me/zeroeightsix/kami", "KAMI", V::Suspicious },
    { "org/kamiblue/client", "KAMI Blue", V::Suspicious },
    { "com/lambda/client", "Lambda", V::Suspicious },
    { "me/rigamortis/seppuku", "Seppuku", V::Suspicious },
    { "org/rusherhack", "RusherHack", V::Suspicious },
    { "net/futureclient", "Future", V::Suspicious },
    { "me/deftware/aristois", "Aristois", V::Suspicious },
    { "thunder/hack/", "ThunderHack", V::Suspicious },
    { "keystrokesmod/client/module", "Raven", V::Suspicious },
    { "/combat/KillAura", "a KillAura module", V::Suspicious },
    { "/combat/AimAssist", "an AimAssist module", V::Suspicious },
    { "/combat/AutoClicker", "an AutoClicker module", V::Suspicious },
    { "/combat/TriggerBot", "a TriggerBot module", V::Suspicious },
    { "/combat/Velocity", "a Velocity module", V::Suspicious },
    { "/combat/Reach", "a Reach module", V::Suspicious },
    { "baritone/api/", "Baritone", V::Check },
    { "module/combat/", "a 'combat' module folder", V::Check },
    { "modules/combat/", "a 'combat' module folder", V::Check },
};

uint32_t key4(const uint8_t* p) {
    uint32_t k;
    memcpy(&k, p, 4);
    return (k * 2654435761u) >> 16;
}

struct Hit {
    int count = 0;
    uint64_t first = 0;
    bool native = false, heap = false;
    std::string sample;
};

} // namespace

void scanStrings() {
    C.setStatus("Searching game memory for cheat client names", 0.88f);
    std::vector<Needle> needles;
    for (auto& c : kClients) {
        needles.push_back({ c.pkg, c.client, c.v });
        std::string dotted = c.pkg;
        std::replace(dotted.begin(), dotted.end(), '/', '.');   // java.lang.Class names in the heap use dots
        needles.push_back({ dotted, c.client, c.v });
    }
    // One pass over memory: a 64K-bit filter on the first 4 bytes of every needle, exact compare on a hit.
    std::vector<uint64_t> bits(1024);
    std::vector<std::vector<int>> byKey(65536);
    size_t maxLen = 0;
    for (int i = 0; i < (int)needles.size(); i++) {
        uint32_t k = key4((const uint8_t*)needles[i].text.data());
        bits[k >> 6] |= 1ull << (k & 63);
        byKey[k].push_back(i);
        maxLen = std::max(maxLen, needles[i].text.size());
    }

    // The Java heap is the biggest private reservation that isn't the JIT; scan everything else first
    // (class metadata lives outside it and survives garbage collection).
    std::map<uint64_t, uint64_t> reserve;
    for (auto& r : C.regs)
        if (r.type == MEM_PRIVATE) reserve[r.allocBase] += r.size;
    uint64_t heapBase = 0, heapSize = 0;
    for (auto& [b, s] : reserve)
        if (s > heapSize && s >= (256ull << 20) && !C.inJit(b)) heapBase = b, heapSize = s;

    std::vector<const native::Region*> order;
    for (auto& r : C.regs)
        if (r.committed() && r.type == MEM_PRIVATE && r.readable() && !(r.protect & PAGE_GUARD) && !C.inJit(r.base)) order.push_back(&r);
    std::stable_sort(order.begin(), order.end(), [&](auto* a, auto* b) { return (a->allocBase == heapBase) < (b->allocBase == heapBase); });

    std::map<std::string, Hit> hits;   // client -> hit
    std::map<std::string, V> hitV;
    const size_t chunk = 4 << 20;
    std::vector<uint8_t> buf(chunk + maxLen);
    uint64_t total = 0, budget = 3ull << 30;
    DWORD t0 = GetTickCount();
    bool cut = false;
    for (auto* r : order) {
        if (C.cancel) return;
        if (total >= budget || GetTickCount() - t0 > 30000) { cut = true; break; }
        bool heap = r->allocBase == heapBase;
        for (uint64_t off = 0; off < r->size; off += chunk) {
            size_t want = (size_t)std::min<uint64_t>(chunk + maxLen - 1, r->size - off);
            size_t got = native::readMemory(C.h, r->base + off, buf.data(), want);
            if (got < 4) continue;
            total += got;
            const uint8_t* d = buf.data();
            size_t end = got - 3;
            for (size_t i = 0; i < end; i++) {
                uint32_t k = key4(d + i);
                if (!(bits[k >> 6] & (1ull << (k & 63)))) continue;
                for (int n : byKey[k]) {
                    auto& nd = needles[n];
                    if (i + nd.text.size() > got || memcmp(d + i, nd.text.data(), nd.text.size())) continue;
                    Hit& h = hits[nd.client];
                    if (!h.count++) {
                        h.first = r->base + off + i;
                        // the class path around the hit; Java's names aren't 0-terminated, so module needles stop at their end
                        auto ident = [](uint8_t c) { return isalnum(c) || c == '_' || c == '$' || c == '/' || c == '.'; };
                        size_t a = i, b = i + nd.text.size();
                        while (a > 0 && i - a < 80 && ident(d[a - 1])) a--;
                        if (nd.text[0] != '/' && nd.text.find("/combat/") == std::string::npos && nd.text.find(".combat.") == std::string::npos)
                            while (b < got && b - i < 120 && ident(d[b])) b++;
                        h.sample = std::string((const char*)d + a, b - a);
                    }
                    (heap ? h.heap : h.native) = true;
                    hitV[nd.client] = std::max(hitV[nd.client], nd.v);
                }
            }
        }
    }

    bool namedModule = std::any_of(hits.begin(), hits.end(), [](auto& kv) { return kv.first.rfind("a 'combat'", 0) != 0 && kv.first[0] == 'a'; });
    for (auto& [client, h] : hits) {
        if (namedModule && client.rfind("a 'combat'", 0) == 0) continue;   // already covered by the named module
        V v = hitV[client];
        bool module = client[0] == 'a';   // "a KillAura module" / "an ..." / "a 'combat' ..."
        Finding f = mk("Memory", v, v == V::Suspicious ? 4 : 2,
                       module ? "Game memory has " + std::string(client) : "Game memory has " + std::string(client) + " class names",
                       module ? "A class path like this was found in the game's memory. Cheat clients put their modules in folders like "
                                "combat/KillAura; normal mods don't. It means the class was loaded or its name was read by the game."
                              : "Class names from " + std::string(client) + " (a public cheat client) were found in the game's memory. Java "
                                "keeps the names of classes it loaded, so this usually means the client was loaded in this game session, "
                                "even if its jar is gone now.");
        f.field("Found", h.sample);
        f.field("Times", std::to_string(h.count));
        f.field("First at", addr(h.first));
        f.field("Where", h.native && h.heap ? "class data and Java heap" : h.native ? "class data (outside the Java heap)" : "Java heap only");
        if (!h.native)
            f.note("Only found in the Java heap. The heap also holds text like chat messages and server names, so make sure this isn't "
                   "just someone typing the name.");
        f.verify = "System Informer > javaw.exe > Properties > Memory > Strings (minimum length 10, tick Private and Mapped), then "
                   "filter for '" + shorten(h.sample, 40) + "'.";
        put(std::move(f));
    }
    Finding s = mk("Memory", V::None, 1, fmt("Searched %s of game memory for %zu cheat client names", sizeText(total).c_str(), std::size(kClients)),
                   "Looks for public cheat clients that don't hide their class names. Paid and ghost clients rename everything, so "
                   "nothing found here clears anyone.");
    if (cut) s.note("Stopped early (time or size limit). The Java heap is searched last.");
    put(std::move(s));
}

} // namespace ss
