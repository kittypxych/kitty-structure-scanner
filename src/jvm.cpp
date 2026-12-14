#include "jvm.h"
#include "common/pe.h"

namespace kitty::jvm {

uint64_t Vm::ptr(uint64_t a) const { uint64_t v = 0; if (a) native::readMemory(h, a, &v, 8); return v; }
uint32_t Vm::u32(uint64_t a) const { uint32_t v = 0; if (a) native::readMemory(h, a, &v, 4); return v; }
uint16_t Vm::u16(uint64_t a) const { uint16_t v = 0; if (a) native::readMemory(h, a, &v, 2); return v; }
uint8_t Vm::u8at(uint64_t a) const { uint8_t v = 0; if (a) native::readMemory(h, a, &v, 1); return v; }

std::string Vm::cstr(uint64_t a, size_t max) const {
    std::string s;
    if (!a) return s;
    char buf[64];
    while (s.size() < max) {
        size_t n = std::min<size_t>(sizeof(buf), max - s.size());
        if (native::readMemory(h, a + s.size(), buf, n) != n) {
            // the string may end right before an unreadable page: fall back to byte steps
            if (!native::readMemory(h, a + s.size(), buf, 1) || !buf[0]) break;
            s += buf[0];
            continue;
        }
        size_t z = 0;
        while (z < n && buf[z]) z++;
        s.append(buf, z);
        if (z < n) break;
    }
    return s;
}

const Field* Vm::field(const std::string& type, const std::string& name) const {
    auto it = fields.find(type + "::" + name);
    return it == fields.end() ? nullptr : &it->second;
}
int64_t Vm::off(const std::string& type, const std::string& name) const {
    auto* f = field(type, name);
    return f && !f->isStatic ? (int64_t)f->offset : -1;
}
uint64_t Vm::staticAddr(const std::string& type, const std::string& name) const {
    auto* f = field(type, name);
    return f && f->isStatic ? f->address : 0;
}

std::string Vm::symbol(uint64_t sym) const {
    int64_t lo = off("Symbol", "_length"), bo = off("Symbol", "_body");
    if (!sym || lo < 0 || bo < 0) return "";
    uint16_t len = u16(sym + lo);
    if (!len) return "";
    std::string s(len, '\0');
    if (native::readMemory(h, sym + bo, s.data(), len) != len) return "";
    return s;
}

std::string Vm::klassName(uint64_t k) const {
    int64_t no = off("Klass", "_name");
    return k && no >= 0 ? symbol(ptr(k + no)) : "";
}

static bool plausibleName(const std::string& s) {
    if (s.size() < 2) return false;
    for (unsigned char c : s) if (c < 0x20 || c == 0x7F) return false;
    return true;
}

uint64_t Vm::klassOf(uint64_t oop) const {
    if (!oop) return 0;
    // compressed class pointer right after the 8-byte mark word (the default on 64-bit)
    uint32_t nk = u32(oop + 8);
    if (nk) {
        uint64_t k = narrowKlassBase + ((uint64_t)nk << narrowKlassShift);
        if (plausibleName(klassName(k))) return k;
    }
    uint64_t k = ptr(oop + 8);   // -XX:-UseCompressedClassPointers
    if (plausibleName(klassName(k))) return k;
    return 0;
}

bool Vm::open(HANDLE process, uint64_t base, const std::wstring& dllPath, std::string& error) {
    h = process;
    auto pe = PeFile::load(dllPath);
    if (!pe) { error = "could not read jvm.dll"; return false; }
    std::map<std::string, uint64_t> ex;
    for (auto& [n, rva] : pe->exportRvas())
        if (n.rfind("gHotSpotVM", 0) == 0) ex[n] = base + rva;
    auto sym = [&](const char* n) -> uint64_t { auto it = ex.find(n); return it == ex.end() ? 0 : ptr(it->second); };
    auto var = [&](const char* n) -> uint64_t { return ex.count(n) ? ex[n] : 0; };
    if (!var("gHotSpotVMStructs")) { error = "this Java has no vmStructs table (not HotSpot?)"; return false; }

    // structs: typeName, fieldName, typeString, isStatic, offset, address
    {
        uint64_t t = sym("gHotSpotVMStructs"), stride = sym("gHotSpotVMStructEntryArrayStride");
        uint64_t oT = sym("gHotSpotVMStructEntryTypeNameOffset"), oF = sym("gHotSpotVMStructEntryFieldNameOffset"),
                 oS = sym("gHotSpotVMStructEntryTypeStringOffset"), oI = sym("gHotSpotVMStructEntryIsStaticOffset"),
                 oO = sym("gHotSpotVMStructEntryOffsetOffset"), oA = sym("gHotSpotVMStructEntryAddressOffset");
        if (!t || !stride || stride > 256) { error = "vmStructs table not readable"; return false; }
        for (int i = 0; i < 20000; i++) {
            uint64_t e = t + i * stride;
            uint64_t tn = ptr(e + oT);
            if (!tn) break;
            Field f;
            f.isStatic = u32(e + oI) != 0;
            f.offset = ptr(e + oO);
            f.address = ptr(e + oA);
            f.type = cstr(ptr(e + oS), 128);
            fields[cstr(tn, 128) + "::" + cstr(ptr(e + oF), 128)] = f;
        }
    }
    {
        uint64_t t = sym("gHotSpotVMTypes"), stride = sym("gHotSpotVMTypeEntryArrayStride");
        uint64_t oT = sym("gHotSpotVMTypeEntryTypeNameOffset"), oS = sym("gHotSpotVMTypeEntrySizeOffset");
        for (int i = 0; t && stride && stride <= 256 && i < 20000; i++) {
            uint64_t e = t + i * stride, tn = ptr(e + oT);
            if (!tn) break;
            sizes[cstr(tn, 128)] = ptr(e + oS);
        }
    }
    for (auto [tab, so, nameO, valO, sz] : { std::tuple{ "gHotSpotVMIntConstants", "gHotSpotVMIntConstantEntryArrayStride",
                                                         "gHotSpotVMIntConstantEntryNameOffset", "gHotSpotVMIntConstantEntryValueOffset", 4 },
                                             std::tuple{ "gHotSpotVMLongConstants", "gHotSpotVMLongConstantEntryArrayStride",
                                                         "gHotSpotVMLongConstantEntryNameOffset", "gHotSpotVMLongConstantEntryValueOffset", 8 } }) {
        uint64_t t = sym(tab), stride = sym(so), oN = sym(nameO), oV = sym(valO);
        for (int i = 0; t && stride && stride <= 256 && i < 20000; i++) {
            uint64_t e = t + i * stride, n = ptr(e + oN);
            if (!n) break;
            constants[cstr(n, 128)] = sz == 4 ? (int64_t)(int32_t)u32(e + oV) : (int64_t)ptr(e + oV);
        }
    }
    if (fields.size() < 100) { error = "vmStructs table looks empty"; return false; }

    // compressed class pointer decoding (field names changed between Java 8 and 11+)
    for (auto [t, b, s] : { std::tuple{ "CompressedKlassPointers", "_narrow_klass._base", "_narrow_klass._shift" },
                            std::tuple{ "CompressedKlassPointers", "_base", "_shift" },
                            std::tuple{ "Universe", "_narrow_klass._base", "_narrow_klass._shift" } }) {
        if (uint64_t a = staticAddr(t, b)) {
            narrowKlassBase = ptr(a);
            narrowKlassShift = (int)u32(staticAddr(t, s));
            break;
        }
    }
    return true;
}

std::vector<Loader> loaders(const Vm& vm, size_t cap, std::string& error) {
    std::vector<Loader> out;
    uint64_t headA = vm.staticAddr("ClassLoaderDataGraph", "_head");
    int64_t oNext = vm.off("ClassLoaderData", "_next"), oKl = vm.off("ClassLoaderData", "_klasses"),
            oCl = vm.off("ClassLoaderData", "_class_loader"), oLink = vm.off("Klass", "_next_link");
    if (!headA || oNext < 0 || oKl < 0 || oCl < 0 || oLink < 0) { error = "this Java version keeps its class list in an unknown layout"; return out; }
    const Field* clf = vm.field("ClassLoaderData", "_class_loader");
    bool handle = clf && clf->type.find("OopHandle") != std::string::npos;
    int64_t oMirror = -1;
    for (auto n : { "_has_class_mirror_holder", "_is_unsafe_anonymous", "_is_anonymous" })
        if ((oMirror = vm.off("ClassLoaderData", n)) >= 0) break;

    size_t total = 0;
    std::set<uint64_t> seen;
    for (uint64_t cld = vm.ptr(headA); cld && seen.insert(cld).second && seen.size() < 200000; cld = vm.ptr(cld + oNext)) {
        Loader l;
        l.cld = cld;
        uint64_t v = vm.ptr(cld + oCl);
        l.oop = handle ? vm.ptr(v) : v;
        l.boot = l.oop == 0;
        l.mirrorHolder = oMirror >= 0 && vm.u8at(cld + oMirror);
        if (!l.boot) l.type = vm.klassName(vm.klassOf(l.oop));
        std::set<uint64_t> ks;
        for (uint64_t k = vm.ptr(cld + oKl); k && ks.insert(k).second && total < cap; k = vm.ptr(k + oLink)) {
            std::string n = vm.klassName(k);
            if (n.empty() || n[0] == '[') continue;   // array classes add nothing
            l.classes.push_back(std::move(n));
            total++;
        }
        out.push_back(std::move(l));
        if (total >= cap) { error = "stopped after " + std::to_string(cap) + " classes"; break; }
    }
    if (out.empty()) error = "the class list was empty";
    return out;
}

const char* originText(int o) {
    switch (o) {
    case 0: return "default";
    case 1: return "command line";
    case 2: return "environment variable";
    case 3: return "options file";
    case 4: return "changed while running (management API)";
    case 5: return "picked by Java";
    case 6: return "changed while running (attach / jcmd)";
    case 7: return "internal";
    case 8: return "jimage";
    default: return "unknown";
    }
}

std::vector<Flag> flags(const Vm& vm) {
    std::vector<Flag> out;
    std::string T = vm.has("JVMFlag::_name") ? "JVMFlag" : "Flag";
    uint64_t arrA = vm.staticAddr(T, "flags"), numA = vm.staticAddr(T, "numFlags");
    int64_t oName = vm.off(T, "_name"), oAddr = vm.off(T, "_addr"), oFlags = vm.off(T, "_flags"), oType = vm.off(T, "_type");
    auto sz = vm.sizes.find(T);
    if (!arrA || !numA || oName < 0 || oAddr < 0 || oFlags < 0 || oType < 0 || sz == vm.sizes.end() || !sz->second) return out;
    uint64_t arr = vm.ptr(arrA), n = vm.ptr(numA);
    bool typeIsText = vm.field(T, "_type")->type.find("char") != std::string::npos;   // Java 8 stores "bool", "ccstr" ...
    static const char* kTypes[] = { "bool", "int", "uint", "intx", "uintx", "uint64_t", "size_t", "double", "ccstr", "ccstrlist" };
    for (uint64_t i = 0; arr && i < n && i < 5000; i++) {
        uint64_t f = arr + i * sz->second;
        Flag fl;
        fl.name = vm.cstr(vm.ptr(f + oName), 128);
        if (fl.name.empty()) continue;
        fl.origin = vm.u8at(f + oFlags) & 0xF;
        std::string type;
        if (typeIsText) type = vm.cstr(vm.ptr(f + oType), 32);
        else { uint32_t t = vm.u32(f + oType); type = t < std::size(kTypes) ? kTypes[t] : "?"; }
        uint64_t a = vm.ptr(f + oAddr);
        if (type == "bool") fl.value = vm.u8at(a) ? "true" : "false";
        else if (type == "ccstr" || type == "ccstrlist") fl.value = vm.cstr(vm.ptr(a), 512);
        else if (type == "double") fl.value = "(number)";
        else if (type == "int") fl.value = std::to_string((int32_t)vm.u32(a));
        else if (type == "uint") fl.value = std::to_string(vm.u32(a));
        else fl.value = std::to_string((int64_t)vm.ptr(a));
        out.push_back(std::move(fl));
    }
    return out;
}

} // namespace kitty::jvm
