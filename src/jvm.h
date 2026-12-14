// Reads HotSpot's own description of its internals (the vmStructs tables jvm.dll exports for its
// debugger, jhsdb) and uses it to walk the JVM from outside: loaded classes per class loader,
// VM flags and where they were set, JVMTI state. Read-only, nothing is written into the game.
#pragma once
#include "common/kitty.h"
#include "common/native.h"

namespace kitty::jvm {

struct Field {
    uint64_t offset = 0, address = 0;
    bool isStatic = false;
    std::string type;
};

class Vm {
public:
    // base / path of jvm.dll inside the target.
    bool open(HANDLE h, uint64_t base, const std::wstring& dllPath, std::string& error);

    const Field* field(const std::string& type, const std::string& name) const;
    int64_t off(const std::string& type, const std::string& name) const;   // -1 if missing
    uint64_t staticAddr(const std::string& type, const std::string& name) const;   // 0 if missing
    bool has(const std::string& key) const { return fields.count(key) != 0; }

    uint64_t ptr(uint64_t a) const;
    uint32_t u32(uint64_t a) const;
    uint16_t u16(uint64_t a) const;
    uint8_t u8at(uint64_t a) const;
    std::string cstr(uint64_t a, size_t max = 256) const;
    std::string symbol(uint64_t sym) const;   // Symbol* -> text
    uint64_t klassOf(uint64_t oop) const;     // object -> its Klass*
    std::string klassName(uint64_t klass) const;

    HANDLE h = nullptr;
    std::map<std::string, Field> fields;      // "Type::_field"
    std::map<std::string, uint64_t> sizes;    // type -> size
    std::map<std::string, int64_t> constants; // int and long constants
    uint64_t narrowKlassBase = 0;
    int narrowKlassShift = 0;
};

struct Loader {
    uint64_t cld = 0, oop = 0;
    std::string type;          // class name of the loader, "" = bootstrap
    bool boot = false, mirrorHolder = false;
    std::vector<std::string> classes;   // internal names, '/' separated
};
// Every class loader and the classes it defined. Stops after `cap` classes.
std::vector<Loader> loaders(const Vm& vm, size_t cap, std::string& error);

struct Flag {
    std::string name, value;
    int origin = 0;   // 0 default, 1 command line, 2 env var, 3 config file, 4 management, 5 ergonomic, 6 attach, 7 internal
};
std::vector<Flag> flags(const Vm& vm);
const char* originText(int origin);

} // namespace kitty::jvm
