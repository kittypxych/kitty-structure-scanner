// Small PE reader and "what is this file really" detection.
#pragma once
#include "kitty.h"
#include <memory>

namespace kitty {

struct PeSection {
    std::string name;
    uint32_t va = 0, vsize = 0, raw = 0, rawSize = 0, chars = 0;
    bool executable() const { return (chars & 0x20000000) != 0; }
    bool writable() const { return (chars & 0x80000000) != 0; }
};

class PeFile {
public:
    static std::unique_ptr<PeFile> load(const std::wstring& path, size_t maxBytes = 256u << 20);
    static std::unique_ptr<PeFile> parse(std::string data);

    std::string data;
    bool is64 = false;
    bool dll = false;
    uint16_t machine = 0;
    uint64_t imageBase = 0;
    uint32_t sizeOfImage = 0, timeStamp = 0, entry = 0, headersSize = 0;
    std::vector<PeSection> sections;
    uint32_t dirRva[16]{}, dirSize[16]{};

    int64_t rvaToOffset(uint32_t rva) const;
    std::vector<std::string> exports() const;
    std::vector<std::string> importedDlls() const;
    // Named exports with their RVA, sorted by RVA (forwarders left out).
    std::vector<std::pair<std::string, uint32_t>> exportRvas() const;
    // Start RVA of every function listed in the x64 exception directory (.pdata), sorted.
    std::vector<uint32_t> functionStarts() const;
    // Section bytes as the loader places them at loadBase (raw data + base relocations).
    std::vector<uint8_t> mappedSection(const PeSection& s, uint64_t loadBase) const;
    // RVA ranges the loader legitimately writes into inside code sections (IAT, delay IAT, load config).
    std::vector<std::pair<uint32_t, uint32_t>> loaderWrittenRanges() const;
    const PeSection* sectionAt(uint32_t rva) const;

private:
    std::string cstr(int64_t off, size_t max = 512) const;
    template <class T> T at(size_t off) const { T v{}; if (off + sizeof(T) <= data.size()) memcpy(&v, data.data() + off, sizeof(T)); return v; }
};

// True if the buffer starts with a valid MZ/PE header.
bool looksLikePe(const uint8_t* b, size_t n, bool* isDll = nullptr);

enum class FileKind { Unknown, Pe, Zip, Jar, JavaClass, Image, Audio };
FileKind detectKind(const std::wstring& path, std::string* detail = nullptr);
bool extensionFits(FileKind k, const std::string& extLower);

} // namespace kitty
