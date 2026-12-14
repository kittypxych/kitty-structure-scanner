#include "pe.h"
#include "jar.h"

namespace kitty {

std::unique_ptr<PeFile> PeFile::load(const std::wstring& path, size_t maxBytes) {
    std::string d;
    if (!readFile(path, d, maxBytes)) return nullptr;
    return parse(std::move(d));
}

std::unique_ptr<PeFile> PeFile::parse(std::string d) {
    if (d.size() < 0x100 || d[0] != 'M' || d[1] != 'Z') return nullptr;
    auto pe = std::make_unique<PeFile>();
    pe->data = std::move(d);
    auto& p = *pe;
    int32_t lfanew = p.at<int32_t>(0x3C);
    if (lfanew < 0x40 || (size_t)lfanew > p.data.size() - 0x108) return nullptr;
    if (p.at<uint32_t>(lfanew) != 0x00004550) return nullptr;
    p.machine = p.at<uint16_t>(lfanew + 4);
    int nsec = p.at<uint16_t>(lfanew + 6);
    p.timeStamp = p.at<uint32_t>(lfanew + 8);
    int optSize = p.at<uint16_t>(lfanew + 20);
    p.dll = (p.at<uint16_t>(lfanew + 22) & 0x2000) != 0;
    size_t opt = lfanew + 24;
    uint16_t magic = p.at<uint16_t>(opt);
    if (magic == 0x20b) p.is64 = true;
    else if (magic != 0x10b) return nullptr;
    p.entry = p.at<uint32_t>(opt + 16);
    p.imageBase = p.is64 ? p.at<uint64_t>(opt + 24) : p.at<uint32_t>(opt + 28);
    p.sizeOfImage = p.at<uint32_t>(opt + 56);
    p.headersSize = p.at<uint32_t>(opt + 60);
    size_t dd = opt + (p.is64 ? 112 : 96);
    int ndirs = (int)std::min<uint32_t>(16, p.at<uint32_t>(dd - 4));
    for (int i = 0; i < ndirs; i++) {
        p.dirRva[i] = p.at<uint32_t>(dd + i * 8);
        p.dirSize[i] = p.at<uint32_t>(dd + i * 8 + 4);
    }
    size_t st = opt + optSize;
    if (nsec <= 0 || nsec > 96 || st + nsec * 40 > p.data.size()) return nullptr;
    for (int i = 0; i < nsec; i++) {
        size_t o = st + i * 40;
        PeSection s;
        s.name.assign(p.data.data() + o, strnlen(p.data.data() + o, 8));
        s.vsize = p.at<uint32_t>(o + 8);
        s.va = p.at<uint32_t>(o + 12);
        s.rawSize = p.at<uint32_t>(o + 16);
        s.raw = p.at<uint32_t>(o + 20);
        s.chars = p.at<uint32_t>(o + 36);
        p.sections.push_back(s);
    }
    return pe;
}

int64_t PeFile::rvaToOffset(uint32_t rva) const {
    for (auto& s : sections) {
        uint32_t span = std::max(s.vsize, s.rawSize);
        if (rva >= s.va && rva < s.va + span) {
            uint32_t into = rva - s.va;
            return into < s.rawSize ? (int64_t)s.raw + into : -1;
        }
    }
    return rva < (sections.empty() ? 0x1000u : sections[0].va) ? (int64_t)rva : -1;
}

const PeSection* PeFile::sectionAt(uint32_t rva) const {
    for (auto& s : sections) if (rva >= s.va && rva < s.va + std::max(s.vsize, s.rawSize)) return &s;
    return nullptr;
}

std::string PeFile::cstr(int64_t off, size_t max) const {
    if (off < 0 || (size_t)off >= data.size()) return {};
    size_t lim = std::min(data.size(), (size_t)off + max);
    size_t e = (size_t)off;
    while (e < lim && data[e]) e++;
    return data.substr((size_t)off, e - (size_t)off);
}

std::vector<std::string> PeFile::exports() const {
    std::vector<std::string> names;
    if (!dirRva[0]) return names;
    int64_t eo = rvaToOffset(dirRva[0]);
    if (eo < 0 || (size_t)eo + 40 > data.size()) return names;
    uint32_t count = std::min<uint32_t>(at<uint32_t>(eo + 24), 60000);
    int64_t no = rvaToOffset(at<uint32_t>(eo + 32));
    if (no < 0) return names;
    for (uint32_t i = 0; i < count && (size_t)no + i * 4 + 4 <= data.size(); i++)
        names.push_back(cstr(rvaToOffset(at<uint32_t>(no + i * 4))));
    return names;
}

std::vector<std::pair<std::string, uint32_t>> PeFile::exportRvas() const {
    std::vector<std::pair<std::string, uint32_t>> out;
    if (!dirRva[0]) return out;
    int64_t eo = rvaToOffset(dirRva[0]);
    if (eo < 0 || (size_t)eo + 40 > data.size()) return out;
    uint32_t nFuncs = std::min<uint32_t>(at<uint32_t>(eo + 20), 60000);
    uint32_t nNames = std::min<uint32_t>(at<uint32_t>(eo + 24), 60000);
    int64_t fo = rvaToOffset(at<uint32_t>(eo + 28)), no = rvaToOffset(at<uint32_t>(eo + 32)), oo = rvaToOffset(at<uint32_t>(eo + 36));
    if (fo < 0 || no < 0 || oo < 0) return out;
    for (uint32_t i = 0; i < nNames; i++) {
        uint16_t ord = at<uint16_t>(oo + i * 2);
        if (ord >= nFuncs) continue;
        uint32_t rva = at<uint32_t>(fo + ord * 4);
        if (rva >= dirRva[0] && rva < dirRva[0] + dirSize[0]) continue;   // forwarder string, not code
        out.emplace_back(cstr(rvaToOffset(at<uint32_t>(no + i * 4))), rva);
    }
    std::sort(out.begin(), out.end(), [](auto& a, auto& b) { return a.second < b.second; });
    return out;
}

std::vector<uint32_t> PeFile::functionStarts() const {
    std::vector<uint32_t> v;
    if (!is64 || !dirRva[3]) return v;
    int64_t o = rvaToOffset(dirRva[3]);
    for (uint32_t i = 0; o >= 0 && i < dirSize[3] / 12 && (size_t)o + 12 <= data.size(); i++, o += 12) v.push_back(at<uint32_t>(o));
    std::sort(v.begin(), v.end());
    return v;
}

std::vector<std::string> PeFile::importedDlls() const {
    std::vector<std::string> v;
    if (!dirRva[1]) return v;
    int64_t io = rvaToOffset(dirRva[1]);
    for (int i = 0; i < 1024 && io >= 0 && (size_t)io + 20 <= data.size(); i++, io += 20) {
        uint32_t nameRva = at<uint32_t>(io + 12);
        if (!nameRva) break;
        v.push_back(cstr(rvaToOffset(nameRva), 260));
    }
    return v;
}

std::vector<uint8_t> PeFile::mappedSection(const PeSection& s, uint64_t loadBase) const {
    uint32_t size = s.vsize ? s.vsize : s.rawSize;
    std::vector<uint8_t> buf(size, 0);
    if (s.raw < data.size()) {
        size_t n = std::min<size_t>(std::min(s.rawSize, size), data.size() - s.raw);
        memcpy(buf.data(), data.data() + s.raw, n);
    }
    int64_t delta = (int64_t)(loadBase - imageBase);
    if (!delta || !dirRva[5]) return buf;
    int64_t ro = rvaToOffset(dirRva[5]);
    int64_t end = ro + dirSize[5];
    while (ro >= 0 && ro + 8 <= end && (size_t)ro + 8 <= data.size()) {
        uint32_t page = at<uint32_t>(ro);
        uint32_t block = at<uint32_t>(ro + 4);
        if (block < 8) break;
        uint32_t entries = (block - 8) / 2;
        for (uint32_t i = 0; i < entries; i++) {
            size_t eo = (size_t)ro + 8 + i * 2;
            if (eo + 2 > data.size()) break;
            uint16_t e = at<uint16_t>(eo);
            int type = e >> 12;
            uint32_t rva = page + (e & 0xFFF);
            if (rva < s.va || rva >= s.va + size) continue;
            size_t o = rva - s.va;
            if (type == 10 && o + 8 <= buf.size()) {
                uint64_t v; memcpy(&v, &buf[o], 8); v += (uint64_t)delta; memcpy(&buf[o], &v, 8);
            } else if (type == 3 && o + 4 <= buf.size()) {
                uint32_t v; memcpy(&v, &buf[o], 4); v += (uint32_t)delta; memcpy(&buf[o], &v, 4);
            }
        }
        ro += block;
    }
    return buf;
}

std::vector<std::pair<uint32_t, uint32_t>> PeFile::loaderWrittenRanges() const {
    std::vector<std::pair<uint32_t, uint32_t>> r;
    if (dirRva[12] && dirSize[12]) r.emplace_back(dirRva[12], dirRva[12] + dirSize[12]);       // IAT
    if (dirRva[10] && dirSize[10]) r.emplace_back(dirRva[10], dirRva[10] + std::max<uint32_t>(dirSize[10], 0x140)); // load config (CFG pointers)
    if (dirRva[13]) {                                                                         // delay-load IATs
        int64_t o = rvaToOffset(dirRva[13]);
        for (int i = 0; i < 256 && o >= 0 && (size_t)o + 32 <= data.size(); i++, o += 32) {
            uint32_t iat = at<uint32_t>(o + 12);
            uint32_t names = at<uint32_t>(o + 16);
            if (!iat) break;
            uint32_t n = 0;
            int64_t no = names ? rvaToOffset(names) : -1;
            while (no >= 0 && (size_t)no + 8 <= data.size() && n < 4096 && (is64 ? at<uint64_t>(no) : at<uint32_t>(no))) { n++; no += is64 ? 8 : 4; }
            r.emplace_back(iat, iat + (n + 1) * (is64 ? 8 : 4));
        }
    }
    return r;
}

bool looksLikePe(const uint8_t* b, size_t n, bool* isDll) {
    if (n < 0x40 || b[0] != 'M' || b[1] != 'Z') return false;
    int32_t lfanew;
    memcpy(&lfanew, b + 0x3C, 4);
    if (lfanew < 0x40 || (size_t)lfanew > n - 0x18) return false;
    if (memcmp(b + lfanew, "PE\0\0", 4) != 0) return false;
    uint16_t machine;
    memcpy(&machine, b + lfanew + 4, 2);
    if (machine != 0x14c && machine != 0x8664 && machine != 0xAA64) return false;
    if (isDll) { uint16_t ch; memcpy(&ch, b + lfanew + 22, 2); *isDll = (ch & 0x2000) != 0; }
    return true;
}

FileKind detectKind(const std::wstring& path, std::string* detail) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FileKind::Unknown;
    uint8_t b[1024];
    DWORD n = 0;
    ReadFile(h, b, sizeof(b), &n, nullptr);
    CloseHandle(h);
    if (n < 4) return FileKind::Unknown;
    if (b[0] == 'M' && b[1] == 'Z') {
        bool dll = false;
        if (looksLikePe(b, n, &dll)) { if (detail) *detail = dll ? "DLL" : "program (.exe)"; return FileKind::Pe; }
        return FileKind::Unknown;
    }
    if (b[0] == 0xCA && b[1] == 0xFE && b[2] == 0xBA && b[3] == 0xBE) { if (detail) *detail = "Java class"; return FileKind::JavaClass; }
    if (b[0] == 'P' && b[1] == 'K' && b[2] == 3 && b[3] == 4) {
        bool jar = zipLooksLikeJar(path);
        if (detail) *detail = jar ? "Java archive (.jar)" : "ZIP archive";
        return jar ? FileKind::Jar : FileKind::Zip;
    }
    if ((b[0] == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G') || (b[0] == 0xFF && b[1] == 0xD8) || (b[0] == 'G' && b[1] == 'I' && b[2] == 'F'))
        return FileKind::Image;
    if (!memcmp(b, "OggS", 4) || !memcmp(b, "RIFF", 4) || !memcmp(b, "ID3", 3)) return FileKind::Audio;
    return FileKind::Unknown;
}

bool extensionFits(FileKind k, const std::string& e) {
    static const std::set<std::string> pe = { ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv", ".com", ".efi", ".mui", ".pyd", ".node", ".ax", ".acm", ".tlb", ".winmd", ".mun", ".tmp", ".bin", ".old", ".bak", ".exe_", ".dll_", ".msi", ".msp", ".vst3", ".aex", ".asi", ".xll", ".api", ".flt", ".ime", ".tsp", ".rll", ".so" };
    static const std::set<std::string> jar = { ".jar", ".zip", ".war", ".ear", ".litemod", ".mcpack", ".apk", ".jmod", ".tmp", ".bak", ".old", ".jar_", ".disabled", ".mrpack" };
    switch (k) {
    case FileKind::Pe: return pe.count(e) > 0;
    case FileKind::Jar: return jar.count(e) > 0;
    case FileKind::JavaClass: return e == ".class";
    default: return true;
    }
}

} // namespace kitty
