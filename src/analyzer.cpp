#include "binscope/analyzer.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace binscope {

namespace {

template <typename T>
bool readInt(const std::vector<uint8_t>& d, size_t off, bool bigEndian, T& out) {
    if (off > d.size() || sizeof(T) > d.size() - off) return false;
    T v = 0;
    if (bigEndian) {
        for (size_t i = 0; i < sizeof(T); ++i) {
            v = static_cast<T>((v << 8) | d[off + i]);
        }
    } else {
        for (size_t i = 0; i < sizeof(T); ++i) {
            v |= static_cast<T>(d[off + i]) << (8 * i);
        }
    }
    out = v;
    return true;
}

std::string readCString(const std::vector<uint8_t>& d, size_t off, size_t maxLen = 512) {
    if (off >= d.size()) return "";
    std::string s;
    size_t limit = std::min(d.size(), off + maxLen);
    for (size_t p = off; p < limit && d[p] != 0; ++p) {
        s += static_cast<char>(d[p]);
    }
    return s;
}

const char* elfMachineName(uint16_t m) {
    switch (m) {
        case 0x03: return "x86";
        case 0x08: return "MIPS";
        case 0x14: return "PowerPC";
        case 0x15: return "PowerPC64";
        case 0x28: return "ARM";
        case 0x3E: return "x86-64";
        case 0xB7: return "AArch64";
        case 0xF3: return "RISC-V";
        default: return "unknown";
    }
}

const char* elfTypeName(uint16_t t) {
    switch (t) {
        case 1: return "REL (relocatable)";
        case 2: return "EXEC (executable)";
        case 3: return "DYN (shared object / PIE)";
        case 4: return "CORE (core dump)";
        default: return "unknown";
    }
}

const char* elfSectionTypeName(uint32_t t) {
    switch (t) {
        case 0: return "NULL";
        case 1: return "PROGBITS";
        case 2: return "SYMTAB";
        case 3: return "STRTAB";
        case 4: return "RELA";
        case 5: return "HASH";
        case 6: return "DYNAMIC";
        case 7: return "NOTE";
        case 8: return "NOBITS";
        case 9: return "REL";
        case 11: return "DYNSYM";
        case 14: return "INIT_ARRAY";
        case 15: return "FINI_ARRAY";
        default: return "OTHER";
    }
}

std::string elfSectionFlags(uint64_t f) {
    std::string s;
    if (f & 0x1) s += 'W';
    if (f & 0x2) s += 'A';
    if (f & 0x4) s += 'X';
    if (s.empty()) s = "-";
    return s;
}

const char* elfPhTypeName(uint32_t t) {
    switch (t) {
        case 0: return "NULL";
        case 1: return "LOAD";
        case 2: return "DYNAMIC";
        case 3: return "INTERP";
        case 4: return "NOTE";
        case 6: return "PHDR";
        case 7: return "TLS";
        case 0x6474e550: return "GNU_EH_FRAME";
        case 0x6474e551: return "GNU_STACK";
        case 0x6474e552: return "GNU_RELRO";
        default: return "OTHER";
    }
}

std::string elfPhFlags(uint32_t f) {
    std::string s;
    s += (f & 4) ? 'R' : '-';
    s += (f & 2) ? 'W' : '-';
    s += (f & 1) ? 'X' : '-';
    return s;
}

const char* peMachineName(uint16_t m) {
    switch (m) {
        case 0x014c: return "x86 (i386)";
        case 0x8664: return "x86-64 (AMD64)";
        case 0x01c0: return "ARM";
        case 0x01c4: return "ARMv7 Thumb-2";
        case 0xaa64: return "ARM64 (AArch64)";
        case 0x5064: return "RISC-V 64";
        default: return "unknown";
    }
}

const char* peSubsystemName(uint16_t s) {
    switch (s) {
        case 1: return "Native";
        case 2: return "Windows GUI";
        case 3: return "Windows CUI (Console)";
        case 10: return "EFI Application";
        default: return "Other";
    }
}

std::string peSectionFlags(uint32_t c) {
    std::string s;
    s += (c & 0x40000000u) ? 'R' : '-';
    s += (c & 0x80000000u) ? 'W' : '-';
    s += (c & 0x20000000u) ? 'X' : '-';
    return s;
}

bool rvaToFileOffset(uint32_t rva, const std::vector<SectionInfo>& secs, size_t& fileOff) {
    for (const auto& s : secs) {
        uint64_t span = std::max(s.virtualSize, s.rawSize);
        if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
            uint64_t delta = rva - s.virtualAddress;
            if (delta < s.rawSize) {
                fileOff = static_cast<size_t>(s.fileOffset + delta);
                return true;
            }
        }
    }
    return false;
}

void analyzeElf(const std::vector<uint8_t>& d, BinaryAnalysis& res) {
    if (d.size() < 52) {
        res.warnings.push_back("ELF file too small for ELF header");
        return;
    }
    bool is64 = (d[4] == 2);
    bool bigEndian = (d[5] == 2);
    if (is64 && d.size() < 64) {
        res.warnings.push_back("ELF64 file truncated (< 64 bytes)");
        return;
    }

    res.format = is64 ? BinaryFormat::ELF64 : BinaryFormat::ELF32;
    res.formatName = is64 ? "ELF64" : "ELF32";
    res.endianness = bigEndian ? "big" : "little";

    uint16_t type = 0, machine = 0;
    readInt(d, 16, bigEndian, type);
    readInt(d, 18, bigEndian, machine);
    res.typeName = elfTypeName(type);
    res.machineName = elfMachineName(machine);

    uint64_t entry = 0, phoff = 0, shoff = 0;
    uint16_t phentsize = 0, phnum = 0, shentsize = 0, shnum = 0, shstrndx = 0;
    if (is64) {
        readInt(d, 24, bigEndian, entry);
        readInt(d, 32, bigEndian, phoff);
        readInt(d, 40, bigEndian, shoff);
        readInt(d, 54, bigEndian, phentsize);
        readInt(d, 56, bigEndian, phnum);
        readInt(d, 58, bigEndian, shentsize);
        readInt(d, 60, bigEndian, shnum);
        readInt(d, 62, bigEndian, shstrndx);
    } else {
        uint32_t e32 = 0, p32 = 0, s32 = 0;
        readInt(d, 24, bigEndian, e32);
        readInt(d, 28, bigEndian, p32);
        readInt(d, 32, bigEndian, s32);
        entry = e32;
        phoff = p32;
        shoff = s32;
        readInt(d, 42, bigEndian, phentsize);
        readInt(d, 44, bigEndian, phnum);
        readInt(d, 46, bigEndian, shentsize);
        readInt(d, 48, bigEndian, shnum);
        readInt(d, 50, bigEndian, shstrndx);
    }
    res.entryPoint = entry;

    // Parse program headers safely
    size_t minPhSize = is64 ? 56 : 32;
    if (phnum > 0 && phentsize >= minPhSize && phoff <= d.size() &&
        static_cast<uint64_t>(phnum) * phentsize <= d.size() - phoff) {
        for (uint16_t i = 0; i < phnum; ++i) {
            size_t base = static_cast<size_t>(phoff + static_cast<uint64_t>(i) * phentsize);
            ProgramHeaderInfo ph;
            uint32_t ptype = 0, pflags = 0;
            readInt(d, base, bigEndian, ptype);
            ph.type = elfPhTypeName(ptype);
            if (is64) {
                readInt(d, base + 4, bigEndian, pflags);
                readInt(d, base + 8, bigEndian, ph.offset);
                readInt(d, base + 16, bigEndian, ph.vaddr);
                readInt(d, base + 32, bigEndian, ph.filesz);
                readInt(d, base + 40, bigEndian, ph.memsz);
            } else {
                uint32_t off32 = 0, va32 = 0, fs32 = 0, ms32 = 0;
                readInt(d, base + 4, bigEndian, off32);
                readInt(d, base + 8, bigEndian, va32);
                readInt(d, base + 16, bigEndian, fs32);
                readInt(d, base + 20, bigEndian, ms32);
                readInt(d, base + 24, bigEndian, pflags);
                ph.offset = off32;
                ph.vaddr = va32;
                ph.filesz = fs32;
                ph.memsz = ms32;
            }
            ph.flags = elfPhFlags(pflags);
            res.programHeaders.push_back(std::move(ph));
        }
    }

    // Parse section headers safely
    size_t minShSize = is64 ? 64 : 40;
    if (shnum == 0 || shentsize < minShSize || shoff > d.size() ||
        static_cast<uint64_t>(shnum) * shentsize > d.size() - shoff) {
        if (shnum > 0) res.warnings.push_back("Section header table out of bounds or truncated");
        return;
    }

    bool hasShstr = (shstrndx > 0 && shstrndx < shnum);
    uint64_t shstrOff = 0, shstrSize = 0;
    if (hasShstr) {
        size_t sbase = static_cast<size_t>(shoff + static_cast<uint64_t>(shstrndx) * shentsize);
        if (is64) {
            readInt(d, sbase + 24, bigEndian, shstrOff);
            readInt(d, sbase + 32, bigEndian, shstrSize);
        } else {
            uint32_t o32 = 0, sz32 = 0;
            readInt(d, sbase + 16, bigEndian, o32);
            readInt(d, sbase + 20, bigEndian, sz32);
            shstrOff = o32;
            shstrSize = sz32;
        }
        if (shstrOff > d.size() || shstrSize > d.size() - shstrOff) {
            hasShstr = false;
            res.warnings.push_back("Section header string table out of bounds");
        }
    }

    struct RawSec {
        uint32_t type = 0;
        uint32_t link = 0;
        uint64_t offset = 0;
        uint64_t size = 0;
        uint64_t entsize = 0;
    };
    std::vector<RawSec> rawSecs(shnum);

    for (uint16_t i = 0; i < shnum; ++i) {
        size_t base = static_cast<size_t>(shoff + static_cast<uint64_t>(i) * shentsize);
        uint32_t nameOff = 0, shType = 0, shLink = 0;
        uint64_t flags = 0, addr = 0, offset = 0, size = 0, entsize = 0;
        readInt(d, base, bigEndian, nameOff);
        readInt(d, base + 4, bigEndian, shType);
        if (is64) {
            readInt(d, base + 8, bigEndian, flags);
            readInt(d, base + 16, bigEndian, addr);
            readInt(d, base + 24, bigEndian, offset);
            readInt(d, base + 32, bigEndian, size);
            readInt(d, base + 40, bigEndian, shLink);
            readInt(d, base + 56, bigEndian, entsize);
        } else {
            uint32_t fl32 = 0, a32 = 0, o32 = 0, sz32 = 0, es32 = 0;
            readInt(d, base + 8, bigEndian, fl32);
            readInt(d, base + 12, bigEndian, a32);
            readInt(d, base + 16, bigEndian, o32);
            readInt(d, base + 20, bigEndian, sz32);
            readInt(d, base + 24, bigEndian, shLink);
            readInt(d, base + 36, bigEndian, es32);
            flags = fl32;
            addr = a32;
            offset = o32;
            size = sz32;
            entsize = es32;
        }
        rawSecs[i] = {shType, shLink, offset, size, entsize};

        SectionInfo sec;
        if (hasShstr && nameOff < shstrSize) {
            sec.name = readCString(d, static_cast<size_t>(shstrOff + nameOff));
        }
        if (sec.name.empty()) sec.name = "(null)";
        sec.type = elfSectionTypeName(shType);
        sec.flags = elfSectionFlags(flags);
        sec.virtualAddress = addr;
        sec.virtualSize = size;
        sec.fileOffset = offset;
        sec.rawSize = (shType == 8) ? 0 : size;  // SHT_NOBITS has no bytes on disk
        if (sec.rawSize > 0 && sec.fileOffset <= d.size() && sec.rawSize <= d.size() - sec.fileOffset) {
            sec.entropy = computeEntropy(d.data() + sec.fileOffset, static_cast<size_t>(sec.rawSize));
        }
        res.sections.push_back(std::move(sec));
    }

    // Parse ELF symbol tables (.symtab / .dynsym)
    for (const auto& rs : rawSecs) {
        if ((rs.type != 2 && rs.type != 11) || rs.entsize == 0 || rs.link >= rawSecs.size()) continue;
        const auto& strSec = rawSecs[rs.link];
        if (rs.offset > d.size() || rs.size > d.size() - rs.offset) continue;
        if (strSec.offset > d.size() || strSec.size > d.size() - strSec.offset) continue;
        size_t minSym = is64 ? 24 : 16;
        if (rs.entsize < minSym) continue;
        size_t count = static_cast<size_t>(rs.size / rs.entsize);
        for (size_t i = 0; i < count; ++i) {
            size_t base = static_cast<size_t>(rs.offset + i * rs.entsize);
            uint32_t stName = 0;
            uint8_t stInfo = 0;
            uint64_t stVal = 0, stSize = 0;
            readInt(d, base, bigEndian, stName);
            if (is64) {
                readInt(d, base + 4, bigEndian, stInfo);
                readInt(d, base + 8, bigEndian, stVal);
                readInt(d, base + 16, bigEndian, stSize);
            } else {
                uint32_t v32 = 0, sz32 = 0;
                readInt(d, base + 4, bigEndian, v32);
                readInt(d, base + 8, bigEndian, sz32);
                readInt(d, base + 12, bigEndian, stInfo);
                stVal = v32;
                stSize = sz32;
            }
            if (stName == 0 || stName >= strSec.size) continue;
            std::string symName = readCString(d, static_cast<size_t>(strSec.offset + stName));
            if (symName.empty()) continue;

            SymbolInfo sym;
            sym.name = std::move(symName);
            sym.address = stVal;
            sym.size = stSize;
            uint8_t bind = stInfo >> 4;
            uint8_t stype = stInfo & 0x0F;
            sym.bind = (bind == 0) ? "LOCAL" : (bind == 1) ? "GLOBAL" : (bind == 2) ? "WEAK" : "OTHER";
            sym.type = (stype == 1) ? "OBJECT" : (stype == 2) ? "FUNC" : (stype == 3) ? "SECTION" : "NOTYPE";
            res.symbols.push_back(std::move(sym));
        }
    }
}

void analyzePe(const std::vector<uint8_t>& d, BinaryAnalysis& res) {
    res.formatName = "PE (DOS/Windows)";
    res.endianness = "little";
    uint32_t peOff = 0;
    if (!readInt(d, 0x3C, false, peOff)) {
        res.warnings.push_back("DOS header truncated (missing e_lfanew)");
        return;
    }
    if (peOff > d.size() || 24 > d.size() - peOff ||
        d[peOff] != 'P' || d[peOff + 1] != 'E' || d[peOff + 2] != 0 || d[peOff + 3] != 0) {
        res.warnings.push_back("Invalid or missing PE\\0\\0 signature at e_lfanew");
        return;
    }

    uint16_t machine = 0, numSections = 0, optHeaderSize = 0, characteristics = 0;
    readInt(d, peOff + 4, false, machine);
    readInt(d, peOff + 6, false, numSections);
    readInt(d, peOff + 20, false, optHeaderSize);
    readInt(d, peOff + 22, false, characteristics);

    res.machineName = peMachineName(machine);
    res.typeName = (characteristics & 0x2000) ? "DLL" : "EXE";

    size_t optOff = peOff + 24;
    bool isPe64 = false;
    uint32_t exportDirRva = 0, exportDirSize = 0;
    uint32_t importDirRva = 0, importDirSize = 0;

    if (optHeaderSize >= 2 && optOff + optHeaderSize <= d.size()) {
        uint16_t optMagic = 0;
        readInt(d, optOff, false, optMagic);
        if (optMagic == 0x20b) {
            isPe64 = true;
            res.format = BinaryFormat::PE64;
            res.formatName = "PE32+ (64-bit)";
        } else if (optMagic == 0x10b) {
            isPe64 = false;
            res.format = BinaryFormat::PE32;
            res.formatName = "PE32 (32-bit)";
        }

        uint32_t epRva = 0;
        readInt(d, optOff + 16, false, epRva);
        res.entryPoint = epRva;

        if (isPe64 && optHeaderSize >= 112) {
            readInt(d, optOff + 24, false, res.imageBase);
            uint16_t subsys = 0;
            readInt(d, optOff + 68, false, subsys);
            res.subsystem = peSubsystemName(subsys);
            uint32_t numRva = 0;
            readInt(d, optOff + 108, false, numRva);
            size_t ddOff = optOff + 112;
            if (numRva >= 1 && ddOff + 8 <= optOff + optHeaderSize) {
                readInt(d, ddOff, false, exportDirRva);
                readInt(d, ddOff + 4, false, exportDirSize);
            }
            if (numRva >= 2 && ddOff + 16 <= optOff + optHeaderSize) {
                readInt(d, ddOff + 8, false, importDirRva);
                readInt(d, ddOff + 12, false, importDirSize);
            }
        } else if (!isPe64 && optHeaderSize >= 96) {
            uint32_t ib32 = 0;
            readInt(d, optOff + 28, false, ib32);
            res.imageBase = ib32;
            uint16_t subsys = 0;
            readInt(d, optOff + 68, false, subsys);
            res.subsystem = peSubsystemName(subsys);
            uint32_t numRva = 0;
            readInt(d, optOff + 92, false, numRva);
            size_t ddOff = optOff + 96;
            if (numRva >= 1 && ddOff + 8 <= optOff + optHeaderSize) {
                readInt(d, ddOff, false, exportDirRva);
                readInt(d, ddOff + 4, false, exportDirSize);
            }
            if (numRva >= 2 && ddOff + 16 <= optOff + optHeaderSize) {
                readInt(d, ddOff + 8, false, importDirRva);
                readInt(d, ddOff + 12, false, importDirSize);
            }
        }
    }

    // Parse PE sections (40 bytes each)
    size_t secTableOff = optOff + optHeaderSize;
    for (uint16_t i = 0; i < numSections; ++i) {
        size_t base = secTableOff + static_cast<size_t>(i) * 40;
        if (base + 40 > d.size()) {
            res.warnings.push_back("PE section table truncated");
            break;
        }
        SectionInfo sec;
        char nameBuf[9] = {};
        std::memcpy(nameBuf, d.data() + base, 8);
        sec.name = std::string(nameBuf);
        if (sec.name.empty()) sec.name = "(unnamed)";

        uint32_t vsize = 0, vaddr = 0, rsize = 0, roff = 0, chars = 0;
        readInt(d, base + 8, false, vsize);
        readInt(d, base + 12, false, vaddr);
        readInt(d, base + 16, false, rsize);
        readInt(d, base + 20, false, roff);
        readInt(d, base + 36, false, chars);

        sec.virtualSize = vsize;
        sec.virtualAddress = vaddr;
        sec.rawSize = rsize;
        sec.fileOffset = roff;
        sec.flags = peSectionFlags(chars);
        sec.type = (chars & 0x20) ? "CODE" : (chars & 0x40) ? "IDATA" : (chars & 0x80) ? "UDATA" : "DATA";
        if (rsize > 0 && roff <= d.size() && rsize <= d.size() - roff) {
            sec.entropy = computeEntropy(d.data() + roff, rsize);
        }
        res.sections.push_back(std::move(sec));
    }

    // Parse PE Import Directory Table
    if (importDirRva != 0 && importDirSize > 0) {
        size_t impOff = 0;
        if (rvaToFileOffset(importDirRva, res.sections, impOff)) {
            for (size_t descOff = impOff; descOff + 20 <= d.size(); descOff += 20) {
                uint32_t origFirstThunk = 0, nameRva = 0, firstThunk = 0;
                readInt(d, descOff, false, origFirstThunk);
                readInt(d, descOff + 12, false, nameRva);
                readInt(d, descOff + 16, false, firstThunk);
                if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;

                size_t dllNameOff = 0;
                if (!rvaToFileOffset(nameRva, res.sections, dllNameOff)) continue;
                ImportEntry entry;
                entry.dllName = readCString(d, dllNameOff);

                uint32_t thunkRva = origFirstThunk ? origFirstThunk : firstThunk;
                size_t thunkOff = 0;
                if (thunkRva != 0 && rvaToFileOffset(thunkRva, res.sections, thunkOff)) {
                    size_t step = isPe64 ? 8 : 4;
                    for (size_t t = thunkOff; t + step <= d.size(); t += step) {
                        uint64_t val = 0;
                        if (isPe64) {
                            readInt(d, t, false, val);
                        } else {
                            uint32_t v32 = 0;
                            readInt(d, t, false, v32);
                            val = v32;
                        }
                        if (val == 0) break;
                        bool isOrdinal = isPe64 ? ((val & (1ULL << 63)) != 0) : ((val & (1ULL << 31)) != 0);
                        if (isOrdinal) {
                            entry.functions.push_back("Ordinal#" + std::to_string(val & 0xFFFF));
                        } else {
                            size_t hintNameOff = 0;
                            if (rvaToFileOffset(static_cast<uint32_t>(val & 0x7FFFFFFF), res.sections, hintNameOff) &&
                                hintNameOff + 2 < d.size()) {
                                entry.functions.push_back(readCString(d, hintNameOff + 2));
                            }
                        }
                    }
                }
                res.imports.push_back(std::move(entry));
            }
        }
    }

    // Parse PE Export Directory Table
    if (exportDirRva != 0 && exportDirSize > 0) {
        size_t expOff = 0;
        if (rvaToFileOffset(exportDirRva, res.sections, expOff) && expOff + 40 <= d.size()) {
            uint32_t ordinalBase = 0, numFuncs = 0, numNames = 0;
            uint32_t addrFuncsRva = 0, addrNamesRva = 0, addrOrdsRva = 0;
            readInt(d, expOff + 16, false, ordinalBase);
            readInt(d, expOff + 20, false, numFuncs);
            readInt(d, expOff + 24, false, numNames);
            readInt(d, expOff + 28, false, addrFuncsRva);
            readInt(d, expOff + 32, false, addrNamesRva);
            readInt(d, expOff + 36, false, addrOrdsRva);

            size_t funcsOff = 0, namesOff = 0, ordsOff = 0;
            if (rvaToFileOffset(addrFuncsRva, res.sections, funcsOff) &&
                rvaToFileOffset(addrNamesRva, res.sections, namesOff) &&
                rvaToFileOffset(addrOrdsRva, res.sections, ordsOff)) {
                for (uint32_t i = 0; i < numNames; ++i) {
                    uint32_t fnNameRva = 0;
                    uint16_t ordIdx = 0;
                    if (!readInt(d, namesOff + i * 4, false, fnNameRva)) break;
                    if (!readInt(d, ordsOff + i * 2, false, ordIdx)) break;
                    uint32_t fnRva = 0;
                    if (ordIdx < numFuncs) readInt(d, funcsOff + ordIdx * 4, false, fnRva);
                    size_t fnNameOff = 0;
                    std::string fnName = rvaToFileOffset(fnNameRva, res.sections, fnNameOff)
                                             ? readCString(d, fnNameOff)
                                             : "(unnamed)";
                    res.exports.push_back({std::move(fnName), ordinalBase + ordIdx, fnRva});
                }
            }
        }
    }
}

}  // namespace

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open file: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

double computeEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    std::array<size_t, 256> freq{};
    for (size_t i = 0; i < len; ++i) freq[data[i]]++;
    double entropy = 0.0;
    double total = static_cast<double>(len);
    for (size_t count : freq) {
        if (count == 0) continue;
        double p = static_cast<double>(count) / total;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

BinaryAnalysis analyzeBinary(const std::vector<uint8_t>& data) {
    BinaryAnalysis res;
    res.fileSize = data.size();
    res.overallEntropy = computeEntropy(data.data(), data.size());

    if (data.size() >= 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
        analyzeElf(data, res);
    } else if (data.size() >= 2 && data[0] == 'M' && data[1] == 'Z') {
        analyzePe(data, res);
    }
    return res;
}

std::vector<std::string> extractStrings(const std::vector<uint8_t>& data, size_t minLen) {
    if (minLen == 0) minLen = 1;
    std::vector<std::string> out;
    std::string cur;
    for (uint8_t c : data) {
        if (std::isprint(c)) {
            cur += static_cast<char>(c);
        } else {
            if (cur.size() >= minLen) out.push_back(cur);
            cur.clear();
        }
    }
    if (cur.size() >= minLen) out.push_back(cur);
    return out;
}

}  // namespace binscope
