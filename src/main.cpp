// binscope — CLI static analyzer for ELF (full) and PE (basic) binaries
// GUI frontend (Dear ImGui) is wired up in CMakeLists.txt behind -DBUILD_GUI=ON
// but not yet implemented — this binary is the working CLI core.

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open file: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

template <typename T>
T readLE(const std::vector<uint8_t>& d, size_t off) {
    T v = 0;
    for (size_t i = 0; i < sizeof(T); ++i) v |= (T)d[off + i] << (8 * i);
    return v;
}

const char* elfMachineName(uint16_t m) {
    switch (m) {
        case 0x03: return "x86";
        case 0x3E: return "x86-64";
        case 0x28: return "ARM";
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

void analyzeElf(const std::vector<uint8_t>& d) {
    bool is64 = d[4] == 2;
    std::cout << "Format        : ELF" << (is64 ? "64" : "32") << "\n";
    std::cout << "Endianness    : " << (d[5] == 1 ? "little" : "big") << "\n";
    uint16_t type = readLE<uint16_t>(d, 16);
    uint16_t machine = readLE<uint16_t>(d, 18);
    std::cout << "Type          : " << elfTypeName(type) << "\n";
    std::cout << "Machine       : " << elfMachineName(machine) << "\n";

    uint64_t entry, shoff, phoff;
    uint16_t shentsize, shnum, shstrndx, phnum;
    if (is64) {
        entry = readLE<uint64_t>(d, 24);
        phoff = readLE<uint64_t>(d, 32);
        shoff = readLE<uint64_t>(d, 40);
        phnum = readLE<uint16_t>(d, 56);
        shentsize = readLE<uint16_t>(d, 58);
        shnum = readLE<uint16_t>(d, 60);
        shstrndx = readLE<uint16_t>(d, 62);
    } else {
        entry = readLE<uint32_t>(d, 24);
        phoff = readLE<uint32_t>(d, 28);
        shoff = readLE<uint32_t>(d, 32);
        phnum = readLE<uint16_t>(d, 44);
        shentsize = readLE<uint16_t>(d, 46);
        shnum = readLE<uint16_t>(d, 48);
        shstrndx = readLE<uint16_t>(d, 50);
    }
    std::cout << "Entry point   : 0x" << std::hex << entry << std::dec << "\n";
    std::cout << "Program hdrs  : " << phnum << " (at 0x" << std::hex << phoff << std::dec << ")\n";
    std::cout << "Section hdrs  : " << shnum << " (at 0x" << std::hex << shoff << std::dec << ")\n";

    if (shnum == 0 || shoff + (size_t)shnum * shentsize > d.size()) return;

    // Section header string table
    size_t shstrOff;
    if (is64) shstrOff = readLE<uint64_t>(d, shoff + (size_t)shstrndx * shentsize + 24);
    else shstrOff = readLE<uint32_t>(d, shoff + (size_t)shstrndx * shentsize + 16);

    std::cout << "\nSections:\n";
    std::cout << std::left << std::setw(20) << "Name" << std::setw(12) << "Size"
               << "Address\n";
    for (uint16_t i = 0; i < shnum; ++i) {
        size_t base = shoff + (size_t)i * shentsize;
        uint32_t nameOff = readLE<uint32_t>(d, base);
        uint64_t addr, size;
        if (is64) {
            addr = readLE<uint64_t>(d, base + 16);
            size = readLE<uint64_t>(d, base + 32);
        } else {
            addr = readLE<uint32_t>(d, base + 12);
            size = readLE<uint32_t>(d, base + 16);
        }
        std::string name;
        for (size_t p = shstrOff + nameOff; p < d.size() && d[p]; ++p) name += (char)d[p];
        std::cout << std::left << std::setw(20) << (name.empty() ? "(null)" : name)
                   << std::setw(12) << size << "0x" << std::hex << addr << std::dec << "\n";
    }
}

void analyzePe(const std::vector<uint8_t>& d) {
    std::cout << "Format        : PE (DOS/Windows)\n";
    uint16_t lastPage = readLE<uint16_t>(d, 2);
    (void)lastPage;
    uint32_t peOff = readLE<uint32_t>(d, 0x3C);
    std::cout << "DOS stub      : " << peOff << " bytes before PE header\n";
    if (peOff + 24 > d.size() || d[peOff] != 'P' || d[peOff + 1] != 'E') {
        std::cout << "(PE header signature not found at expected offset — "
                      "possibly packed/corrupted; full PE parsing is planned)\n";
        return;
    }
    uint16_t machine = readLE<uint16_t>(d, peOff + 4);
    uint16_t numSections = readLE<uint16_t>(d, peOff + 6);
    uint16_t optHeaderSize = readLE<uint16_t>(d, peOff + 20);
    std::cout << "Machine       : 0x" << std::hex << machine << std::dec
               << (machine == 0x8664 ? " (x86-64)" : machine == 0x14c ? " (x86)" : "") << "\n";
    std::cout << "Sections      : " << numSections << "\n";
    std::cout << "OptHeaderSize : " << optHeaderSize << " bytes\n";
    std::cout << "\n(Deep PE section/import table parsing is a planned follow-up — "
                  "this build confirms format + machine + section count.)\n";
}

void printStrings(const std::vector<uint8_t>& d, size_t minLen) {
    std::string cur;
    for (uint8_t c : d) {
        if (std::isprint(c)) {
            cur += (char)c;
        } else {
            if (cur.size() >= minLen) std::cout << cur << "\n";
            cur.clear();
        }
    }
    if (cur.size() >= minLen) std::cout << cur << "\n";
}

void printUsage() {
    std::cout << "binscope — ELF/PE static analyzer\n\n"
                  "Usage:\n"
                  "  binscope info <file>\n"
                  "  binscope strings <file> [--min N]\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.size() < 2) {
        printUsage();
        return 1;
    }
    try {
        auto data = readFile(args[1]);
        if (data.size() < 64) throw std::runtime_error("file too small to be a PE/ELF binary");

        if (args[0] == "info") {
            if (data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
                analyzeElf(data);
            } else if (data[0] == 'M' && data[1] == 'Z') {
                analyzePe(data);
            } else {
                std::cout << "Unrecognized format (not ELF or PE/MZ)\n";
                return 1;
            }
        } else if (args[0] == "strings") {
            size_t minLen = 4;
            for (size_t i = 2; i + 1 < args.size(); ++i)
                if (args[i] == "--min") minLen = std::stoul(args[i + 1]);
            printStrings(data, minLen);
        } else {
            printUsage();
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
