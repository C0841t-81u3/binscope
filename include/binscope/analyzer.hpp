#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace binscope {

enum class BinaryFormat {
    Unknown,
    ELF32,
    ELF64,
    PE32,
    PE64
};

struct SectionInfo {
    std::string name;
    std::string type;
    std::string flags;
    uint64_t virtualAddress = 0;
    uint64_t virtualSize = 0;
    uint64_t fileOffset = 0;
    uint64_t rawSize = 0;
    double entropy = 0.0;
};

struct ProgramHeaderInfo {
    std::string type;
    std::string flags;
    uint64_t offset = 0;
    uint64_t vaddr = 0;
    uint64_t filesz = 0;
    uint64_t memsz = 0;
};

struct SymbolInfo {
    std::string name;
    uint64_t address = 0;
    uint64_t size = 0;
    std::string bind;
    std::string type;
};

struct ImportEntry {
    std::string dllName;
    std::vector<std::string> functions;
};

struct ExportEntry {
    std::string name;
    uint32_t ordinal = 0;
    uint32_t rva = 0;
};

struct BinaryAnalysis {
    BinaryFormat format = BinaryFormat::Unknown;
    std::string formatName = "Unknown";
    std::string endianness = "little";
    std::string typeName;
    std::string machineName;
    std::string subsystem;
    uint64_t entryPoint = 0;
    uint64_t imageBase = 0;
    uint64_t fileSize = 0;
    double overallEntropy = 0.0;
    std::vector<ProgramHeaderInfo> programHeaders;
    std::vector<SectionInfo> sections;
    std::vector<SymbolInfo> symbols;
    std::vector<ImportEntry> imports;
    std::vector<ExportEntry> exports;
    std::vector<std::string> warnings;
};

std::vector<uint8_t> readFile(const std::string& path);
double computeEntropy(const uint8_t* data, size_t len);
BinaryAnalysis analyzeBinary(const std::vector<uint8_t>& data);
std::vector<std::string> extractStrings(const std::vector<uint8_t>& data, size_t minLen = 4);

}  // namespace binscope
