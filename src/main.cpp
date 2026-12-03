// binscope — CLI static analyzer for ELF32/64 and PE32/64 binaries

#include "binscope/analyzer.hpp"

#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void printInfo(const binscope::BinaryAnalysis& a) {
    std::cout << "Format        : " << a.formatName << "\n";
    std::cout << "Endianness    : " << a.endianness << "\n";
    std::cout << "Type          : " << a.typeName << "\n";
    std::cout << "Machine       : " << a.machineName << "\n";
    if (!a.subsystem.empty()) std::cout << "Subsystem     : " << a.subsystem << "\n";
    std::cout << "Entry point   : 0x" << std::hex << a.entryPoint << std::dec << "\n";
    if (a.imageBase != 0) std::cout << "Image base    : 0x" << std::hex << a.imageBase << std::dec << "\n";
    std::cout << "File size     : " << a.fileSize << " bytes\n";
    std::cout << "File entropy  : " << std::fixed << std::setprecision(2) << a.overallEntropy
              << (a.overallEntropy > 7.0 ? " [HIGH / POSSIBLY PACKED]" : "") << "\n";
    std::cout.unsetf(std::ios::floatfield);

    for (const auto& w : a.warnings) std::cout << "Warning       : " << w << "\n";

    if (!a.programHeaders.empty()) {
        std::cout << "\nProgram Headers (" << a.programHeaders.size() << "):\n";
        std::cout << std::left << std::setw(14) << "Type" << std::setw(6) << "Flags"
                  << std::setw(14) << "Offset" << std::setw(14) << "VirtAddr"
                  << std::setw(12) << "FileSz" << "MemSz\n";
        for (const auto& ph : a.programHeaders) {
            std::cout << std::left << std::setw(14) << ph.type << std::setw(6) << ph.flags
                      << "0x" << std::hex << std::setw(12) << ph.offset
                      << "0x" << std::setw(12) << ph.vaddr << std::dec
                      << std::setw(12) << ph.filesz << ph.memsz << "\n";
        }
    }

    if (!a.sections.empty()) {
        std::cout << "\nSections (" << a.sections.size() << "):\n";
        std::cout << std::left << std::setw(20) << "Name" << std::setw(12) << "Type"
                  << std::setw(6) << "Flags" << std::setw(12) << "RawSize"
                  << std::setw(14) << "VirtAddr" << "Entropy\n";
        for (const auto& s : a.sections) {
            std::cout << std::left << std::setw(20) << s.name << std::setw(12) << s.type
                      << std::setw(6) << s.flags << std::setw(12) << s.rawSize
                      << "0x" << std::hex << std::setw(12) << s.virtualAddress << std::dec
                      << std::fixed << std::setprecision(2) << s.entropy
                      << (s.entropy > 7.0 ? " [PACKED?]" : "") << "\n";
            std::cout.unsetf(std::ios::floatfield);
        }
    }

    if (!a.imports.empty()) {
        std::cout << "\nPE Imports (" << a.imports.size() << " DLLs):\n";
        for (const auto& imp : a.imports) {
            std::cout << "  " << imp.dllName << " (" << imp.functions.size() << " functions)\n";
            for (const auto& fn : imp.functions) std::cout << "    - " << fn << "\n";
        }
    }

    if (!a.exports.empty()) {
        std::cout << "\nPE Exports (" << a.exports.size() << "):\n";
        for (const auto& exp : a.exports) {
            std::cout << "  [" << exp.ordinal << "] " << exp.name
                      << " @ 0x" << std::hex << exp.rva << std::dec << "\n";
        }
    }

    if (!a.symbols.empty()) {
        std::cout << "\nSymbols (" << a.symbols.size() << " total, showing first 25):\n";
        size_t limit = std::min<size_t>(a.symbols.size(), 25);
        for (size_t i = 0; i < limit; ++i) {
            const auto& sym = a.symbols[i];
            std::cout << "  0x" << std::hex << std::setw(12) << std::setfill('0') << sym.address
                      << std::dec << std::setfill(' ') << "  " << std::left << std::setw(8) << sym.bind
                      << std::setw(8) << sym.type << sym.name << "\n";
        }
    }
}

void printEntropy(const binscope::BinaryAnalysis& a) {
    std::cout << "Overall file entropy: " << std::fixed << std::setprecision(3) << a.overallEntropy << " / 8.000\n\n";
    for (const auto& s : a.sections) {
        int bars = static_cast<int>(s.entropy * 4.0);
        std::string bar(static_cast<size_t>(std::max(0, bars)), '#');
        std::cout << std::left << std::setw(20) << s.name << " "
                  << std::setw(6) << std::fixed << std::setprecision(2) << s.entropy << "  ["
                  << std::setw(32) << bar << "]" << (s.entropy > 7.0 ? " PACKED?" : "") << "\n";
    }
}

void printUsage() {
    std::cout << "binscope — ELF/PE static analyzer\n\n"
                 "Usage:\n"
                 "  binscope info <file>              ELF/PE headers, sections, imports/exports, symbols\n"
                 "  binscope entropy <file>           Per-section Shannon entropy bar chart\n"
                 "  binscope strings <file> [--min N] Printable ASCII strings (default min 4)\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty() || args[0] == "--help" || args[0] == "-h" || args.size() < 2) {
        printUsage();
        return (args.empty() || (args[0] != "--help" && args[0] != "-h")) ? 1 : 0;
    }

    try {
        auto data = binscope::readFile(args[1]);
        if (args[0] == "info") {
            auto analysis = binscope::analyzeBinary(data);
            if (analysis.format == binscope::BinaryFormat::Unknown && analysis.warnings.empty()) {
                std::cerr << "Unrecognized format (not ELF or PE/MZ)\n";
                return 1;
            }
            printInfo(analysis);
        } else if (args[0] == "entropy") {
            auto analysis = binscope::analyzeBinary(data);
            printEntropy(analysis);
        } else if (args[0] == "strings") {
            size_t minLen = 4;
            for (size_t i = 2; i + 1 < args.size(); ++i) {
                if (args[i] == "--min") {
                    long parsed = std::stol(args[i + 1]);
                    if (parsed < 1) throw std::runtime_error("--min must be >= 1");
                    minLen = static_cast<size_t>(parsed);
                }
            }
            for (const auto& s : binscope::extractStrings(data, minLen)) {
                std::cout << s << "\n";
            }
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
