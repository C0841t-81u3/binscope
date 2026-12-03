#include "binscope/analyzer.hpp"

#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>

static void testEntropy() {
    std::vector<uint8_t> zeros(256, 0);
    assert(binscope::computeEntropy(zeros.data(), zeros.size()) == 0.0);

    std::vector<uint8_t> uniform(256);
    for (int i = 0; i < 256; ++i) uniform[i] = static_cast<uint8_t>(i);
    double e = binscope::computeEntropy(uniform.data(), uniform.size());
    assert(e > 7.99 && e <= 8.01);
}

static void testStrings() {
    std::vector<uint8_t> buf = {'a', 'b', 0, 'H', 'e', 'l', 'l', 'o', 0, 'X', 'Y', 'Z', 'W'};
    auto strs = binscope::extractStrings(buf, 4);
    assert(strs.size() == 2);
    assert(strs[0] == "Hello");
    assert(strs[1] == "XYZW");
}

static void testSyntheticPeAndBoundsSafety() {
    // Minimal synthetic PE32+ with 1 section
    std::vector<uint8_t> pe(0x200, 0);
    pe[0] = 'M'; pe[1] = 'Z';
    uint32_t peOff = 0x80;
    std::memcpy(&pe[0x3C], &peOff, 4);
    pe[peOff] = 'P'; pe[peOff + 1] = 'E'; pe[peOff + 2] = 0; pe[peOff + 3] = 0;
    uint16_t machine = 0x8664;
    uint16_t numSec = 1;
    uint16_t optSize = 112;
    std::memcpy(&pe[peOff + 4], &machine, 2);
    std::memcpy(&pe[peOff + 6], &numSec, 2);
    std::memcpy(&pe[peOff + 20], &optSize, 2);
    uint16_t optMagic = 0x20b;
    std::memcpy(&pe[peOff + 24], &optMagic, 2);

    size_t secOff = peOff + 24 + optSize;
    std::memcpy(&pe[secOff], ".text\0\0\0", 8);
    uint32_t vsize = 0x20, vaddr = 0x1000, rsize = 0x20, roff = 0x180, chars = 0x60000020;
    std::memcpy(&pe[secOff + 8], &vsize, 4);
    std::memcpy(&pe[secOff + 12], &vaddr, 4);
    std::memcpy(&pe[secOff + 16], &rsize, 4);
    std::memcpy(&pe[secOff + 20], &roff, 4);
    std::memcpy(&pe[secOff + 36], &chars, 4);

    auto res = binscope::analyzeBinary(pe);
    assert(res.format == binscope::BinaryFormat::PE64);
    assert(res.sections.size() == 1);
    assert(res.sections[0].name == ".text");
    assert(res.sections[0].flags == "R-X");

    // Truncated ELF must not crash
    std::vector<uint8_t> badElf = {0x7F, 'E', 'L', 'F', 2, 2, 1, 0};
    auto badRes = binscope::analyzeBinary(badElf);
    assert(!badRes.warnings.empty());
}

int main() {
    testEntropy();
    testStrings();
    testSyntheticPeAndBoundsSafety();
    std::cout << "binscope_tests: ALL PASSED\n";
    return 0;
}
