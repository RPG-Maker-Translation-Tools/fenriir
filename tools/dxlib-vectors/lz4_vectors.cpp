// Emits golden vectors for the LZ4 block layer of Wolf's data files, by calling the reference LZ4
// (lz4.c). Wolf compresses with LZ4_compress_default, so that is exactly what gets pinned here.
//
// Build: see build.lua. Run from the repo root; writes into fixtures/.

#include <lz4/lz4.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {
// The two samples the DXA codec vectors use, plus the shapes an LZ4 matcher gets wrong most
// easily: a run shorter than the minimum match, one long run, and the empty input.
std::vector<uint8_t> fill(std::size_t len, uint32_t seed) {
    std::vector<uint8_t> v(len);
    uint32_t s = seed;
    for (auto& b : v) {
        s = s * 1103515245u + 12345u;
        b = static_cast<uint8_t>(s >> 16);
    }
    return v;
}

std::vector<uint8_t> repetitive(std::size_t len) {
    static const char* pattern = "WOLF RPG Editor data block; ";
    std::vector<uint8_t> v(len);
    for (std::size_t i = 0; i < len; i++)
        v[i] = static_cast<uint8_t>(pattern[i % std::strlen(pattern)]);
    return v;
}

void put32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; i++)
        out.push_back(static_cast<uint8_t>(v >> (i * 8)));
}
}  // namespace

int main() {
    struct Sample {
        const char* name;
        std::vector<uint8_t> data;
    };

    std::vector<Sample> samples;
    samples.push_back({ "empty", {} });
    samples.push_back({ "tiny", std::vector<uint8_t>{ 'W', 'O', 'L', 'F' } });
    samples.push_back({ "incompressible", fill(4096, 0xC0DE) });
    samples.push_back({ "repetitive", repetitive(8192) });
    samples.push_back({ "one_long_run", std::vector<uint8_t>(70000, 0x5A) });
    samples.push_back({ "mixed", [] {
        auto v = repetitive(3000);
        auto r = fill(3000, 0x77);
        v.insert(v.end(), r.begin(), r.end());
        auto t = repetitive(3000);
        v.insert(v.end(), t.begin(), t.end());
        return v;
    }() });

    // Per record: u32 rawLen, u32 pressedLen, raw bytes, pressed bytes - the same layout the DXA
    // codec fixtures use, so tests/dxa.rs's reader works on this file too.
    std::vector<uint8_t> out;

    for (const Sample& s : samples) {
        const int bound = LZ4_compressBound(static_cast<int>(s.data.size()));
        std::vector<uint8_t> pressed(static_cast<std::size_t>(bound) + 16);

        const int len = LZ4_compress_default(
            reinterpret_cast<const char*>(s.data.data()),
            reinterpret_cast<char*>(pressed.data()),
            static_cast<int>(s.data.size()),
            bound
        );
        if (len <= 0 && !s.data.empty()) {
            std::fprintf(stderr, "LZ4_compress_default failed on %s\n", s.name);
            return 1;
        }

        std::printf("  %-16s %7zu -> %d\n", s.name, s.data.size(), len);

        put32(out, static_cast<uint32_t>(s.data.size()));
        put32(out, static_cast<uint32_t>(len));
        out.insert(out.end(), s.data.begin(), s.data.end());
        out.insert(out.end(), pressed.begin(), pressed.begin() + len);
    }

    FILE* f = std::fopen("fixtures/lz4.bin", "wb");
    if (!f) {
        std::fprintf(stderr, "cannot open fixtures/lz4.bin\n");
        return 1;
    }
    std::fwrite(out.data(), 1, out.size(), f);
    std::fclose(f);

    f = std::fopen("fixtures/lz4_vectors.txt", "w");
    if (f) {
        std::fprintf(
            f,
            "# LZ4 block vectors, from the reference LZ4_compress_default (lz4.c),\n"
            "# which is what Wolf uses to compress its data files.\n"
            "# Per record: u32 rawLen, u32 pressedLen, raw bytes, pressed bytes.\n"
            "# Samples, in order: empty, tiny(4), incompressible fill(4096,0xC0DE),\n"
            "# repetitive(8192), one_long_run(70000 x 0x5A), mixed(9000).\n"
        );
        std::fprintf(f, "lz4                      %8zu bytes\n", out.size());
        std::fclose(f);
    }

    std::printf("lz4                      %8zu bytes\n", out.size());
    return 0;
}
