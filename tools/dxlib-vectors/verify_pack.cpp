// Extracts archives that *this crate* packed, using DxLib's own decoders, and writes a manifest
// of what came out.
//
// The rest of the harness runs DxLib as the encoder and this crate as the decoder. This is the
// other direction, and for DXA v5 it is the only verification there is: DXArchive_VER5's encoder
// crashes in a 64-bit Unicode build (see dxa_vectors.cpp), so there is no reference archive to
// compare our v5 output against - only DxLib's willingness to read it.
//
// Inputs come from `cargo run --release --example pack_fixtures`.
//
// Build: see build.lua. Run from the repo root; writes into fixtures/.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#define private public
#include <DXLib/DXArchive.h>
#include <DXLib/DXArchiveVer5.h>
#include <DXLib/DXArchiveVer6.h>
#undef private

namespace fs = std::filesystem;

namespace {
struct Sha256 {
    uint32_t h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    uint8_t buf[64];
    uint64_t len = 0;
    std::size_t buffered = 0;

    static uint32_t ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    void block(const uint8_t* p) {
        static const uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        };

        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = (p[i * 4] << 24) | (p[i * 4 + 1] << 16) | (p[i * 4 + 2] << 8) | p[i * 4 + 3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t v[8];
        std::memcpy(v, h, sizeof(v));

        for (int i = 0; i < 64; i++) {
            uint32_t s1 = ror(v[4], 6) ^ ror(v[4], 11) ^ ror(v[4], 25);
            uint32_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
            uint32_t t1 = v[7] + s1 + ch + k[i] + w[i];
            uint32_t s0 = ror(v[0], 2) ^ ror(v[0], 13) ^ ror(v[0], 22);
            uint32_t mj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            uint32_t t2 = s0 + mj;

            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3] + t1;
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = t1 + t2;
        }

        for (int i = 0; i < 8; i++)
            h[i] += v[i];
    }

    void update(const uint8_t* p, std::size_t n) {
        len += n;
        while (n) {
            std::size_t take = std::min(n, sizeof(buf) - buffered);
            std::memcpy(buf + buffered, p, take);
            buffered += take;
            p += take;
            n -= take;
            if (buffered == sizeof(buf)) {
                block(buf);
                buffered = 0;
            }
        }
    }

    std::string hex() {
        uint64_t bits = len * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0;
        while (buffered != 56)
            update(&zero, 1);
        uint8_t tail[8];
        for (int i = 0; i < 8; i++)
            tail[i] = (uint8_t)(bits >> (56 - i * 8));
        len -= 8;  // the length bytes are not part of the message
        update(tail, 8);

        char out[65];
        for (int i = 0; i < 8; i++)
            std::snprintf(out + i * 8, 9, "%08x", h[i]);
        return std::string(out, 64);
    }
};

std::vector<uint8_t> slurp(const fs::path& path) {
    FILE* f = _wfopen(path.wstring().c_str(), L"rb");
    if (!f)
        return {};
    std::fseek(f, 0, SEEK_END);
    long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    std::vector<uint8_t> v((std::size_t)n);
    if (n)
        std::fread(v.data(), 1, (std::size_t)n, f);
    std::fclose(f);
    return v;
}

std::vector<char> key_of(const char* s) {
    return std::vector<char>(s, s + std::strlen(s) + 1);
}

using DecodeFn = int (*)(TCHAR*, const TCHAR*, const char*);

// Walk the extracted tree and emit "<size> <sha256> <path>", sorted by path.
void manifest(const fs::path& root, const char* outName) {
    std::vector<std::string> lines;

    for (const auto& e : fs::recursive_directory_iterator(root)) {
        if (!e.is_regular_file())
            continue;

        const auto data = slurp(e.path());
        Sha256 sha;
        if (!data.empty())
            sha.update(data.data(), data.size());

        auto rel = fs::relative(e.path(), root).generic_string();
        char line[1024];
        std::snprintf(line, sizeof(line), "%zu %s %s", data.size(), sha.hex().c_str(), rel.c_str());
        lines.push_back(line);
    }

    std::sort(lines.begin(), lines.end(), [](const std::string& a, const std::string& b) {
        return a.substr(a.rfind(' ')) < b.substr(b.rfind(' '));
    });

    char path[512];
    std::snprintf(path, sizeof(path), "fixtures/%s_manifest.txt", outName);
    FILE* f = std::fopen(path, "w");
    std::fprintf(f, "# <size> <sha256> <path>, sorted by path.\n");
    std::fprintf(f, "# Extracted by DxLib's own DecodeArchive from fixtures/%s.bin, which this\n", outName);
    std::fprintf(f, "# crate's packer produced (examples/pack_fixtures.rs).\n");
    for (const auto& l : lines)
        std::fprintf(f, "%s\n", l.c_str());
    std::fclose(f);

    std::printf("%-24s %zu files\n", outName, lines.size());
}

bool verify(const char* name, const char* keyString, DecodeFn decode) {
    const fs::path archive = fs::absolute(fs::path("fixtures") / (std::string(name) + ".bin"));
    if (!fs::exists(archive)) {
        std::fprintf(
            stderr,
            "%ls not found - run: cargo run --release --example pack_fixtures\n",
            archive.wstring().c_str()
        );
        return false;
    }

    const fs::path out = fs::temp_directory_path() / (std::string("fenriir_verify_") + name);
    std::error_code ec;
    fs::remove_all(out, ec);
    fs::create_directories(out, ec);

    const auto key = key_of(keyString);
    const fs::path cwd = fs::current_path();

    std::wstring arc = archive.wstring();
    std::wstring dst = out.wstring();
    const int rc = decode(const_cast<wchar_t*>(arc.c_str()), dst.c_str(), key.data());

    fs::current_path(cwd);

    if (rc < 0) {
        std::fprintf(stderr, "%s: DecodeArchive failed (%d)\n", name, rc);
        return false;
    }

    manifest(out, name);
    return true;
}
}  // namespace

int main() {
    bool ok = true;
    ok &= verify("pack_v5", "fenriir-v5-test-key", &DXArchive_VER5::DecodeArchive);
    ok &= verify("pack_v6", "fenriir-v6-test-key", &DXArchive_VER6::DecodeArchive);
    ok &= verify("pack_v8", "fenriir-v8-test-key", &DXArchive::DecodeArchive);
    return ok ? 0 : 1;
}
