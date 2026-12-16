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

#include "common.hpp"

#define private public
#include <DXLib/DXArchive.h>
#include <DXLib/DXArchiveVer5.h>
#include <DXLib/DXArchiveVer6.h>
#undef private

namespace fs = std::filesystem;

namespace {
std::vector<uint8_t> slurp(const fs::path& path) {
    FILE* f = _wfopen(path.wstring().c_str(), L"rb");
    if (!f)
        return {};
    std::fseek(f, 0, SEEK_END);
    long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (n <= 0) {
        std::fclose(f);
        return {};
    }
    std::vector<uint8_t> v(static_cast<std::size_t>(n));
    std::fread(v.data(), 1, static_cast<std::size_t>(n), f);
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
        auto path_of = [](const std::string& s) { return s.substr(s.find(' ', s.find(' ') + 1) + 1); };
        return path_of(a) < path_of(b);
    });

    char path[512];
    std::snprintf(path, sizeof(path), "fixtures/%s_manifest.txt", outName);
    FILE* f = std::fopen(path, "w");
    if (!f) {
        std::fprintf(stderr, "cannot open %s for writing\n", path);
        return;
    }
    std::fprintf(f, "# <size> <sha256> <path>, sorted by path.\n");
    std::fprintf(f, "# Extracted by DxLib's own DecodeArchive from fixtures/%s.bin, which this\n", outName);
    std::fprintf(f, "# crate's packer produced (tools/pack_fixtures.rs).\n");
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
    const int rc = decode(arc.data(), dst.c_str(), key.data());

    fs::current_path(cwd);

    if (rc < 0) {
        std::fprintf(stderr, "%s: DecodeArchive failed (%d)\n", name, rc);
        fs::remove_all(out, ec);
        return false;
    }

    manifest(out, name);
    fs::remove_all(out, ec);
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
