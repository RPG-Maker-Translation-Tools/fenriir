// Emits golden vectors for the DXA archive container, by calling DxLib's own
// code: the two KeyCreate variants, CRC32, the LZSS codec, the Huffman codec,
// and whole archives built from a synthetic tree, with their extraction manifests.
//
// `#define private public` is a deliberate hack: DXArchive keeps Encode/Decode/
// KeyCreate/HashCRC32 private, and reaching them is the whole point here.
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
#include <windows.h>

#define private public
#include <DXLib/DXArchive.h>
#include <DXLib/DXArchiveVer5.h>
#include <DXLib/DXArchiveVer6.h>
#undef private

#include <DXLib/Huffman.h>

namespace fs = std::filesystem;

namespace {
FILE* g_log = nullptr;
const char* g_only = nullptr;  // when set, gen_archives builds only this target

void dump(const char* name, const void* data, std::size_t len, const char* desc) {
    char path[512];
    std::snprintf(path, sizeof(path), "fixtures/%s.bin", name);

    FILE* f = std::fopen(path, "wb");
    if (!f) {
        std::fprintf(stderr, "cannot open %s\n", path);
        std::exit(1);
    }
    std::fwrite(data, 1, len, f);
    std::fclose(f);

    std::fprintf(g_log, "%-24s %8zu bytes  %s\n", name, len, desc);
    std::printf("%-24s %8zu bytes\n", name, len);
    std::fflush(stdout);
}

std::vector<uint8_t> fill(std::size_t len, uint32_t seed) {
    std::vector<uint8_t> v(len);
    uint32_t s = seed;
    for (auto& b : v) {
        s = s * 1103515245u + 12345u;
        b = static_cast<uint8_t>(s >> 16);
    }
    return v;
}

// A buffer with long repeats, so the LZ and Huffman coders actually have work to do.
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

// ------------------------------------------------------------- SHA-256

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
            uint32_t S1 = ror(v[4], 6) ^ ror(v[4], 11) ^ ror(v[4], 25);
            uint32_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
            uint32_t temp1 = v[7] + S1 + ch + k[i] + w[i];
            uint32_t S0 = ror(v[0], 2) ^ ror(v[0], 13) ^ ror(v[0], 22);
            uint32_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            uint32_t temp2 = S0 + maj;

            v[7] = v[6];
            v[6] = v[5];
            v[5] = v[4];
            v[4] = v[3] + temp1;
            v[3] = v[2];
            v[2] = v[1];
            v[1] = v[0];
            v[0] = temp1 + temp2;
        }

        for (int i = 0; i < 8; i++)
            h[i] += v[i];
    }

    void update(const uint8_t* p, std::size_t n) {
        len += n;
        while (n) {
            std::size_t take = std::min(n, 64 - buffered);
            std::memcpy(buf + buffered, p, take);
            buffered += take;
            p += take;
            n -= take;
            if (buffered == 64) {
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
        uint8_t lenb[8];
        for (int i = 0; i < 8; i++)
            lenb[i] = static_cast<uint8_t>(bits >> (56 - i * 8));
        update(lenb, 8);

        std::string out;
        char tmp[9];
        for (uint32_t x : h) {
            std::snprintf(tmp, sizeof(tmp), "%08x", x);
            out += tmp;
        }
        return out;
    }
};

// ----------------------------------------------------------- key / crc

// No empty string here: DXArchive_VER5::KeyCreate("") loops forever, because its
// tiling loop is `for (i = 0; i + Len <= 12; i += Len)` with Len == 0. Ports must
// not reproduce that; they should return the unmodified default instead.
// "DXBDXARC" is DxLib's own DefaultKeyString, which DecodeArchive substitutes for
// a NULL key - so passing it explicitly covers the NULL path too.
const char* KEY_STRINGS[] = {
    "a", "abc", "DXBDXARC", "WLFRPrO!p(;s5((8P@((UFWlu$#5(=", "nGui9('&1=@3#a", "Ph=X3^]o2A(,1=@3#a",
};

void gen_keys() {
    std::vector<uint8_t> v8;
    std::vector<uint8_t> v5;
    std::vector<uint8_t> v6;

    for (const char* s : KEY_STRINGS) {
        unsigned char k8[DXA_KEY_BYTES];
        DXArchive::KeyCreate(s, std::strlen(s), k8);
        v8.insert(v8.end(), k8, k8 + sizeof(k8));

        unsigned char k5[DXA_KEYSTR_LENGTH_VER5];
        DXArchive_VER5::KeyCreate(s, k5);
        v5.insert(v5.end(), k5, k5 + sizeof(k5));

        unsigned char k6[DXA_KEYSTR_LENGTH_VER6];
        DXArchive_VER6::KeyCreate(s, k6);
        v6.insert(v6.end(), k6, k6 + sizeof(k6));
    }

    dump("dxa_keycreate_v8", v8.data(), v8.size(), "DXArchive::KeyCreate for 6 key strings, 7 bytes each");
    dump("dxa_keycreate_v5", v5.data(), v5.size(), "DXArchive_VER5::KeyCreate for the same 6, 12 bytes each");
    dump("dxa_keycreate_v6", v6.data(), v6.size(), "DXArchive_VER6::KeyCreate for the same 6, 12 bytes each");

    std::vector<uint8_t> crc;
    for (uint32_t seed = 1; seed <= 3; seed++) {
        const auto data = fill(1000, seed);
        put32(crc, DXArchive::HashCRC32(data.data(), data.size()));
    }
    put32(crc, DXArchive::HashCRC32("", 0));
    dump("dxa_crc32", crc.data(), crc.size(), "HashCRC32 over fill(1000, 1..3) then the empty input, u32 LE");
}

// ------------------------------------------------------------ codecs

struct Sample {
    const char* name;
    std::vector<uint8_t> data;
};

std::vector<Sample> codec_samples() {
    std::vector<Sample> s;
    s.push_back({ "incompressible", fill(4096, 0xC0DE) });
    s.push_back({ "repetitive", repetitive(8192) });
    return s;
}

void gen_codecs() {
    // Each record: u32 originalLen, u32 pressedLen, original bytes, pressed bytes.
    std::vector<uint8_t> lz;
    std::vector<uint8_t> hf;

    for (const Sample& s : codec_samples()) {
        std::printf("  codec sample: %s (%zu bytes)\n", s.name, s.data.size());
        std::fflush(stdout);
        std::vector<uint8_t> pressed(s.data.size() * 4 + 65536);

        const int lzLen = DXArchive::Encode(
            const_cast<uint8_t*>(s.data.data()),
            static_cast<u32>(s.data.size()),
            pressed.data(),
            false,
            false
        );
        put32(lz, static_cast<uint32_t>(s.data.size()));
        put32(lz, static_cast<uint32_t>(lzLen));
        lz.insert(lz.end(), s.data.begin(), s.data.end());
        lz.insert(lz.end(), pressed.begin(), pressed.begin() + lzLen);

        // Huffman_Encode with a NULL destination reports the size it needs.
        const u64 huffNeeded = Huffman_Encode(const_cast<uint8_t*>(s.data.data()), s.data.size(), nullptr);

        std::vector<uint8_t> huff(huffNeeded + 4096);
        const u64 hfLen = Huffman_Encode(const_cast<uint8_t*>(s.data.data()), s.data.size(), huff.data());
        put32(hf, static_cast<uint32_t>(s.data.size()));
        put32(hf, static_cast<uint32_t>(hfLen));
        hf.insert(hf.end(), s.data.begin(), s.data.end());
        hf.insert(hf.end(), huff.begin(), huff.begin() + hfLen);
    }

    dump(
        "dxa_lzss",
        lz.data(),
        lz.size(),
        "DXArchive::Encode over 2 samples (incompressible fill(4096,0xC0DE), repetitive 8192); "
        "per record: u32 rawLen, u32 pressedLen, raw bytes, pressed bytes"
    );
    dump("dxa_huffman", hf.data(), hf.size(), "Huffman_Encode over the same 2 samples, same record layout");
}

// ---------------------------------------------------------- manifest

using DecodeFn = int (*)(TCHAR*, const TCHAR*, const char*);

void manifest_of(const fs::path& archive, const std::vector<char>& key, DecodeFn decode, const char* outName) {
    std::printf("%s: key %zu bytes\n", outName, key.size());
    std::fflush(stdout);

    const fs::path out = fs::temp_directory_path() / "fenriir_manifest";
    std::error_code ec;
    fs::remove_all(out, ec);
    fs::create_directories(out, ec);

    const fs::path cwd = fs::current_path();
    std::wstring arc = fs::absolute(archive).wstring();

    std::printf("manifest: extracting %ls\n     into %ls\n", arc.c_str(), out.c_str());
    std::fflush(stdout);

    if (!fs::exists(arc)) {
        std::fprintf(stderr, "archive not found: %ls\n", arc.c_str());
        std::exit(1);
    }

    fs::current_path(out);
    const int rc = decode(arc.data(), L"", key.data());
    fs::current_path(cwd);

    std::printf("manifest: DecodeArchive -> %d\n", rc);
    std::fflush(stdout);

    if (rc < 0) {
        std::fprintf(stderr, "DecodeArchive failed (%d) for %ls\n", rc, arc.c_str());
        std::exit(1);
    }

    std::vector<std::pair<std::string, std::string>> rows;
    for (const auto& entry : fs::recursive_directory_iterator(out)) {
        if (!entry.is_regular_file())
            continue;

        FILE* f = _wfopen(entry.path().wstring().c_str(), L"rb");
        if (!f) {
            std::fprintf(stderr, "cannot read %ls\n", entry.path().c_str());
            std::exit(1);
        }

        Sha256 sha;
        std::vector<uint8_t> chunk(1 << 20);
        std::size_t n;
        uint64_t size = 0;
        while ((n = std::fread(chunk.data(), 1, chunk.size(), f)) > 0) {
            sha.update(chunk.data(), n);
            size += n;
        }
        std::fclose(f);

        // Relative path, forward slashes, UTF-8. It must be u8string(): these archives are
        // full of Japanese filenames, and path::string() throws trying to narrow them.
        const auto relU8 = fs::relative(entry.path(), out).u8string();
        std::string rel(reinterpret_cast<const char*>(relU8.data()), relU8.size());
        for (char& c : rel)
            if (c == '\\')
                c = '/';

        char line[64];
        std::snprintf(line, sizeof(line), "%llu ", static_cast<unsigned long long>(size));
        rows.emplace_back(rel, line + sha.hex());
    }

    std::sort(rows.begin(), rows.end());

    char mfPath[256];
    std::snprintf(mfPath, sizeof(mfPath), "fixtures/%s.txt", outName);
    FILE* mf = std::fopen(mfPath, "w");
    std::fprintf(mf, "# <size> <sha256> <path>, sorted by path.\n");
    std::fprintf(mf, "# Source: %ls\n", fs::path(arc).filename().c_str());
    for (const auto& [path, meta] : rows)
        std::fprintf(mf, "%s %s\n", meta.c_str(), path.c_str());
    std::fclose(mf);

    fs::remove_all(out, ec);

    std::printf("%-24s %8zu entries\n", outName, rows.size());
    std::fprintf(
        g_log,
        "%-24s %8zu entries  extraction of %ls\n",
        outName,
        rows.size(),
        fs::path(arc).filename().c_str()
    );
}

// ------------------------------------------------- synthetic archives

// A small tree, encoded into a v5, a v6 and a v8 archive so the Rust reader can be checked
// against all three generations. No real v1-v6 Wolf game is on hand, so DxLib's own encoder
// stands in for one.
void write_file(const fs::path& path, const std::vector<uint8_t>& data) {
    fs::create_directories(path.parent_path());
    FILE* f = _wfopen(path.wstring().c_str(), L"wb");
    if (!f) {
        std::fprintf(stderr, "cannot write %ls\n", path.c_str());
        std::exit(1);
    }
    if (!data.empty())
        std::fwrite(data.data(), 1, data.size(), f);
    std::fclose(f);
}

// DxLib stores each file's and directory's creation, access and write times in the archive, and a
// freshly written tree has the time it was written. Pinning them makes the archives - and the
// fixtures made from them - the same bytes on every run.
void pin_times(const fs::path& root) {
    // 2020-01-01T00:00:00Z as a Win32 FILETIME.
    const uint64_t fixed = 132223104000000000ULL;
    FILETIME time;
    time.dwLowDateTime = static_cast<DWORD>(fixed);
    time.dwHighDateTime = static_cast<DWORD>(fixed >> 32);

    auto pin = [&](const fs::path& path) {
        // FILE_FLAG_BACKUP_SEMANTICS is what lets a directory be opened.
        HANDLE handle = CreateFileW(
            path.c_str(),
            FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            nullptr
        );
        if (handle == INVALID_HANDLE_VALUE || !SetFileTime(handle, &time, &time, &time)) {
            std::fprintf(stderr, "cannot pin the times of %ls\n", path.c_str());
            std::exit(1);
        }
        CloseHandle(handle);
    };

    // Listing a directory moves its access time, so list everything first and pin afterwards.
    std::vector<fs::path> all{ root };
    for (const auto& entry : fs::recursive_directory_iterator(root))
        all.push_back(entry.path());
    for (const auto& path : all)
        pin(path);
}

fs::path build_tree() {
    const fs::path root = fs::temp_directory_path() / "fenriir_tree";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root);

    // Mixed sizes and compressibility, nested directories, and mixed-case names - which matter,
    // because v8 derives a per-file key from the uppercased name and its parents'.
    write_file(root / "a.txt", repetitive(37));
    write_file(root / "MixedCase.Dat", fill(1500, 0x101));
    write_file(root / "incompressible.bin", fill(4096, 0xC0DE));
    write_file(root / "repeat.bin", repetitive(30000));
    write_file(root / "empty.bin", {});

    // Long enough to exercise the split-Huffman path, whose two ends are coded and whose middle
    // is stored raw.
    write_file(root / "big.bin", repetitive(80000));

    write_file(root / "sub" / "nested.txt", repetitive(500));
    write_file(root / "sub" / "deep" / "deep.bin", fill(2000, 0x202));

    // Carries Wolf's anti-extraction notice, which v8 strips back off and v5/v6 leave alone.
    {
        static const char notice[] = "Extracting data from encrypted files violates the guidelines.";
        std::vector<uint8_t> data(notice, notice + sizeof(notice));  // sizeof includes the NUL
        const auto body = repetitive(700);
        data.insert(data.end(), body.begin(), body.end());
        write_file(root / "game.dat", data);
    }

    pin_times(root);
    return root;
}

std::vector<char> key_of(const char* s) {
    return std::vector<char>(s, s + std::strlen(s) + 1);
}

void gen_archives() {
    std::printf("archives: building tree...\n");
    std::fflush(stdout);
    const fs::path tree = build_tree();
    const fs::path dir = fs::temp_directory_path() / "fenriir_archives";

    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir);

    struct Target {
        const char* name;
        const char* key;
        int (*encode)(const fs::path&, const fs::path&, const char*);
        DecodeFn decode;
    };

    const Target targets[] = {
        // No dxa_v5 target. DXArchive_VER5::EncodeArchive crashes in a 64-bit Unicode build;
        // its DirectoryEncode still assumes ANSI TCHARs and 32-bit pointers (see also
        // EncodeArchiveOneDirectory, which mallocs FileNum*260 bytes then indexes at
        // FileNum*256 TCHARs). VER6 is the same format with 64-bit fields and does work,
        // so it stands in for the whole pre-v8 family here.
        { "dxa_v6",
          "fenriir-v6-test-key",
          [](const fs::path& out, const fs::path& in, const char* key) {
        // Same heap overflow as VER5's; see above.
        std::wstring path = in.wstring();
        std::vector<wchar_t> buf(path.begin(), path.end());
        buf.push_back(0);
        TCHAR* list[1] = { buf.data() };
        return DXArchive_VER6::EncodeArchive(out.wstring().c_str(), list, 1, true, key);
    },
          &DXArchive_VER6::DecodeArchive },
        { "dxa_v8",
          "fenriir-v8-test-key",
          [](const fs::path& out, const fs::path& in, const char* key) {
        return DXArchive::EncodeArchiveOneDirectoryWolf(out.wstring().c_str(), in.wstring().c_str(), true, key, 0);
    },
          &DXArchive::DecodeArchive },
    };

    for (const Target& t : targets) {
        if (g_only && std::strcmp(g_only, t.name) != 0)
            continue;
        std::printf("archives: encoding %s\n", t.name);
        std::fflush(stdout);
        const fs::path archive = dir / (std::string(t.name) + ".bin");

        // Encoding the previous archive read the tree and moved its access times.
        pin_times(tree);
        if (t.encode(archive, tree, t.key) < 0) {
            std::fprintf(stderr, "encoding %s failed\n", t.name);
            std::exit(1);
        }

        FILE* in = _wfopen(archive.wstring().c_str(), L"rb");
        if (!in) {
            std::fprintf(stderr, "%s was not produced\n", t.name);
            std::exit(1);
        }
        std::vector<uint8_t> bytes;
        uint8_t chunk[65536];
        std::size_t n;
        while ((n = std::fread(chunk, 1, sizeof(chunk), in)) > 0)
            bytes.insert(bytes.end(), chunk, chunk + n);
        std::fclose(in);

        char desc[256];
        std::snprintf(desc, sizeof(desc), "archive built from the synthetic tree, key \"%s\"", t.key);
        dump(t.name, bytes.data(), bytes.size(), desc);

        char manifest[64];
        std::snprintf(manifest, sizeof(manifest), "%s_manifest", t.name);
        manifest_of(archive, key_of(t.key), t.decode, manifest);
    }

    fs::remove_all(dir, ec);
    fs::remove_all(tree, ec);
}
}  // namespace

int main() {
    if (const char* only = std::getenv("DXA_ONLY"))
        g_only = only;

    g_log = std::fopen("fixtures/dxa_vectors.txt", "w");
    if (!g_log) {
        std::fprintf(stderr, "run me from the repo root (fixtures/ must exist)\n");
        return 1;
    }
    std::fprintf(g_log, "Generated by tools/dxlib-vectors/dxa_vectors.cpp against DxLib's own archive code.\n");
    std::fprintf(
        g_log,
        "fill(n, seed) = n bytes of (s = s*1103515245 + 12345; byte = s >> 16), s starting at seed.\n\n"
    );

    std::printf("keys...\n");
    std::fflush(stdout);
    gen_keys();
    std::printf("codecs...\n");
    std::fflush(stdout);
    gen_codecs();

    gen_archives();

    std::fclose(g_log);
    return 0;
}
