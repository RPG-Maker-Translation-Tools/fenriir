-- Builds the harnesses that make the golden vectors DxLib is the reference for: its codecs, key
-- derivation and archive format (`dxa_vectors`, `verify_pack`), and the reference LZ4
-- (`lz4_vectors`). UberWolf is not a reference, and nothing here is compared against it.
--
--   lua tools/dxlib-vectors/build.lua <UberWolf checkout>            -- build + run, from the repo root
--   lua tools/dxlib-vectors/build.lua <UberWolf checkout> --no-run   -- build only
--
-- <UberWolf checkout> (https://github.com/Sinflower/UberWolf) is only where the sources come from:
-- its 3rdParty/ carries DxLib in the build Wolf uses - which includes UberWolfLib headers for its
-- crypt-version support - and lz4.c. Needs `clang++` on PATH, targeting the MSVC toolchain (a Visual
-- Studio developer prompt, or a shell with INCLUDE/LIB/PATH set up the same way).
--
-- This is a Windows tool, because DxLib's archive code is: it uses the Win32 API (`windows.h`,
-- `TCHAR`), and `dxa_vectors` and `verify_pack` call it directly. It only regenerates the committed
-- fixtures; the Rust tests never need it.

local uberwolf, no_run
for _, argument in ipairs(arg) do
    if argument == "--no-run" then
        no_run = true
    elseif not uberwolf then
        uberwolf = argument
    end
end
if not uberwolf then
    io.stderr:write("usage: lua build.lua <UberWolf checkout> [--no-run]\n")
    os.exit(2)
end

local function exists(path)
    local file = io.open(path, "rb")
    if file then
        file:close()
    end
    return file ~= nil
end

if not exists("fixtures/dxa_vectors.txt") then
    error("run this from the repo root (fixtures/ must exist)")
end
if not exists(uberwolf .. "/3rdParty/lz4/lz4.c") then
    error("UberWolf sources not found at " .. uberwolf)
end

local windows = os.getenv("OS") == "Windows_NT"
local here = "tools/dxlib-vectors"
local out = here .. "/build"

-- A shell argument, quoted when it needs it.
local function quote(text)
    if text:find("[ \t]") then
        return '"' .. text .. '"'
    end
    return text
end

local function path_for_shell(path)
    if windows then
        return (path:gsub("/", "\\"))
    end
    return path
end

local function run(words)
    local quoted = {}
    for i, word in ipairs(words) do
        quoted[i] = quote(word)
    end
    local ok = os.execute(table.concat(quoted, " "))
    return ok == true or ok == 0
end

-- Creating a directory that is already there is fine.
if windows then
    os.execute("if not exist " .. quote(path_for_shell(out)) .. " mkdir " .. quote(path_for_shell(out)))
else
    os.execute("mkdir -p " .. quote(out))
end

local common = {
    "-std=c++23",
    "-O2",
    "-Wno-everything",
    "-D_CRT_SECURE_NO_WARNINGS",
    "-DNOMINMAX",
    "-DUNICODE",
    "-D_UNICODE",
    "-I" .. uberwolf .. "/UberWolfLib",
    "-I" .. uberwolf .. "/3rdParty",
}

local dxlib = {}
for _, name in ipairs({ "CharCode", "CharCodeTable", "DXArchive", "DXArchiveVer5", "DXArchiveVer6", "FileLib", "Huffman" }) do
    dxlib[#dxlib + 1] = uberwolf .. "/3rdParty/DXLib/" .. name .. ".cpp"
end

local function sources(...)
    local all = {}
    for _, group in ipairs({ ... }) do
        if type(group) == "string" then
            all[#all + 1] = group
        else
            for _, source in ipairs(group) do
                all[#all + 1] = source
            end
        end
    end
    return all
end

local targets = {
    { "dxa_vectors", sources(here .. "/dxa_vectors.cpp", dxlib) },
    -- Runs DxLib's decoders over archives this crate packed; needs
    -- `cargo run --release --example pack_fixtures` to have written them first.
    { "verify_pack", sources(here .. "/verify_pack.cpp", dxlib) },
    { "lz4_vectors", sources(here .. "/lz4_vectors.cpp", uberwolf .. "/3rdParty/lz4/lz4.c") },
}

local suffix = windows and ".exe" or ""

for _, target in ipairs(targets) do
    local name = target[1]
    local exe = out .. "/" .. name .. suffix
    print("building " .. exe)

    local command = { "clang++" }
    for _, flag in ipairs(common) do
        command[#command + 1] = flag
    end
    for _, source in ipairs(target[2]) do
        command[#command + 1] = source
    end
    command[#command + 1] = "-o"
    command[#command + 1] = exe
    if windows then
        command[#command + 1] = "-luser32"
        command[#command + 1] = "-lshlwapi"
    end

    if not run(command) then
        error("build failed: " .. name)
    end
end

if not no_run then
    for _, target in ipairs(targets) do
        print("running " .. target[1])
        if not run({ path_for_shell(out .. "/" .. target[1] .. suffix) }) then
            error("run failed: " .. target[1])
        end
    end
end
