from pathlib import Path
import sys

from fenriir import Archive, pro

if len(sys.argv) != 3:
    sys.exit("usage: pro.py Game.wolf BasicData.wolf")

_, key = pro.dxarc_key(Path(sys.argv[1]).read_bytes())
print("Wolf Pro", key.version)
archive = Archive.open(Path(sys.argv[2]).read_bytes(), key.key_buffer())
for entry in archive.entries:
    print(entry.path)
