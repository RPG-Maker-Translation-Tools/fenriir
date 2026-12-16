import json
from pathlib import Path
import sys

from fenriir import Archive, Decoded, FileType
from fenriir.rpg import to_json

if len(sys.argv) not in (2, 3):
    sys.exit("usage: to_json.py Data.wolf [out.json]")

archive = Archive.open(Path(sys.argv[1]).read_bytes())
entries = []
game = None
for index, entry in enumerate(archive.entries):
    # Latin-1 preserves each original byte as one code point.
    entries.append({"id": index, "path": entry.path.decode("latin1"), "size": entry.size})
    if game is None and entry.path.endswith(b"Game.dat"):
        decoded = Decoded.load(archive.read(entry), FileType.GAME_DAT)
        game = json.loads(to_json(decoded.parse()))

key = archive.detected
if not isinstance(key, bytes):
    key = getattr(key, "key", b"")
manifest = {"key": key.decode("latin1"), "entryCount": len(entries), "entries": entries, "gameDat": game}
if len(sys.argv) == 3:
    with open(sys.argv[2], "x", encoding="utf8") as file:
        json.dump(manifest, file, indent=2)
else:
    print(json.dumps(manifest, indent=2))
