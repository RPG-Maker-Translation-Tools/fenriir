from pathlib import Path
import sys

from fenriir import Archive, Decoded, FileType
from fenriir._models import Map

if len(sys.argv) != 3:
    sys.exit("usage: basic.py Data.wolf edited.wolf")

archive = Archive.open(Path(sys.argv[1]).read_bytes())
builder = archive.rebuild()
for entry in archive.entries:
    if not entry.path.lower().endswith(b".mps"):
        continue
    decoded = Decoded.load(archive.read(entry), FileType.MAP)
    world = decoded.parse()
    assert isinstance(world, Map)
    if not world.events:
        continue
    world.events[0].name = b"Opening"
    world.validate()
    if not builder.replace(entry.path, decoded.encode(world.dump())):
        sys.exit("Map replacement failed")
    break
else:
    sys.exit("No map events found")

output = builder.finish()
with open(sys.argv[2], "xb") as file:
    file.write(output)
