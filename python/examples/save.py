from argparse import ArgumentParser
from pathlib import Path

from fenriir import DataFiles, Game
from fenriir._models import Database
from fenriir.rpg.save import RawSave, Save

parser = ArgumentParser()
parser.add_argument("source", type=Path)
parser.add_argument("--payload", type=Path)
parser.add_argument("--game", type=Path)
args = parser.parse_args()

original = args.source.read_bytes()
raw = RawSave.parse(original)
if args.payload:
    with args.payload.open("xb") as file:
        file.write(raw.payload)
save = Save.from_raw(raw)
encoding = "utf8" if save.is_utf8() else "cp932"
print(raw.generation, save.version, save.name.text.decode(encoding, errors="replace"))
output = save.dump()
if RawSave.parse(output).payload != raw.payload:
    parser.error("Save payload changed")
print("Identical bytes:", output == original)

save.part1.name.text = b"Opening"
edited = Save.from_raw(RawSave.parse(save.dump()))
assert edited.part1.name.text == b"Opening"

if args.game:
    files = DataFiles.load(Game.open(args.game)).decode_all()
    data = {file.name: file.decoded for file in files}
    database = data["BasicData/CDataBase.dat"].parse(data["BasicData/CDataBase.project"])
    assert isinstance(database, Database)
    for variable, named in zip(save.variables.types, database.types):
        for row, (record, _) in enumerate(zip(named.rows, variable.rows)):
            for field, value in variable.values(row):
                shown = value if isinstance(value, int) else value.text.decode(encoding, errors="replace")
                if shown:
                    label = named.fields[field].name if field < len(named.fields) else b""
                    names = (name.decode(encoding, errors="replace") for name in (named.name, record.name, label))
                    print(*names, shown)
