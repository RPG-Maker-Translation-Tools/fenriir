from pathlib import Path
import sys

from fenriir import Archive, DataFiles, FileType, Game
from fenriir._models import CommonEvents, Database, GameDat, Map
from fenriir.error import DxaError
from fenriir.game import project_name
from fenriir.rpg.save import RawSave, Save

if len(sys.argv) != 2:
    sys.exit("usage: fixture_check.py GAME_DIR")

root = Path(sys.argv[1])
game = Game.open(root)
files = DataFiles.load(game).decode_all()
by_name = {file.name.lower(): file.decoded for file in files}
for file in files:
    decoded = file.decoded
    payload = decoded.bytes
    if file.file_type in (FileType.MAP, FileType.COMMON_EVENT):
        model = decoded.parse()
        assert isinstance(model, Map | CommonEvents)
        payload = model.dump()
    elif file.file_type == FileType.GAME_DAT:
        game_dat = decoded.parse()
        assert isinstance(game_dat, GameDat)
        payload = game_dat.dump(decoded.was_encrypted)
    elif file.file_type == FileType.DATA_BASE:
        project = by_name[project_name(file.name).lower()]
        database = decoded.parse(project)
        assert isinstance(database, Database)
        payload = database.dump_dat(decoded.was_encrypted)
        if database.dump_project() != project.bytes:
            sys.exit(f"Project mismatch for {file.name}")
    if decoded.encode(payload) != file.raw:
        sys.exit(f"Round trip failed for {file.name}")
    print(file.name, "OK")

pro_key = game.pro_archive_key()
for path in game.data_archives:
    data = path.read_bytes()
    try:
        archive = Archive.open(data)
    except DxaError:
        if pro_key is None:
            raise
        archive = Archive.open(data, pro_key.key_buffer())
    if archive.rebuild().finish() != data:
        sys.exit(f"Archive bytes changed in {path}")
    print(path, "OK")

for path in root.rglob("*.sav"):
    original = RawSave.parse(path.read_bytes())
    if RawSave.parse(Save.from_raw(original).dump()).payload != original.payload:
        sys.exit(f"Save payload changed in {path}")
    print(path, "OK")
