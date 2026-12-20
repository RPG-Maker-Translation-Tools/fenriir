import sys
from pathlib import Path

from fenriir import DataFiles, FileType, Game
from fenriir._models import CommonEvents, Database, GameDat, Map
from fenriir.game import project_name, wolfx_dictionary
from fenriir.rpg import to_json

if len(sys.argv) not in (2, 3):
    sys.exit("usage: inspect_game.py GAME_DIR [DESTINATION]")

game = Game.open(sys.argv[1])
if len(sys.argv) == 3:
    destination = Path(sys.argv[2])
    destination.mkdir()
    game.extract_all(destination)
print(game.root, game.data_folder, len(game.archives), "archives, Pro:", game.is_pro)
files = DataFiles.load(game).decode_all()
by_name = {file.name.lower(): file.decoded for file in files}
for file in files:
    if len(sys.argv) == 3 and file.file_type in (FileType.MAP, FileType.COMMON_EVENT, FileType.GAME_DAT):
        print(file.name, to_json(file.decoded.parse()))
    elif file.file_type == FileType.GAME_DAT:
        game_dat = file.decoded.parse()
        assert isinstance(game_dat, GameDat)
        print(file.name, game_dat.title)
    elif file.file_type in (FileType.MAP, FileType.COMMON_EVENT):
        model = file.decoded.parse()
        assert isinstance(model, Map | CommonEvents)
        print(file.name, len(model.events), "events")
    elif file.file_type == FileType.DATA_BASE:
        project = by_name[project_name(file.name).lower()]
        database = file.decoded.parse(project)
        assert isinstance(database, Database)
        print(file.name, len(database.types), "types")
print("WolfX keys:", len(wolfx_dictionary(files).keys))
