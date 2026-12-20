from pathlib import Path
import sys

from fenriir import DataFiles, Game, wolfx
from fenriir.game import wolfx_dictionary

if len(sys.argv) != 4:
    sys.exit("usage: wolfx.py GAME_DIR asset.wolfx OUTPUT")

files = DataFiles.load(Game.open(sys.argv[1]))
dictionary = wolfx_dictionary(files.decode_all())
asset = wolfx.crack(Path(sys.argv[2]).read_bytes(), dictionary)
with open(sys.argv[3], "xb") as file:
    file.write(asset.payload())
