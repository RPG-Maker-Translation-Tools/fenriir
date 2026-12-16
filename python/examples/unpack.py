from pathlib import Path
import sys

from fenriir import Game

if len(sys.argv) != 3:
    sys.exit("usage: unpack.py GAME_DIR DESTINATION")

game = Game.open(sys.argv[1])
destination = Path(sys.argv[2])
destination.mkdir()
print(game.extract_all(destination), "files extracted")
