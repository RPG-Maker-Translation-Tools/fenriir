"""Write a modified Game.dat to a separate file."""

from argparse import ArgumentParser
from pathlib import Path

from fenriir import Decoded, FileType
from fenriir._models import GameDat

parser = ArgumentParser(description=__doc__)
parser.add_argument("source", type=Path)
parser.add_argument("destination", type=Path)
parser.add_argument("title")
args = parser.parse_args()

decoded = Decoded.load(args.source.read_bytes(), FileType.GAME_DAT)
game = decoded.parse()
assert isinstance(game, GameDat)
game.title = args.title.encode("utf-8" if game.is_utf8 else "cp932")
game.fix_up(decoded.was_encrypted)
output = decoded.encode(game.dump(decoded.was_encrypted))
with args.destination.open("xb") as file:
    file.write(output)
