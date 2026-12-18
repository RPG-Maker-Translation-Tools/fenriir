import sys

from fenriir import DataFiles, FileType, Game
from fenriir._models import CommonEvent, CommonEvents, Event, Map


def display(location, commands, encoding):
    for command in commands:
        for text in command.displayed_text():
            if text:
                print(location, text.decode(encoding, errors="replace"))


if len(sys.argv) != 2:
    sys.exit("usage: dump_text.py GAME_DIR")

for file in DataFiles.load(Game.open(sys.argv[1])).decode_all():
    if file.file_type not in (FileType.MAP, FileType.COMMON_EVENT):
        continue
    model = file.decoded.parse()
    assert isinstance(model, Map | CommonEvents)
    encoding = "utf8" if model.is_utf8 else "cp932"
    for event in model.events:
        location = f"{file.name}:{event.name.decode(encoding, errors='replace')}"
        if file.file_type == FileType.MAP:
            assert isinstance(event, Event)
            for index, page in enumerate(event.pages):
                display(f"{location}:page{index}", page.commands, encoding)
        else:
            assert isinstance(event, CommonEvent)
            display(location, event.commands, encoding)
