use fenriir::{
    game::{DataFiles, Game, parse_common_events, parse_map},
    rpg::{coder::FileType, command::Command},
};
use std::borrow::Cow;

/// Decode `bytes` as the file's own magic declared: UTF-8 if `is_utf8`, Shift-JIS otherwise.
///
/// A malformed byte in either case is replaced rather than rejected - real files occasionally
/// carry a stray byte a strict decoder would choke on, and a translation tool wants to see the
/// rest of the string, not lose it.
fn decode(bytes: &[u8], is_utf8: bool) -> Cow<'_, str> {
    if is_utf8 {
        String::from_utf8_lossy(bytes)
    } else {
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(bytes);
        text
    }
}

/// Print every displayed string in `commands`, tagged with where it came from.
fn dump_commands(location: &str, commands: &[Command<'_>], is_utf8: bool, total: &mut usize) {
    for command in commands {
        for text in command.displayed_text() {
            if text.is_empty() {
                continue;
            }
            let text = decode(text, is_utf8).replace('\n', "\\n");
            println!("{location} {}: {text}", command.kind.name());
            *total += 1;
        }
    }
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: dump_text <game dir>");
        std::process::exit(2);
    });

    let game = Game::open(std::path::Path::new(&dir)).expect("opening the game");
    let files = DataFiles::load(&game, &[]).expect("reading the game's archives");
    let decoded = files.decode_all().expect("decoding the data files");

    let mut total = 0usize;

    for file in &decoded {
        match file.file_type {
            FileType::Map => {
                let map = match parse_map(file.name, &file.decoded) {
                    Ok(map) => map,
                    Err(err) => {
                        eprintln!("warning: skipping {}: {err}", file.name);
                        continue;
                    }
                };
                for event in &map.events {
                    for (page_index, page) in event.pages.iter().enumerate() {
                        let location = format!("{}:{}:page{page_index}", file.name, decode(&event.name, map.is_utf8));
                        dump_commands(&location, &page.commands, map.is_utf8, &mut total);
                    }
                }
            }
            FileType::CommonEvent => {
                let common = match parse_common_events(file.name, &file.decoded) {
                    Ok(common) => common,
                    Err(err) => {
                        eprintln!("warning: skipping {}: {err}", file.name);
                        continue;
                    }
                };
                for event in &common.events {
                    let location = format!("{}:{}", file.name, decode(&event.name, common.is_utf8));
                    dump_commands(&location, &event.commands, common.is_utf8, &mut total);
                }
            }
            _ => {}
        }
    }

    eprintln!("{total} strings");
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn utf8_text_decodes_as_is() {
        assert_eq!(decode("こんにちは".as_bytes(), true), "こんにちは");
    }

    #[test]
    fn shift_jis_text_decodes_to_the_same_characters() {
        // 0x82 0xA0 0x82 0xA2 is Shift-JIS for "あい".
        assert_eq!(decode(&[0x82, 0xA0, 0x82, 0xA2], false), "あい");
    }
}
