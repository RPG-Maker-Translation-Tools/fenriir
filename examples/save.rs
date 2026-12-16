use fenriir::{
    game::{DataFiles, Game, parse_database},
    rpg::save::{Generation, RawSave, Save, variables::Value},
};
use std::path::{Path, PathBuf};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: save <file.sav> [--game <game dir>] [--payload <out>]");
        std::process::exit(2);
    };
    let (mut game_dir, mut payload_out) = (None, None);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--game" => {
                let Some(val) = args.next() else {
                    eprintln!("--game requires a directory");
                    std::process::exit(2);
                };
                game_dir = Some(PathBuf::from(val));
            }
            "--payload" => {
                let Some(val) = args.next() else {
                    eprintln!("--payload requires an output path");
                    std::process::exit(2);
                };
                payload_out = Some(val);
            }
            other => {
                eprintln!("unknown option {other}");
                std::process::exit(2);
            }
        }
    }

    let bytes = std::fs::read(&path).expect("reading the save");
    let raw = match RawSave::parse(&bytes) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!("{path}: {err}");
            std::process::exit(1);
        }
    };

    println!("{path}");
    println!(
        "  {} generation; payload {} bytes; text {}",
        match raw.generation {
            Generation::Seeded => "Wolf 2.x (seeded XOR)",
            Generation::Compressed => "Wolf 3.3x (MT19937 + LZ4)",
        },
        raw.payload.len(),
        if raw.is_utf8() { "UTF-8" } else { "Shift-JIS" }
    );
    // The compressed generation's LZ4 block is not confirmed to be the game's own bytes, so what is
    // checked there is that the payload comes back, and the bytes are reported as they are.
    let raw_again = RawSave::parse(&raw.dump()).expect("reading back what was written");
    println!(
        "  raw round trip: payload {}, bytes {}",
        yes_no(raw_again.payload == raw.payload),
        yes_no(raw.dump() == bytes)
    );

    match Save::from_raw(&raw) {
        Ok(mut save) => {
            println!(
                "  file version {:#x}, title {}",
                save.version,
                text(&save, save.name.text())
            );
            println!(
                "  {} variable types, {} rows in all",
                save.variables.types.0.len(),
                save.variables.types.0.iter().map(|ty| ty.rows.len()).sum::<usize>()
            );
            let again = Save::parse(&save.dump()).expect("reading back what was written");
            println!(
                "  typed round trip: records {}, bytes {}",
                yes_no(again.dump() == save.dump()),
                yes_no(save.dump() == bytes)
            );

            let game_dir = game_dir.unwrap_or_else(|| {
                Path::new(&path)
                    .parent()
                    .and_then(Path::parent)
                    .map_or_else(PathBuf::new, Path::to_path_buf)
            });
            print_variables(&save, &game_dir);

            save.part1.name.set_text(b"Opening");
            let edited = Save::parse(&save.dump()).expect("reading the edited save");
            assert_eq!(edited.part1.name.text(), b"Opening");
        }
        Err(err) => println!("  not read into records: {err}"),
    }

    if let Some(out) = payload_out {
        use std::io::Write;
        std::fs::File::create_new(&out)
            .expect("creating the payload file")
            .write_all(&raw.payload)
            .expect("writing the payload");
        println!("  payload written to {out}");
    }
}

/// Print every value that is set, by name, using the game's own `CDataBase` for the names.
fn print_variables(save: &Save, game_dir: &Path) {
    let Ok(game) = Game::open(game_dir) else {
        println!("  (no game found at {} - values are not named)", game_dir.display());
        return;
    };
    let files = DataFiles::load(&game, &[]).expect("reading the game's archives");
    let decoded = files.decode_all().expect("decoding the data files");
    let find = |name: &str| decoded.iter().find(|file| file.name.eq_ignore_ascii_case(name));
    let (Some(dat), Some(project)) = (find("BasicData/CDataBase.dat"), find("BasicData/CDataBase.project")) else {
        println!("  (the game has no CDataBase - values are not named)");
        return;
    };
    let database = parse_database(dat.name, &dat.decoded, &project.decoded).expect("parsing CDataBase");

    for (index, variable_type) in save.variables.types.0.iter().enumerate() {
        let Some(named) = database.types.get(index) else {
            continue;
        };
        let mut printed_type = false;
        for row in 0..variable_type.rows.len() {
            let row_name = named.rows.get(row).map(|row| text(save, &row.name));
            let mut printed_row = false;
            for (field, value) in variable_type.values(row) {
                let shown = match value {
                    Value::Number(0) => continue,
                    Value::Number(number) => number.to_string(),
                    Value::Text(string) if string.text().is_empty() => continue,
                    Value::Text(string) => format!("{:?}", text(save, string.text())),
                };
                if !printed_type {
                    println!("  [{index}] {}", text(save, &named.name));
                    printed_type = true;
                }
                if !printed_row {
                    println!("    row {row} {}", row_name.as_deref().unwrap_or(""));
                    printed_row = true;
                }
                let field_name = named
                    .fields
                    .get(field)
                    .map_or_else(String::new, |f| text(save, &f.name));
                println!("      {field:>2} {field_name} = {shown}");
            }
        }
    }
}

/// The bytes as text, in the encoding the save says it is in.
fn text(save: &Save, bytes: &[u8]) -> String {
    let encoding = if save.is_utf8() {
        encoding_rs::UTF_8
    } else {
        encoding_rs::SHIFT_JIS
    };
    encoding.decode(bytes).0.into_owned()
}

const fn yes_no(ok: bool) -> &'static str {
    if ok { "yes" } else { "NO" }
}
