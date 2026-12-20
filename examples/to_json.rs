use fenriir::{
    dxa::detect,
    rpg::{
        coder::{Decoded, FileType},
        game_dat::GameDat,
    },
};
use serde_json::{Value, json};

/// Each byte as the Latin-1 code point of the same value, which is lossless for any code page.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| char::from(byte)).collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let bytes = std::fs::read(args.next().ok_or("usage: to_json <Data.wolf> [out.json]")?)?;
    let (archive, detected) = detect::open(&bytes, &[])?;

    let mut entries = Vec::with_capacity(archive.entries().len());
    let mut game_dat = Value::Null;
    for (id, entry) in archive.entries().iter().enumerate() {
        entries.push(json!({ "id": id, "path": latin1(&entry.path), "size": entry.size }));
        if game_dat.is_null() && entry.path.ends_with(b"Game.dat") {
            let raw = archive.read(entry)?;
            let decoded = Decoded::load(&raw, FileType::GameDat, None)?;
            game_dat = serde_json::to_value(GameDat::parse(&mut decoded.cursor(), decoded.was_encrypted())?)?;
        }
    }

    let manifest = json!({
        "key": latin1(detected.key().unwrap_or_default()),
        "entryCount": entries.len(),
        "entries": entries,
        "gameDat": game_dat,
    });
    let text = serde_json::to_string_pretty(&manifest)?;
    match args.next() {
        Some(output) => {
            use std::io::Write;
            std::fs::File::create_new(output)?.write_all(text.as_bytes())?;
        }
        None => println!("{text}"),
    }
    Ok(())
}
