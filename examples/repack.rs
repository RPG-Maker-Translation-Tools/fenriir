use fenriir::dxa::detect;
use std::{env, fs, fs::File, io::Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, entry, replacement, output] = args.as_slice() else {
        return Err("usage: repack <Data.wolf> <entry path> <file> <edited.wolf>".into());
    };
    let entry_name = entry.to_string_lossy();

    // `rebuild` copies every file out, so the opened archive and its bytes can go before `finish`.
    let mut builder = {
        let bytes = fs::read(input)?;
        let (archive, _) = detect::open(&bytes, &[])?;
        archive.rebuild()?
    };
    // Refuse to produce an unchanged archive if the game uses a different path.
    if !builder.replace(entry_name.as_bytes(), fs::read(replacement)?) {
        return Err(format!("{entry_name} is missing from the archive").into());
    }

    File::create_new(output)?.write_all(&builder.finish()?)?;
    Ok(())
}
