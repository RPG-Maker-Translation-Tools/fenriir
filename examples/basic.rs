use fenriir::{
    dxa::detect,
    rpg::{
        bytes::Bytes,
        coder::{Decoded, FileType},
        encoder::DataFile,
        map::Map,
    },
};
use std::{env, fs, fs::File, io::Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, output] = args.as_slice() else {
        return Err("usage: basic <Data.wolf> <edited.wolf>".into());
    };

    let bytes = fs::read(input)?;
    let (archive, _) = detect::open(&bytes, &[])?;
    let mut builder = archive.rebuild()?;
    let mut renamed = false;

    for entry in archive.entries() {
        if !entry.path.to_ascii_lowercase().ends_with(b".mps") {
            continue;
        }
        let raw = archive.read(entry)?;
        let decoded = Decoded::load(&raw, FileType::Map, None)?;
        let mut map = Map::parse(&mut decoded.cursor())?;
        let Some(event) = map.events.first_mut() else {
            continue;
        };
        event.name = Bytes::borrowed(b"Opening");
        map.validate()?;

        // Put the original encryption and compression back.
        let mut file = DataFile::from_decoded(&decoded);
        file.set_payload(map.dump());
        renamed = builder.replace(&entry.path, file.finish()?);
        break;
    }

    if !renamed {
        return Err("No map events found".into());
    }
    File::create_new(output)?.write_all(&builder.finish()?)?;
    Ok(())
}
