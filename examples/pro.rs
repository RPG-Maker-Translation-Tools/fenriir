use fenriir::{dxa::Archive, pro};
use std::{env, fs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [carrier, data] = args.as_slice() else {
        return Err("usage: pro <Game.wolf> <BasicData.wolf>".into());
    };

    // The archive key of a Wolf Pro game is derived from its carrier file.
    let mut carrier = fs::read(carrier)?;
    let key = pro::dxarc_key(&mut carrier)?;
    println!("Wolf Pro {:?}", key.version);

    let data = fs::read(data)?;
    let archive = Archive::open(&data, &key.key_buffer())?;
    for entry in archive.entries() {
        println!("{}", entry.path.escape_ascii());
    }
    Ok(())
}
