use fenriir::rpg::{
    bytes::Bytes,
    coder::{Decoded, FileType},
    encoder::DataFile,
    game_dat::GameDat,
};
use std::{env, fs, fs::File, io::Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, output] = args.as_slice() else {
        return Err("usage: edit_title <Game.dat> <edited.dat>".into());
    };

    let bytes = fs::read(input)?;
    let decoded = Decoded::load(&bytes, FileType::GameDat, None)?;
    let encrypted = decoded.was_encrypted();
    let mut game = GameDat::parse(&mut decoded.cursor(), encrypted)?;

    game.title = Bytes::borrowed(b"The Lost Village");
    game.validate()?;
    // Adjusts the stored sizes and offsets to the new title.
    game.fix_up(encrypted);

    let mut file = DataFile::from_decoded(&decoded);
    file.set_payload(game.dump(encrypted));
    File::create_new(output)?.write_all(&file.finish()?)?;
    Ok(())
}
