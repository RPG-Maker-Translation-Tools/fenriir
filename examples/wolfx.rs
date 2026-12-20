use fenriir::{
    game::{DataFiles, Game, wolfx_dictionary},
    wolfx,
};
use std::{env, fs, fs::File, io::Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [game, asset, output] = args.as_slice() else {
        return Err("usage: wolfx <game dir> <asset.wolfx> <output>".into());
    };

    // The key is guessed from values the game's own event scripts use.
    let game = Game::open(game)?;
    let files = DataFiles::load(&game, &[])?;
    let dictionary = wolfx_dictionary(&files.decode_all()?)?;

    let cracked = wolfx::crack(&fs::read(asset)?, &dictionary, None)?;
    File::create_new(output)?.write_all(cracked.payload())?;
    Ok(())
}
