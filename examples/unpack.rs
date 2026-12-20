fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [game, output] = args.as_slice() else {
        return Err("usage: unpack <game dir> <output dir>".into());
    };

    let game = fenriir::game::Game::open(game)?;
    let count = game.extract_all(output, &[])?;
    println!("Extracted {count} files");
    Ok(())
}
