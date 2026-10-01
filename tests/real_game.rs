//! Round-trip checks over real games - any games, nothing hardcoded about them.
//!
//! Set `FENRIIR_TEST_GAME` to a game folder, or to a folder that holds games at any depth (a whole
//! contest collection), or to several of either separated the way `PATH` is. Every data file of
//! every game found is decoded, parsed, written back and re-encrypted, and its archives repacked.
//! Nothing is compared against stored hashes or counts: the game is its own reference, and the only
//! assertion is that it reproduces itself. Without the variable the test is skipped.
//!
//! The checks live in `examples/fixture_check.rs`, which runs the same thing from the command line.
#![cfg(feature = "std")]

use std::path::Path;

#[path = "../examples/fixture_check.rs"]
#[allow(dead_code)]
mod fixture_check;

#[test]
fn every_game_in_fenriir_test_game_round_trips() {
    let Some(games) = std::env::var_os("FENRIIR_TEST_GAME") else {
        eprintln!("skipping: FENRIIR_TEST_GAME is unset");
        return;
    };

    for folder in std::env::split_paths(&games) {
        for game in fixture_check::discover(&folder) {
            let failed = fixture_check::check(Path::new(&game)).unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(failed, 0, "{}: {failed} files did not round-trip", game.display());
        }
    }
}
