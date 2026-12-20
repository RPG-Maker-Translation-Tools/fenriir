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
