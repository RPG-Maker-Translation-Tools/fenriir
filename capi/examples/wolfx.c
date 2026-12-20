/* Harvest a dictionary from a game's event scripts and crack one .wolfx asset with it.
 *
 * wolfx <game dir> <asset.wolfx> <output> */

#include "files.h"

#include <fenriir/fenriir.h>

int main(int argc, char** argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: wolfx <game dir> <asset.wolfx> <output>\n");
        return 2;
    }
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirGame* game = fenriir_game_open(argv[1], &error);
    FenriirDataFiles* files = game ? fenriir_datafiles_load(game, NULL, NULL, 0, &error) : NULL;
    /* The key is guessed from values the game's own event scripts use. */
    FenriirDictionary* dictionary = files ? fenriir_datafiles_wolfx_dictionary(files, &error) : NULL;
    size_t size = 0;
    uint8_t* asset = read_file(argv[2], &size);
    FenriirCracked* cracked = dictionary && asset ? fenriir_wolfx_crack(asset, size, dictionary, NULL, &error) : NULL;

    bool ok = false;
    if (cracked) {
        size_t length = 0;
        const uint8_t* payload = fenriir_cracked_payload(cracked, &length);
        ok = save_new(argv[3], payload, length);
    }
    if (!ok)
        fprintf(stderr, "Cannot crack the asset: %s\n", fenriir_error_name(error));

    fenriir_cracked_free(cracked);
    fenriir_dictionary_free(dictionary);
    fenriir_datafiles_free(files);
    fenriir_game_free(game);
    free(asset);
    return ok ? 0 : 1;
}
