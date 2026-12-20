/* Extract every data archive of a game directory, trying the built-in keys.
 *
 * unpack <game dir> <output dir> */

#include <fenriir/fenriir.h>

#include <stdio.h>

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: unpack <game dir> <output dir>\n");
        return 2;
    }
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirGame* game = fenriir_game_open(argv[1], &error);
    size_t count = 0;
    bool ok = game && fenriir_game_extract_all(game, argv[2], NULL, NULL, 0, &count, &error);
    if (ok)
        printf("Extracted %zu files\n", count);
    else
        fprintf(stderr, "%s\n", fenriir_error_name(error));
    fenriir_game_free(game);
    return ok ? 0 : 1;
}
