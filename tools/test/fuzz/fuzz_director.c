/* The director's answer, the list of directors and a GOAWAY's URI
 * (main/dir_answer.c): any bytes as each; a list or a relay read is written
 * and read back the same. */
#include <stdlib.h>
#include <string.h>
#include "fz_common.h"
#include "dir_answer.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static dir_answer_t a;
    bool ok = dir_parse_answer((const char *)data, size, "relay-net", &a);
    if (ok && (a.n_relays < 1 || a.n_relays > DIR_MAX_RELAYS || a.n_directors > DIR_MAX_DIRECTORS ||
               a.valid_for_s > DIR_VALID_MAX_S)) {
        abort();
    }
    dir_place_t list[DIR_MAX_DIRECTORS], back[DIR_MAX_DIRECTORS];
    int n = dir_parse_directors((const char *)data, size, "relay-net", list, DIR_MAX_DIRECTORS);
    if (n > 0) {
        char text[1500];
        size_t len = dir_format_directors(list, n, text, sizeof(text));
        if (!len || dir_parse_directors(text, len, "relay-net", back, DIR_MAX_DIRECTORS) != n ||
            memcmp(list, back, (size_t)n * sizeof(list[0])) != 0) {
            abort();                                /* what was read must read back the same */
        }
    }
    /* a GOAWAY's URI: a string as the MoQT client hands it over */
    char uri[300];
    size_t ul = size < sizeof(uri) - 1 ? size : sizeof(uri) - 1;
    memcpy(uri, data, ul);
    uri[ul] = 0;
    dir_place_t g, gb;
    dir_goaway_t gk = dir_parse_goaway(uri, "relay-net", &g);
    if (gk == DIR_GOAWAY_RELAY) {
        char text[300];
        size_t len = dir_format_goaway(&g, text, sizeof(text));
        if ((!g.addr4[0] && !g.addr6[0]) || g.core < -1 || g.core > 254 || !len ||
            dir_parse_goaway(text, "relay-net", &gb) != DIR_GOAWAY_RELAY || memcmp(&g, &gb, sizeof(g)) != 0) {
            abort();
        }
    } else if (gk == DIR_GOAWAY_SAME && uri[0]) {
        abort();                                    /* only an empty URI is the same relay */
    }
    if (fz_verbose()) printf("answer %d (%d relays), list %d, goaway %d\n", ok, ok ? a.n_relays : 0, n, (int)gk);
    return 0;
}
