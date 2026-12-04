/*
 * The director's answer and the list of directors (dir_answer.h).
 */
#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "dir_answer.h"

/* `<label>.<role>.<network>`: one label, then the role and the network
 * exactly; small letters, digits and '-' in the label. */
static bool name_ok(const char *name, const char *role, const char *network)
{
    size_t n = strlen(name), rl = strlen(role), nl = strlen(network);
    if (n >= DIR_NAME_MAX || n < rl + nl + 3) return false;
    size_t label = n - rl - nl - 2;
    if (name[label] != '.' || name[label + 1 + rl] != '.' ||
        memcmp(name + label + 1, role, rl) != 0 || memcmp(name + n - nl, network, nl) != 0) {
        return false;
    }
    for (size_t i = 0; i < label; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}

static bool port_ok(const char *p, uint16_t *port)
{
    unsigned v = 0;
    if (!*p) return false;
    for (; *p; p++) {
        if (*p < '0' || *p > '9' || v > 6553) return false;
        v = v * 10 + (unsigned)(*p - '0');
    }
    if (v == 0 || v > 65535) return false;
    *port = (uint16_t)v;
    return true;
}

/* "a.b.c.d:port", each part 0..255. */
static bool addr4_ok(const char *s, char *addr, size_t cap, uint16_t *port)
{
    const char *colon = strrchr(s, ':');
    if (!colon || (size_t)(colon - s) >= cap || !port_ok(colon + 1, port)) return false;
    int parts = 0, digits = 0;
    unsigned v = 0;
    for (const char *p = s; p <= colon; p++) {
        if (p == colon || *p == '.') {
            if (!digits || v > 255) return false;
            parts++;
            digits = 0;
            v = 0;
        } else if (*p >= '0' && *p <= '9' && digits < 3 && !(digits && v == 0)) {
            /* no leading zero: some readers take it for octal */
            v = v * 10 + (unsigned)(*p - '0');
            digits++;
        } else {
            return false;
        }
    }
    if (parts != 4) return false;
    memcpy(addr, s, (size_t)(colon - s));
    addr[colon - s] = 0;
    return true;
}

/* "[v6]:port": hexadecimal digits, ':' and '.' between the brackets (the
 * device's IP stack reads the address itself). */
static bool addr6_ok(const char *s, char *addr, size_t cap, uint16_t *port)
{
    const char *end = strchr(s, ']');
    if (s[0] != '[' || !end || end[1] != ':' || !port_ok(end + 2, port)) return false;
    size_t n = (size_t)(end - s - 1);
    if (n < 2 || n >= cap) return false;
    bool colon = false;
    for (const char *p = s + 1; p < end; p++) {
        char c = *p;
        if (c == ':') colon = true;
        else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.'))
            return false;
    }
    if (!colon) return false;
    memcpy(addr, s + 1, n);
    addr[n] = 0;
    return true;
}

static bool place(const cJSON *o, const char *role, const char *network, dir_place_t *p)
{
    memset(p, 0, sizeof(*p));
    p->core = -1;
    if (!cJSON_IsObject(o)) return false;
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(o, "name");
    if (!cJSON_IsString(name) || !name_ok(name->valuestring, role, network)) return false;
    snprintf(p->name, sizeof(p->name), "%s", name->valuestring);
    const cJSON *a4 = cJSON_GetObjectItemCaseSensitive(o, "address");
    const cJSON *a6 = cJSON_GetObjectItemCaseSensitive(o, "address6");
    if (cJSON_IsString(a4) && !addr4_ok(a4->valuestring, p->addr4, sizeof(p->addr4), &p->port4)) {
        p->addr4[0] = 0;                               /* an address that does not read: none, */
        p->port4 = 0;                                  /* nor its port */
    }
    if (cJSON_IsString(a6) && !addr6_ok(a6->valuestring, p->addr6, sizeof(p->addr6), &p->port6)) {
        p->addr6[0] = 0;
        p->port6 = 0;
    }
    const cJSON *core = cJSON_GetObjectItemCaseSensitive(o, "core");
    if (cJSON_IsNumber(core) && core->valuedouble >= 0 && core->valuedouble < 255 &&
        core->valuedouble == (double)(int)core->valuedouble) {
        p->core = (int)core->valuedouble;
    }
    return p->addr4[0] || p->addr6[0];
}

/* A relay: of a core relay, or a relay with relays below. */
static bool relay(const cJSON *o, const char *network, dir_place_t *p)
{
    return place(o, "core-relay", network, p) || place(o, "relay", network, p);
}

static void add_relay(dir_answer_t *a, const dir_place_t *p)
{
    for (int i = 0; i < a->n_relays; i++) {
        if (strcmp(a->relays[i].name, p->name) == 0) return;   /* each relay once */
    }
    if (a->n_relays < DIR_MAX_RELAYS) a->relays[a->n_relays++] = *p;
}

static int directors(const cJSON *list, const char *network, dir_place_t *out, int cap)
{
    if (!cJSON_IsArray(list)) return -1;
    int n = 0;
    const cJSON *d;
    cJSON_ArrayForEach(d, list) {
        if (n < cap && place(d, "director", network, &out[n])) {
            out[n].core = -1;                          /* a director has no cores to choose */
            n++;
        }
    }
    return n;
}

bool dir_parse_answer(const char *json, size_t len, const char *network, dir_answer_t *out)
{
    memset(out, 0, sizeof(*out));
    cJSON *o = cJSON_ParseWithLength(json, len);
    if (!cJSON_IsObject(o)) {
        cJSON_Delete(o);
        return false;
    }
    const cJSON *version = cJSON_GetObjectItemCaseSensitive(o, "version");
    bool ok = cJSON_IsNumber(version) && version->valuedouble == 1;
    dir_place_t p;
    static const char *const order[] = { "first", "second", "third" };
    for (int i = 0; ok && i < 3; i++) {
        if (relay(cJSON_GetObjectItemCaseSensitive(o, order[i]), network, &p)) add_relay(out, &p);
    }
    const cJSON *failover = cJSON_GetObjectItemCaseSensitive(o, "failover"), *f;
    if (ok && cJSON_IsArray(failover)) {
        cJSON_ArrayForEach(f, failover) {
            if (relay(f, network, &p)) add_relay(out, &p);
        }
    }
    if (ok && place(cJSON_GetObjectItemCaseSensitive(o, "enroll"), "enroll", network, &out->enroll)) {
        out->has_enroll = true;
    }
    int nd = ok ? directors(cJSON_GetObjectItemCaseSensitive(o, "directors"), network, out->directors,
                            DIR_MAX_DIRECTORS) : 0;
    out->n_directors = nd > 0 ? nd : 0;
    const cJSON *valid = cJSON_GetObjectItemCaseSensitive(o, "valid_for");
    if (cJSON_IsNumber(valid) && valid->valuedouble > 0) {
        out->valid_for_s = valid->valuedouble >= DIR_VALID_MAX_S ? DIR_VALID_MAX_S : (uint32_t)valid->valuedouble;
    }
    const cJSON *time = cJSON_GetObjectItemCaseSensitive(o, "time");
    if (cJSON_IsNumber(time) && time->valuedouble > 0 && time->valuedouble < 9.0e15) {
        out->has_time = true;
        out->time_ms = (int64_t)time->valuedouble;
    }
    cJSON_Delete(o);
    return ok && out->n_relays > 0;
}

int dir_parse_directors(const char *json, size_t len, const char *network, dir_place_t *out, int cap)
{
    cJSON *o = cJSON_ParseWithLength(json, len);
    int n = cJSON_IsObject(o) ? directors(cJSON_GetObjectItemCaseSensitive(o, "directors"), network, out, cap) : -1;
    cJSON_Delete(o);
    return n;
}

size_t dir_format_directors(const dir_place_t *list, int n, char *out, size_t cap)
{
    size_t at = 0;
    int w = snprintf(out, cap, "{\"directors\":[");
    if (w < 0 || (size_t)w >= cap) return 0;
    at = (size_t)w;
    for (int i = 0; i < n; i++) {
        const dir_place_t *p = &list[i];
        /* in the order the relay network writes it: address, address6, name */
        char a4[40] = "", a6[72] = "";
        if (p->addr4[0]) snprintf(a4, sizeof(a4), "\"address\":\"%s:%u\",", p->addr4, p->port4);
        if (p->addr6[0]) snprintf(a6, sizeof(a6), "\"address6\":\"[%s]:%u\",", p->addr6, p->port6);
        w = snprintf(out + at, cap - at, "%s{%s%s\"name\":\"%s\"}", i ? "," : "", a4, a6, p->name);
        if (w < 0 || (size_t)w >= cap - at) return 0;
        at += (size_t)w;
    }
    w = snprintf(out + at, cap - at, "]}");
    if (w < 0 || (size_t)w >= cap - at) return 0;
    return at + (size_t)w;
}

/* A core's number, "0" to "254", no leading zero. */
static bool core_ok(const char *v, int *core)
{
    unsigned n = 0;
    size_t len = strlen(v);
    if (!len || len > 3 || (len > 1 && v[0] == '0')) return false;
    for (const char *p = v; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        n = n * 10 + (unsigned)(*p - '0');
    }
    if (n > 254) return false;
    *core = (int)n;
    return true;
}

dir_goaway_t dir_parse_goaway(const char *uri, const char *network, dir_place_t *out)
{
    memset(out, 0, sizeof(*out));
    out->core = -1;
    if (!uri || !uri[0]) return DIR_GOAWAY_SAME;
    static const char scheme[] = "moqt://";
    if (strncmp(uri, scheme, sizeof(scheme) - 1) != 0) return DIR_GOAWAY_UNREAD;
    const char *host = uri + sizeof(scheme) - 1;
    const char *q = strchr(host, '?');
    char a[64];
    if (!q || (size_t)(q - host) >= sizeof(a)) return DIR_GOAWAY_UNREAD;   /* the name is in n= */
    memcpy(a, host, (size_t)(q - host));
    a[q - host] = 0;
    bool read = a[0] == '[' ? addr6_ok(a, out->addr6, sizeof(out->addr6), &out->port6)
                            : addr4_ok(a, out->addr4, sizeof(out->addr4), &out->port4);
    bool named = false;
    for (const char *p = q + 1; read && *p;) {
        const char *amp = strchr(p, '&');
        size_t len = amp ? (size_t)(amp - p) : strlen(p);
        if (len >= 2 && p[1] == '=' && len - 2 < sizeof(out->name)) {
            /* the first of each that reads; others are skipped */
            char v[DIR_NAME_MAX];
            memcpy(v, p + 2, len - 2);
            v[len - 2] = 0;
            if (p[0] == 'n' && !named && (name_ok(v, "core-relay", network) || name_ok(v, "relay", network))) {
                memcpy(out->name, v, len - 1);
                named = true;
            } else if (p[0] == 'c' && out->core < 0) {
                core_ok(v, &out->core);
            }
        }
        p += len;
        if (*p == '&') p++;
    }
    if (!read || !named) {
        memset(out, 0, sizeof(*out));
        out->core = -1;
        return DIR_GOAWAY_UNREAD;
    }
    return DIR_GOAWAY_RELAY;
}

size_t dir_format_goaway(const dir_place_t *p, char *out, size_t cap)
{
    char c[16] = "";
    if (p->core >= 0) snprintf(c, sizeof(c), "&c=%d", p->core);
    int w = p->addr6[0] ? snprintf(out, cap, "moqt://[%s]:%u?n=%s%s", p->addr6, p->port6, p->name, c)
                        : snprintf(out, cap, "moqt://%s:%u?n=%s%s", p->addr4, p->port4, p->name, c);
    return w < 0 || (size_t)w >= cap ? 0 : (size_t)w;
}
