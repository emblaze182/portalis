/*
 * MoQT client for the doorbell, draft-ietf-moq-transport-18, on
 * our QUIC connection. The device side of daphnis's device protocol:
 *
 *  - SETUP on our control stream with the connect count;
 *    the relay takes the device name from the certificate.
 *  - One waiting SUBSCRIBE for the incoming signal track `<device>/in`,
 *    which the relay holds until a publisher appears. When the
 *    publisher ends it, we subscribe again.
 *  - Outgoing signals: PUBLISH of `<device>/out.<connect count, hex>` on
 *    demand, each signal one object in its own group on its own subgroup
 *    stream. The suffix makes each session's tracks its own: after a crash
 *    the relay keeps the dead session's publication until its idle timeout
 *    and refuses the same name  ("track already has a publisher").
 *    The application names its media tracks the same way.
 *  - GOAWAY is reported to the application.
 *
 * Wire format as daphnis's crates/moqt: vi64 integers (draft 1.4.1), control
 * messages as type, 16-bit length, payload.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "qc.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    MOQ_STATE_SETUP_SENT,
    MOQ_STATE_READY,           /* peer SETUP received */
    MOQ_STATE_WAITING,         /* our SUBSCRIBE for signals is held at the relay */
    MOQ_STATE_PUBLISHER,       /* a publisher joined our incoming track */
    MOQ_STATE_FAILED,
} moq_state_t;

typedef struct {
    void (*state)(void *ctx, moq_state_t state, const char *detail);
    /* An incoming signal object. */
    void (*signal)(void *ctx, uint64_t group, const uint8_t *data, size_t len);
    /* Our PUBLISH was accepted (true) or refused with `code`. */
    void (*publish_result)(void *ctx, bool accepted, uint64_t code, const char *reason);
    void (*goaway)(void *ctx, const char *uri, uint64_t timeout_ms);
    /* REACH from the relay: whether it reaches the core, and if
     * not, how long ago it was cut off. Asked for in every SETUP. */
    void (*reach)(void *ctx, bool core, uint64_t cut_off_ms);
    void *ctx;
} moq_callbacks_t;

typedef struct moq_client moq_client_t;

/* `device_name` like "xx/test/doorbell-0123456789ab"; its parts form the
 * namespace. Call once the QUIC handshake is complete. */
moq_client_t *moq_client_new(qc_conn_t *qc, const char *device_name, uint64_t connect_count,
                             const moq_callbacks_t *cb);

/* A session opened while an older one of this doorbell still runs at the
 * same relay: SETUP carries MOVE_OPTION, so the
 * relay keeps the older one, and `track_tag` (the older session's) names
 * the tracks, so what is published again here moves over make before
 * break. moq_client_new() is this with track_tag = connect_count, no move. */
moq_client_t *moq_client_new_move(qc_conn_t *qc, const char *device_name, uint64_t connect_count,
                                  uint64_t track_tag, bool move, const moq_callbacks_t *cb);
void moq_client_free(moq_client_t *m);

/* Feed the connection's stream data (from qc_callbacks_t.stream_data). */
void moq_on_stream_data(moq_client_t *m, uint64_t id, const uint8_t *data, size_t len, bool fin);

/* Send one signal on the outgoing track. Returns 0 if queued. */
int moq_send_signal(moq_client_t *m, const uint8_t *data, size_t len);

moq_state_t moq_state(const moq_client_t *m);

/* The relay's clock as its SETUP said it (Unix ms, daphnis TIME_OPTION),
 * once READY; false if it said none (its clock not synchronised). */
bool moq_relay_time(const moq_client_t *m, uint64_t *unix_ms);

/* The next group of the outgoing signal track; a move carries it over, so
 * the moved track's groups keep rising. */
uint64_t moq_out_group(const moq_client_t *m);
void moq_set_out_group(moq_client_t *m, uint64_t group);

/* --- media (Stage 7) ----------------------------------------------------
 *
 * Media objects travel as datagrams (daphnis moqt-leg 7.2): one object per
 * group, object ID 0, with the LOC timestamp at 48 kHz as an object
 * property (key MOQ_PROP_TIMESTAMP, provisional).
 */
#define MOQ_PROP_TIMESTAMP 0x06
#define MOQ_MEDIA_MAX      4

/* An object of a media subscription. `has_ts` is false if it carried no
 * timestamp. Runs on the connection's task. */
typedef void (*moq_media_fn)(void *ctx, uint64_t group, uint64_t ts48, bool has_ts,
                             const uint8_t *payload, size_t len);

/* A waiting SUBSCRIBE (rendezvous) for `<device>/<track>`, renewed whenever
 * the relay ends it, until moq_media_unsubscribe. Returns a slot, or -1. */
int moq_media_subscribe(moq_client_t *m, const char *track, moq_media_fn fn, void *ctx);

/* Objects larger than a stream buffer (pictures from the desk): the
 * payload of each object on a subgroup stream arrives in pieces, in order;
 * `offset + n == total` marks its last piece. Runs on the connection's task. */
typedef void (*moq_media_part_fn)(void *ctx, uint64_t group, size_t total, size_t offset,
                                  const uint8_t *d, size_t n);
int moq_media_subscribe_parts(moq_client_t *m, const char *track, moq_media_part_fn fn, void *ctx);
/* Only the newest `n` subgroups of this subscription are kept open: when one
 * more begins, the oldest is stopped (STOP_SENDING), so a slow line never
 * fills the places the relay has at us. For tracks where a newer
 * object makes the older worthless, such as pictures. 0: all are kept. */
void moq_media_keep_newest(moq_client_t *m, int sub, int n);
/* Subgroups stopped so far for a newer one (moq_media_keep_newest). */
uint32_t moq_media_stopped(const moq_client_t *m, int sub);
void moq_media_unsubscribe(moq_client_t *m, int sub);

/* SUBSCRIBE `.relay/<track>`: a track the relay serves itself (daphnis:
 * `directors` at a core relay). No rendezvous; its objects come in pieces
 * as with moq_media_subscribe_parts. Asked once: if the relay refuses or
 * ends it, it is not asked again in this session. Ends with
 * moq_media_unsubscribe. Returns a slot, or -1. */
int moq_relay_subscribe(moq_client_t *m, const char *track, moq_media_part_fn fn, void *ctx);
/* The relay took it (SUBSCRIBE_OK) and it runs. */
bool moq_relay_subscribed(const moq_client_t *m, int sub);

/* PUBLISH of `<device>/<track>` with this alias. Returns a slot, or -1.
 * Check moq_media_state(); a refused publication may be tried again with
 * moq_media_publish (same slot is reused). */
int moq_media_publish(moq_client_t *m, const char *track, uint64_t alias);
typedef enum { MOQ_PUB_NONE, MOQ_PUB_WAITING, MOQ_PUB_LIVE, MOQ_PUB_REFUSED, MOQ_PUB_ENDED } moq_pub_state_t;
moq_pub_state_t moq_media_state(const moq_client_t *m, int pub);
/* One object as a datagram; returns 0 if queued. */
int moq_media_send(moq_client_t *m, int pub, uint64_t group, uint64_t ts48, const uint8_t *data, size_t len);
/* PUBLISH_DONE and release the slot. */
void moq_media_done(moq_client_t *m, int pub);

/* Media on subgroup streams (video): one stream per group, objects with
 * consecutive IDs from 0, each with the timestamp property. Returns the
 * stream ID or -1. The stream's send buffer holds `cap` bytes. */
int64_t moq_media_group_open(moq_client_t *m, int pub, uint64_t group, uint32_t cap);
/* Room for an object of `len` bytes now? */
bool moq_media_group_fits(moq_client_t *m, int64_t stream, size_t len);
/* Appends the next object; 0 if written whole (check _fits first). */
int moq_media_group_write(moq_client_t *m, int64_t stream, uint64_t ts48, const uint8_t *data, size_t len);
void moq_media_group_close(moq_client_t *m, int64_t stream);

/* FETCH (draft 10.12, 11.4.4): a standalone fetch of objects
 * [start, end) of the track `<ns>/<track>`, e.g. ns "fw/p4-eth", track
 * "0.2.0"; end object 0 means up to the end of the end group. One fetch at
 * a time. Objects come in order, each handed over in pieces as it arrives
 * (`offset + n == total` completes one); `done` is called once at the end:
 * ok when the relay closed the fetch's data stream after its last object,
 * else with the refusal's code and reason. Not called after
 * moq_fetch_cancel() or moq_client_free(). Returns 0, or -1 if a fetch is
 * running or the session is not ready. */
typedef void (*moq_fetch_piece_fn)(void *ctx, uint64_t group, uint64_t object, size_t total,
                                   size_t offset, const uint8_t *data, size_t n);
typedef void (*moq_fetch_done_fn)(void *ctx, bool ok, uint64_t code, const char *reason);
int moq_fetch(moq_client_t *m, const char *ns, const char *track,
              uint64_t start_group, uint64_t start_object, uint64_t end_group, uint64_t end_object,
              moq_fetch_piece_fn piece, moq_fetch_done_fn done, void *ctx);
void moq_fetch_cancel(moq_client_t *m);
bool moq_fetch_running(const moq_client_t *m);

/* Call often (every tick): renews media subscriptions the relay ended, and
 * cleans up: streams we finished close nicely within 3 s or are
 * dropped; the relay's streams that belong to nothing are dropped. */
void moq_tick(moq_client_t *m);

/* A stream we have finished (e.g. a video group at the end of a call):
 * QUIC may still send what is lost for 3 s, then it is dropped. */
void moq_linger(moq_client_t *m, int64_t stream);

/* The track table now. */
typedef struct {
    int tracks, max;                 /* in use, of */
    int control, requests, media, subgroups, other;
    int closing;                     /* ours, finished, waiting to close */
} moq_slots_t;
void moq_slots(const moq_client_t *m, moq_slots_t *out);

/* Feed the connection's datagrams (from qc_callbacks_t.datagram). */
void moq_on_datagram(moq_client_t *m, const uint8_t *data, size_t len);

/* vi64 (draft 1.4.1), exposed for tests. */
size_t moq_vi64_put(uint8_t *out, uint64_t v);
int moq_vi64_get(const uint8_t *in, size_t len, uint64_t *v);   /* bytes used, 0 if short */

#ifdef __cplusplus
}
#endif
