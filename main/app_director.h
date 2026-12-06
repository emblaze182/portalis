/*
 * The directors: where the doorbell connects when no local relay can be
 * reached. A director answers with relays to try, in order, the list of
 * all directors and its time (dir_answer.h). The answer is held as long
 * as it says; the list is kept in flash and replaces the firmware's.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "dir_answer.h"

/* The answer held, while it is valid; else the directors are asked: the
 * saved list (or the firmware's before there is one), IPv6 first, then
 * the DNS name. `idle` runs while it waits. NULL when none answered. Only
 * the MoQT task; the answer stays until the next call. */
const dir_answer_t *app_director_answer(void (*idle)(void));

/* The answer held, while it is valid; NULL without asking. */
const dir_answer_t *app_director_held(void);

/* A list of directors from a core relay: kept in place of the saved one,
 * unless empty. */
void app_director_take_list(const char *json, size_t len);
