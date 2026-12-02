/* Included before everything in the host build (run.sh). macOS has a sig_t
 * of its own (signal handlers) in its C library: its headers come first,
 * then ours is renamed for this build only. */
#pragma once
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define sig_t doorbell_sig_t
