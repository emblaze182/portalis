#pragma once
#include <stddef.h>

/* Run the known-answer tests. Returns the number of failures and writes a
 * one-line summary. Logs each test and the timings. */
int dc_selftest_run(char *summary, size_t summary_len);
