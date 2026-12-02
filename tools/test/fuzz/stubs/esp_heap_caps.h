/* Fuzz stand-in: every heap is the C heap, so the address sanitizer sees it. */
#pragma once
#include <stdlib.h>
#define MALLOC_CAP_8BIT     (1 << 2)
#define MALLOC_CAP_DEFAULT  (1 << 12)
#define MALLOC_CAP_INTERNAL (1 << 11)
#define MALLOC_CAP_SPIRAM   (1 << 10)
#define heap_caps_malloc(n, caps) ((void)(caps), malloc(n))
#define heap_caps_calloc(k, n, caps) ((void)(caps), calloc((k), (n)))
#define heap_caps_free(p) free(p)
