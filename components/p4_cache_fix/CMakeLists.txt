# WHOLE_ARCHIVE: nothing references this file, so without it the linker
# would drop the constructor.
idf_component_register(SRCS "p4_cache_fix.c"
                       PRIV_REQUIRES hal log
                       WHOLE_ARCHIVE)
