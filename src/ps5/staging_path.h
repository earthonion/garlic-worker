#ifndef GARLIC_STAGING_PATH_H
#define GARLIC_STAGING_PATH_H

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Each worker owns one mount and one staging namespace. */
static inline int garlic_staging_path(char *out, size_t size, int worker,
                                      int sample, const char *name) {
    if (!out || !size || worker < 0 || worker >= 8 || !name || !*name ||
        strchr(name, '/') || strcmp(name, ".") == 0 ||
        strcmp(name, "..") == 0) return -1;
    int n = snprintf(out, size, "/data/save_files/_%s_%d_%s",
                     sample ? "sample" : "work", worker, name);
    return n > 0 && (size_t)n < size ? 0 : -1;
}

#endif
