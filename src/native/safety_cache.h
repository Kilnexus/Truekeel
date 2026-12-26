#ifndef TRUEKEEL_NATIVE_SAFETY_CACHE_H
#define TRUEKEEL_NATIVE_SAFETY_CACHE_H

#include "safe_internal.h"

int safety_cache_key(const char *root, char *hex, size_t cap, char *err, size_t errcap);
int safety_cache_load(const char *cache_dir, const char *key, TkJson **report_out);
int safety_cache_store(const char *cache_dir, const char *key, const TkJson *report,
                       char *err, size_t errcap);

#endif
