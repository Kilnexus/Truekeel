#ifndef TRUEKEEL_NATIVE_ZIGRESOLVE_H
#define TRUEKEEL_NATIVE_ZIGRESOLVE_H

#include "tk_internal.h"

char *tk_zig_normalize_rel(const char *base_dir, const char *spec);
int tk_zig_module_name_ok(const char *name);
int tk_zig_resolve_import(const char *root_abs, const char *importing_file,
                          const char *module, const TkJson *modules,
                          char **provider, char **gap_detail);

#endif
