#ifndef TRUEKEEL_NATIVE_CUNIT_INTERNAL_H
#define TRUEKEEL_NATIVE_CUNIT_INTERNAL_H

#include "workspace.h"

char *tk_c_full_path(const char *path);
size_t tk_c_trim_root_len(const char *path);
int tk_c_path_inside(const char *root_full, const char *full);
char *tk_c_rel_posix(const char *root_full, const char *full);
char *tk_c_abs_posix(const char *full);
int tk_c_parse_flags(const char *root_full, const TkJson *row, char **row_file_rel,
                     char **row_dir_abs, char ***flags_out, size_t *flags_len);
char *tk_c_stderr_tail(const char *text, size_t max);
long tk_c_line_from_diag(const char *text);
int tk_c_confirmed_c_syntax(const char *stderr_text);
int tk_c_parse_ast(TkCUnit *unit, const char *root_full, const char *root_abs,
                   const char *ast_text, const char *source_text, size_t source_len,
                   char *err, size_t errcap);

#endif
