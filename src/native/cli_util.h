#ifndef TRUEKEEL_NATIVE_CLI_UTIL_H
#define TRUEKEEL_NATIVE_CLI_UTIL_H

#include "tk_internal.h"

#ifndef TK_NATIVE_VERSION
#define TK_NATIVE_VERSION "0.1.0"
#endif

typedef struct TkStringList {
    char **items;
    size_t len;
    size_t cap;
} TkStringList;

void tk_string_list_init(TkStringList *list);
void tk_string_list_free(TkStringList *list);
int tk_string_list_add(TkStringList *list, const char *text);
int tk_collect_budget_files(const char *directory, TkStringList *out,
                            char *err, size_t errcap);
char *tk_relative_label(const char *root, const char *path, int root_is_dir);
int tk_parse_positive_int(const char *text, unsigned long long *out);
void tk_print_findings(const TkFindings *findings);
TkJson *tk_new_json_string_array(const char *const *items, size_t count);
int tk_evidence_cmp(const void *left, const void *right);
TkJson *tk_evidence_rows_json(struct tk_evidence *rows, size_t count, int observed);
int tk_publish_report(const char *path, const TkJson *report, int create_parent,
                      char *err, size_t errcap);
int tk_json_take(TkJson *object, const char *key, TkJson **value);

int tk_cmd_safety(int argc, char **argv);
int tk_safety_builtin_scan(const char *root, int root_is_dir, int root_is_file,
                           unsigned long long max_lines, TkFindings *findings,
                           TkJson *checked);

#endif
