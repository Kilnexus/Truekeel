#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "../include/tk.h"

extern int tk_parse_zig(const unsigned char *data, size_t size,
                        const unsigned char *expected, struct zig_facts *facts);

/* Merge ordered canonical keys. Neither list may contain repeated entries. */
TK_API int tk_reconcile(struct tk_evidence *plan, size_t n, struct tk_evidence *observed,
                        size_t m, size_t violations, size_t gaps) {
    if ((n && !plan) || (m && !observed)) return TK_INCOMPLETE;
    if (!n) ++gaps;
    size_t i = 0, j = 0;
    while (i < n || j < m) {
        if (i < n && !plan[i].key) {
            plan[i++].issue = TK_ISSUE_INVALID;
            ++gaps;
            continue;
        }
        if (j < m && !observed[j].key) {
            observed[j++].issue = TK_ISSUE_INVALID;
            ++gaps;
            continue;
        }
        if (i && i < n && strcmp(plan[i-1].key, plan[i].key) >= 0) {
            plan[i++].issue = TK_ISSUE_DUPLICATE;
            ++gaps;
            continue;
        }
        if (j && j < m && strcmp(observed[j-1].key, observed[j].key) >= 0) {
            observed[j++].issue = TK_ISSUE_DUPLICATE;
            ++gaps;
            continue;
        }
        int cmp = i == n ? 1 : j == m ? -1 : strcmp(plan[i].key, observed[j].key);
        if (cmp < 0) {
            plan[i++].issue = TK_ISSUE_MISSING;
            ++gaps;
        } else if (cmp > 0) {
            observed[j++].issue = TK_ISSUE_UNEXPECTED;
            ++gaps;
        } else {
            switch (observed[j].status) {
                case TK_PASSED: break;
                case TK_VIOLATED: ++violations; break;
                case TK_INCOMPLETE: ++gaps; break;
                default: observed[j].issue = TK_ISSUE_INVALID; ++gaps;
            }
            ++i;
            ++j;
        }
    }
    if (gaps) return TK_INCOMPLETE;
    return violations ? TK_VIOLATED : TK_PASSED;
}

TK_API int tk_budget(const char *text, size_t size, size_t max_lines, size_t max_bytes,
                     struct tk_budget *out) {
    if (!out || (size && !text)) return TK_INCOMPLETE;
    size_t lines = size && text[size - 1] != '\n';
    for (size_t i = 0; i < size; ++i) lines += text[i] == '\n';
    out->lines = lines;
    out->bytes = size;
    return (lines > max_lines || (max_bytes && size > max_bytes)) ? TK_VIOLATED : TK_PASSED;
}

TK_API int tk_zig(const char *text, size_t size, int facade, int check_owner,
                  const char *expected, struct zig_facts *facts) {
    if (!facts || (size && !text) || !expected) return TK_INCOMPLETE;
    int result = tk_parse_zig((const unsigned char *)text, size,
                              (const unsigned char *)expected, facts);
    if (result != TK_PASSED) return result;
    if (!facade) facts->implementation = 0;
    if (!check_owner) facts->type_spec = 0;
    if (!*expected) facts->route = 0;
    return facts->implementation || facts->type_spec || facts->route ? TK_VIOLATED : TK_PASSED;
}

typedef void (*include_fn)(size_t line, const char *path);
static char *skip_space(char *p) {
    while (*p && strchr(" \t\v\f\r", *p)) ++p;
    return p;
}

static void directive(char *line, size_t start, include_fn emit) {
    char *p = skip_space(line);
    if (*p != '#') return;
    p = skip_space(p + 1);
    if (strncmp(p, "include", 7)) return;
    p = skip_space(p + 7);
    if (*p != '"' && *p != '<') return;
    char *end = strchr(p + 1, *p == '<' ? '>' : '"');
    if (end) {
        *end = 0;
        emit(start, p + 1);
    }
}

/* Literal includes in all branches. Splice physical lines before stripping comments.
   Keep string and character literals intact so comment markers cannot create directives. */
TK_API int tk_includes(const char *text, size_t size, tk_include_fn emit) {
    if ((size && !text) || size == (size_t)-1) return TK_INCOMPLETE;
    char *line = malloc(size + 1);
    if (!line) return TK_INCOMPLETE;
    int result = TK_PASSED;
    size_t start = 1, number = 1, used = 0;
    int block = 0;
    for (size_t i = 0; i <= size; ++i) {
        if (i < size && text[i] == '\\' && i + 1 < size && text[i + 1] == '\n') {
            ++i;
            ++number;
            continue;
        }
        if (i < size && text[i] != '\n') {
            line[used++] = text[i];
            continue;
        }
        line[used] = 0;
        char quote = 0;
        for (size_t j = 0; j < used; ++j) {
            if (block) {
                if (line[j] == '*' && line[j + 1] == '/') {
                    block = 0;
                    line[j++] = ' ';
                }
                line[j] = ' ';
            } else if (quote) {
                if (line[j] == '\\' && j + 1 < used) ++j;
                else if (line[j] == quote) quote = 0;
            } else if (line[j] == '"' || line[j] == '\'') {
                quote = line[j];
            } else if (line[j] == '/' && line[j + 1] == '/') {
                line[j] = 0;
                break;
            } else if (line[j] == '/' && line[j + 1] == '*') {
                block = 1;
                line[j++] = ' ';
                line[j] = ' ';
            }
        }
        if (emit) directive(line, start, emit);
        used = 0;
        start = ++number;
    }
    free(line);
    if (block) result = TK_INCOMPLETE;
    return result;
}
