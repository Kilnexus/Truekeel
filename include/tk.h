#ifndef TRUEKEEL_TK_H
#define TRUEKEEL_TK_H

#include <stddef.h>

#ifdef _WIN32
#define TK_API __declspec(dllexport)
#else
#define TK_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Public DLL ABI preserved from the legacy core. Version 1. */
enum tk_verdict {
    TK_PASSED = 0,
    TK_VIOLATED = 1,
    TK_INCOMPLETE = 2
};

enum tk_issue {
    TK_ISSUE_OK = 0,
    TK_ISSUE_MISSING = 1,
    TK_ISSUE_DUPLICATE = 2,
    TK_ISSUE_UNEXPECTED = 3,
    TK_ISSUE_INVALID = 4
};

struct tk_evidence {
    const char *key;
    int status;
    unsigned issue;
};

struct tk_budget {
    size_t lines;
    size_t bytes;
};

struct zig_facts {
    size_t syntax;
    size_t implementation;
    size_t type_spec;
    size_t route;
    size_t decls;
};
typedef struct zig_facts tk_zig_facts;

typedef void (*tk_include_fn)(size_t line, const char *path);
typedef void (*tk_zig_node_fn)(unsigned kind, size_t start, size_t end,
                               size_t name_pos, size_t name_len, unsigned flags);

TK_API int tk_reconcile(struct tk_evidence *plan, size_t n,
                        struct tk_evidence *observed, size_t m,
                        size_t violations, size_t gaps);
TK_API int tk_budget(const char *text, size_t size, size_t max_lines,
                     size_t max_bytes, struct tk_budget *out);
TK_API int tk_zig(const char *text, size_t size, int facade, int check_owner,
                  const char *expected, struct zig_facts *facts);
TK_API int tk_includes(const char *text, size_t size, tk_include_fn emit);

#ifdef __cplusplus
}
#endif

#endif
