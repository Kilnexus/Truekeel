#ifndef TRUEKEEL_NATIVE_INTERNAL_H
#define TRUEKEEL_NATIVE_INTERNAL_H

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "../../include/tk.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wchar.h>
#endif

#define TK_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define TK_NATIVE_VERSION "0.1.0"

/* Allocation wrappers. The test-only countdown fails deterministically. */
void *tk_malloc(size_t size);
void *tk_calloc(size_t count, size_t size);
void *tk_realloc(void *ptr, size_t size);
char *tk_strdup(const char *text);
char *tk_strndup(const char *text, size_t len);
void tk_test_fail_alloc_after(long countdown);

void tk_set_error(char *err, size_t cap, const char *fmt, ...);

typedef struct TkBuf {
    char *data;
    size_t len;
    size_t cap;
} TkBuf;

void tk_buf_init(TkBuf *buf);
void tk_buf_free(TkBuf *buf);
int tk_buf_reserve(TkBuf *buf, size_t extra);
int tk_buf_append(TkBuf *buf, const void *data, size_t len);
int tk_buf_puts(TkBuf *buf, const char *text);
int tk_buf_putc(TkBuf *buf, char ch);
int tk_buf_printf(TkBuf *buf, const char *fmt, ...);
int tk_buf_append_json_string(TkBuf *buf, const char *text, size_t len, int ensure_ascii);

/* UTF-8 and JSON canonicalization helpers. */
int tk_utf8_decode_one(const unsigned char *text, size_t len, size_t *used, uint32_t *cp);
int tk_utf8_encode_one(TkBuf *buf, uint32_t cp);
int tk_utf8_valid(const char *text, size_t len);

/* SHA-256. */
typedef struct TkSha256 {
    uint32_t h[8];
    uint64_t bytes;
    unsigned char block[64];
    size_t used;
} TkSha256;
void tk_sha256_init(TkSha256 *ctx);
void tk_sha256_update(TkSha256 *ctx, const void *data, size_t len);
void tk_sha256_final(TkSha256 *ctx, unsigned char out[32]);
void tk_sha256_hex(const void *data, size_t len, char out[65]);

/* JSON DOM. Duplicate object keys are rejected when requested by the caller. */
typedef enum TkJsonKind {
    TK_JSON_NULL = 0,
    TK_JSON_BOOL,
    TK_JSON_INT,
    TK_JSON_DOUBLE,
    TK_JSON_STRING,
    TK_JSON_ARRAY,
    TK_JSON_OBJECT
} TkJsonKind;

typedef struct TkJson TkJson;
typedef struct TkJsonMember {
    char *key;
    TkJson *value;
} TkJsonMember;

struct TkJson {
    TkJsonKind kind;
    size_t line;
    union {
        int boolean;
        long long integer;
        double number;
        struct {
            char *data;
            size_t len;
        } string;
        struct {
            TkJson **items;
            size_t len;
            size_t cap;
        } array;
        struct {
            TkJsonMember *members;
            size_t len;
            size_t cap;
        } object;
    } as;
};

TkJson *tk_json_parse(const char *text, size_t len, char *err, size_t errcap,
                      int reject_duplicates);
void tk_json_free(TkJson *value);
TkJson *tk_json_new_null(void);
TkJson *tk_json_new_bool(int value);
TkJson *tk_json_new_int(long long value);
TkJson *tk_json_new_double(double value);
TkJson *tk_json_new_string(const char *text, size_t len);
TkJson *tk_json_new_string_z(const char *text);
TkJson *tk_json_new_array(size_t reserve);
TkJson *tk_json_new_object(size_t reserve);
int tk_json_array_push(TkJson *array, TkJson *value);
int tk_json_object_set(TkJson *object, const char *key, TkJson *value);
int tk_json_object_set_z(TkJson *object, const char *key, const char *value);
int tk_json_object_set_int(TkJson *object, const char *key, long long value);
int tk_json_object_set_bool(TkJson *object, const char *key, int value);
int tk_json_object_set_null(TkJson *object, const char *key);
const TkJson *tk_json_get(const TkJson *object, const char *key);
const char *tk_json_get_str(const TkJson *object, const char *key, const char *fallback);
long long tk_json_get_int(const TkJson *object, const char *key, long long fallback);
int tk_json_get_bool(const TkJson *object, const char *key, int fallback);
int tk_json_write(TkBuf *out, const TkJson *value, int pretty, int ensure_ascii);
int tk_json_digest(const TkJson *value, char out_hex[65]);

/* Status and findings. */
const char *tk_status_name(int status);
int tk_status_from_name(const char *name);
int tk_status_combine(int a, int b);

typedef struct TkFinding {
    int status;
    char *rule;
    char *path;
    char *detail;
    char *target;
    long long line;
    int has_line;
} TkFinding;

typedef struct TkFindings {
    TkFinding *items;
    size_t len;
    size_t cap;
} TkFindings;

void tk_findings_init(TkFindings *list);
void tk_findings_free(TkFindings *list);
int tk_findings_add(TkFindings *list, int status, const char *rule,
                    const char *path, long long line, const char *target,
                    const char *detail);
int tk_findings_addf(TkFindings *list, int status, const char *rule,
                     const char *path, long long line, const char *target,
                     const char *fmt, ...);
int tk_findings_status(const TkFindings *list, int default_status);
void tk_findings_sort(TkFindings *list);
TkJson *tk_findings_to_json(const TkFindings *list);

/* Internal evidence ledger uses the same merge rules as tk_reconcile and also
   retains issue counters so callers can preserve violations and gaps together. */
typedef struct TkLedger {
    struct tk_evidence *plan;
    size_t nplan;
    struct tk_evidence *observed;
    size_t nobs;
    size_t violations;
    size_t gaps;
    int verdict;
} TkLedger;

void tk_ledger_run(TkLedger *ledger, struct tk_evidence *plan, size_t nplan,
                   struct tk_evidence *observed, size_t nobs);
const char *tk_issue_name(unsigned issue);

/* Filesystem and binary I/O. Paths are UTF-8 and converted to UTF-16 on Windows. */
int tk_utf8_to_wide(const char *text, wchar_t **out);
char *tk_wide_to_utf8(const wchar_t *text);
int tk_path_exists(const char *path);
int tk_path_local_file(const char *root, const char *relative);
int tk_path_is_file(const char *path);
int tk_path_is_dir(const char *path);
int tk_path_ensure_dir(const char *path);
char *tk_path_join(const char *left, const char *right);
char *tk_path_dirname(const char *path);
char *tk_path_basename(const char *path);
int tk_path_is_clean_relative(const char *path);
int tk_read_file(const char *path, TkBuf *out, size_t max_bytes,
                 char *err, size_t errcap);
int tk_write_atomic_ex(const char *path, const void *data, size_t len,
                       int fail_stage, char *err, size_t errcap);
int tk_write_atomic(const char *path, const void *data, size_t len,
                    char *err, size_t errcap);
void tk_run_id(char out[33]);
void tk_utc_now(char *out, size_t cap);

/* Native process runner (Windows CreateProcessW). */
typedef struct TkProcessResult {
    int exit_code;
    int timed_out;
    int launch_error;
    DWORD win_error;
    TkBuf stdout_text;
    TkBuf stderr_text;
    double seconds;
} TkProcessResult;

void tk_process_result_init(TkProcessResult *result);
void tk_process_result_free(TkProcessResult *result);
int tk_run_process(const char *const *argv, size_t argc, const char *cwd,
                   const char *const *env_names, const char *const *env_values,
                   size_t env_count, int timeout_ms, TkProcessResult *result,
                   char *err, size_t errcap);

#endif
