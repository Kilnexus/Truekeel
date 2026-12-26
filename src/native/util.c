#include "tk_internal.h"

#include <inttypes.h>
#include <io.h>
#include <math.h>
#include <process.h>
#include <sys/stat.h>

static long g_fail_alloc_after = -1;

void tk_test_fail_alloc_after(long countdown) {
    g_fail_alloc_after = countdown;
}

static int tk_should_fail_alloc(void) {
    if (g_fail_alloc_after < 0) return 0;
    if (g_fail_alloc_after == 0) return 1;
    --g_fail_alloc_after;
    return 0;
}

void *tk_malloc(size_t size) {
    if (tk_should_fail_alloc()) return NULL;
    return malloc(size ? size : 1);
}

void *tk_calloc(size_t count, size_t size) {
    if (count && size > SIZE_MAX / count) return NULL;
    if (tk_should_fail_alloc()) return NULL;
    return calloc(count ? count : 1, size ? size : 1);
}

void *tk_realloc(void *ptr, size_t size) {
    if (tk_should_fail_alloc()) return NULL;
    return realloc(ptr, size ? size : 1);
}

char *tk_strndup(const char *text, size_t len) {
    if (!text) return NULL;
    if (len == SIZE_MAX) return NULL;
    char *copy = (char *)tk_malloc(len + 1);
    if (!copy) return NULL;
    if (len) memcpy(copy, text, len);
    copy[len] = '\0';
    return copy;
}

char *tk_strdup(const char *text) {
    return text ? tk_strndup(text, strlen(text)) : NULL;
}

void tk_set_error(char *err, size_t cap, const char *fmt, ...) {
    if (!err || !cap) return;
    va_list args;
    va_start(args, fmt);
    vsnprintf(err, cap, fmt, args);
    va_end(args);
    err[cap - 1] = '\0';
}

void tk_buf_init(TkBuf *buf) {
    if (!buf) return;
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}

void tk_buf_free(TkBuf *buf) {
    if (!buf) return;
    free(buf->data);
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}

int tk_buf_reserve(TkBuf *buf, size_t extra) {
    if (!buf) return 0;
    if (extra > SIZE_MAX - buf->len - 1) return 0;
    size_t need = buf->len + extra + 1;
    if (need <= buf->cap) return 1;
    size_t cap = buf->cap ? buf->cap : 128;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    char *next = (char *)tk_realloc(buf->data, cap);
    if (!next) return 0;
    buf->data = next;
    buf->cap = cap;
    if (buf->len < cap) buf->data[buf->len] = '\0';
    return 1;
}

int tk_buf_append(TkBuf *buf, const void *data, size_t len) {
    if (!buf || (len && !data)) return 0;
    if (!tk_buf_reserve(buf, len)) return 0;
    if (len) memcpy(buf->data + buf->len, data, len);
    buf->len += len;
    buf->data[buf->len] = '\0';
    return 1;
}

int tk_buf_puts(TkBuf *buf, const char *text) {
    return text && tk_buf_append(buf, text, strlen(text));
}

int tk_buf_putc(TkBuf *buf, char ch) {
    return tk_buf_append(buf, &ch, 1);
}

int tk_buf_printf(TkBuf *buf, const char *fmt, ...) {
    if (!buf || !fmt) return 0;
    va_list args;
    va_start(args, fmt);
    va_list copy;
    va_copy(copy, args);
    int needed = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (needed < 0) {
        va_end(args);
        return 0;
    }
    if (!tk_buf_reserve(buf, (size_t)needed)) {
        va_end(args);
        return 0;
    }
    int written = vsnprintf(buf->data + buf->len, buf->cap - buf->len, fmt, args);
    va_end(args);
    if (written != needed) return 0;
    buf->len += (size_t)needed;
    return 1;
}

int tk_utf8_encode_one(TkBuf *buf, uint32_t cp) {
    if (cp <= 0x7F) return tk_buf_putc(buf, (char)cp);
    if (cp <= 0x7FF) {
        char out[2] = {(char)(0xC0 | (cp >> 6)), (char)(0x80 | (cp & 0x3F))};
        return tk_buf_append(buf, out, sizeof(out));
    }
    if (cp <= 0xFFFF) {
        if (cp >= 0xD800 && cp <= 0xDFFF) return 0;
        char out[3] = {(char)(0xE0 | (cp >> 12)), (char)(0x80 | ((cp >> 6) & 0x3F)),
                       (char)(0x80 | (cp & 0x3F))};
        return tk_buf_append(buf, out, sizeof(out));
    }
    if (cp <= 0x10FFFF) {
        char out[4] = {(char)(0xF0 | (cp >> 18)), (char)(0x80 | ((cp >> 12) & 0x3F)),
                       (char)(0x80 | ((cp >> 6) & 0x3F)), (char)(0x80 | (cp & 0x3F))};
        return tk_buf_append(buf, out, sizeof(out));
    }
    return 0;
}

int tk_utf8_decode_one(const unsigned char *text, size_t len, size_t *used, uint32_t *cp) {
    if (!text || !len || !used || !cp) return 0;
    unsigned char c = text[0];
    if (c < 0x80) {
        *cp = c;
        *used = 1;
        return 1;
    }
    size_t n;
    uint32_t value;
    uint32_t min;
    if ((c & 0xE0) == 0xC0) {
        n = 2;
        value = c & 0x1F;
        min = 0x80;
    } else if ((c & 0xF0) == 0xE0) {
        n = 3;
        value = c & 0x0F;
        min = 0x800;
    } else if ((c & 0xF8) == 0xF0) {
        n = 4;
        value = c & 0x07;
        min = 0x10000;
    } else {
        return 0;
    }
    if (len < n) return 0;
    for (size_t i = 1; i < n; ++i) {
        if ((text[i] & 0xC0) != 0x80) return 0;
        value = (value << 6) | (text[i] & 0x3F);
    }
    if (value < min || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) return 0;
    *cp = value;
    *used = n;
    return 1;
}

int tk_utf8_valid(const char *text, size_t len) {
    if (!text && len) return 0;
    size_t pos = 0;
    while (pos < len) {
        size_t used = 0;
        uint32_t cp = 0;
        if (!tk_utf8_decode_one((const unsigned char *)text + pos, len - pos, &used, &cp)) return 0;
        pos += used;
    }
    return 1;
}

int tk_buf_append_json_string(TkBuf *buf, const char *text, size_t len, int ensure_ascii) {
    if (!tk_buf_putc(buf, '"')) return 0;
    size_t pos = 0;
    while (pos < len) {
        unsigned char c = (unsigned char)text[pos];
        if (c < 0x80) {
            switch (c) {
                case '"': if (!tk_buf_puts(buf, "\\\"")) return 0; break;
                case '\\': if (!tk_buf_puts(buf, "\\\\")) return 0; break;
                case '\b': if (!tk_buf_puts(buf, "\\b")) return 0; break;
                case '\f': if (!tk_buf_puts(buf, "\\f")) return 0; break;
                case '\n': if (!tk_buf_puts(buf, "\\n")) return 0; break;
                case '\r': if (!tk_buf_puts(buf, "\\r")) return 0; break;
                case '\t': if (!tk_buf_puts(buf, "\\t")) return 0; break;
                default:
                    if (c < 0x20) {
                        if (!tk_buf_printf(buf, "\\u%04x", (unsigned)c)) return 0;
                    } else if (!tk_buf_putc(buf, (char)c)) {
                        return 0;
                    }
            }
            ++pos;
            continue;
        }
        size_t used = 0;
        uint32_t cp = 0;
        if (!tk_utf8_decode_one((const unsigned char *)text + pos, len - pos, &used, &cp)) {
            if (!tk_buf_puts(buf, ensure_ascii ? "\\ufffd" : "\xEF\xBF\xBD")) return 0;
            ++pos;
            continue;
        }
        if (ensure_ascii) {
            if (cp <= 0xFFFF) {
                if (!tk_buf_printf(buf, "\\u%04x", (unsigned)cp)) return 0;
            } else {
                uint32_t v = cp - 0x10000;
                if (!tk_buf_printf(buf, "\\u%04x\\u%04x", (unsigned)(0xD800 | (v >> 10)),
                                   (unsigned)(0xDC00 | (v & 0x3FF)))) return 0;
            }
        } else if (!tk_buf_append(buf, text + pos, used)) {
            return 0;
        }
        pos += used;
    }
    return tk_buf_putc(buf, '"');
}

const char *tk_status_name(int status) {
    switch (status) {
        case TK_PASSED: return "PASSED";
        case TK_VIOLATED: return "VIOLATED";
        case TK_INCOMPLETE: return "INCOMPLETE";
        default: return "INCOMPLETE";
    }
}

int tk_status_from_name(const char *name) {
    if (!name) return -1;
    if (!strcmp(name, "PASSED")) return TK_PASSED;
    if (!strcmp(name, "VIOLATED")) return TK_VIOLATED;
    if (!strcmp(name, "INCOMPLETE")) return TK_INCOMPLETE;
    return -1;
}

int tk_status_combine(int a, int b) {
    if (a == TK_INCOMPLETE || b == TK_INCOMPLETE) return TK_INCOMPLETE;
    if (a == TK_VIOLATED || b == TK_VIOLATED) return TK_VIOLATED;
    return TK_PASSED;
}

const char *tk_issue_name(unsigned issue) {
    switch (issue) {
        case TK_ISSUE_OK: return "NONE";
        case TK_ISSUE_MISSING: return "MISSING";
        case TK_ISSUE_DUPLICATE: return "DUPLICATE";
        case TK_ISSUE_UNEXPECTED: return "UNEXPECTED";
        case TK_ISSUE_INVALID: return "INVALID";
        default: return "UNKNOWN";
    }
}

void tk_findings_init(TkFindings *list) {
    list->items = NULL;
    list->len = 0;
    list->cap = 0;
}

void tk_findings_free(TkFindings *list) {
    if (!list) return;
    for (size_t i = 0; i < list->len; ++i) {
        free(list->items[i].rule);
        free(list->items[i].path);
        free(list->items[i].detail);
        free(list->items[i].target);
    }
    free(list->items);
    list->items = NULL;
    list->len = 0;
    list->cap = 0;
}

int tk_findings_add(TkFindings *list, int status, const char *rule,
                    const char *path, long long line, const char *target,
                    const char *detail) {
    if (!list || !rule || !path || !detail) return 0;
    if (list->len == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 8;
        if (cap < list->cap || cap > SIZE_MAX / sizeof(TkFinding)) return 0;
        TkFinding *next = (TkFinding *)tk_realloc(list->items, cap * sizeof(TkFinding));
        if (!next) return 0;
        list->items = next;
        list->cap = cap;
    }
    TkFinding *item = &list->items[list->len];
    memset(item, 0, sizeof(*item));
    item->status = status;
    item->rule = tk_strdup(rule);
    item->path = tk_strdup(path);
    item->detail = tk_strdup(detail);
    item->target = target ? tk_strdup(target) : NULL;
    item->line = line;
    item->has_line = line >= 0;
    if (!item->rule || !item->path || !item->detail || (target && !item->target)) {
        free(item->rule);
        free(item->path);
        free(item->detail);
        free(item->target);
        memset(item, 0, sizeof(*item));
        return 0;
    }
    ++list->len;
    return 1;
}

int tk_findings_addf(TkFindings *list, int status, const char *rule,
                     const char *path, long long line, const char *target,
                     const char *fmt, ...) {
    if (!fmt) return 0;
    va_list args;
    va_start(args, fmt);
    va_list copy;
    va_copy(copy, args);
    int needed = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (needed < 0) {
        va_end(args);
        return 0;
    }
    char *detail = (char *)tk_malloc((size_t)needed + 1);
    if (!detail) {
        va_end(args);
        return 0;
    }
    vsnprintf(detail, (size_t)needed + 1, fmt, args);
    va_end(args);
    int ok = tk_findings_add(list, status, rule, path, line, target, detail);
    free(detail);
    return ok;
}

int tk_findings_status(const TkFindings *list, int default_status) {
    int status = default_status;
    for (size_t i = 0; i < list->len; ++i) status = tk_status_combine(status, list->items[i].status);
    return status;
}

static int tk_finding_cmp(const void *left, const void *right) {
    const TkFinding *a = (const TkFinding *)left;
    const TkFinding *b = (const TkFinding *)right;
    int c = strcmp(a->rule, b->rule);
    if (c) return c;
    c = strcmp(a->path, b->path);
    if (c) return c;
    if (a->has_line != b->has_line) return a->has_line ? 1 : -1;
    if (a->line < b->line) return -1;
    if (a->line > b->line) return 1;
    c = strcmp(a->detail, b->detail);
    if (c) return c;
    return a->status - b->status;
}

void tk_findings_sort(TkFindings *list) {
    if (list && list->len > 1) {
        qsort(list->items, list->len, sizeof(TkFinding), tk_finding_cmp);
    }
}

TkJson *tk_findings_to_json(const TkFindings *list) {
    TkJson *array = tk_json_new_array(list ? list->len : 0);
    if (!array) return NULL;
    if (!list) return array;
    for (size_t i = 0; i < list->len; ++i) {
        const TkFinding *item = &list->items[i];
        TkJson *obj = tk_json_new_object(6);
        if (!obj || !tk_json_object_set_z(obj, "status", tk_status_name(item->status)) ||
            !tk_json_object_set_z(obj, "rule", item->rule) ||
            !tk_json_object_set_z(obj, "path", item->path) ||
            !tk_json_object_set_z(obj, "detail", item->detail) ||
            !tk_json_object_set(obj, "line", item->has_line ? tk_json_new_int(item->line) : tk_json_new_null())) {
            tk_json_free(obj);
            tk_json_free(array);
            return NULL;
        }
        if (item->target && !tk_json_object_set_z(obj, "target", item->target)) {
            tk_json_free(obj);
            tk_json_free(array);
            return NULL;
        }
        if (!tk_json_array_push(array, obj)) {
            tk_json_free(obj);
            tk_json_free(array);
            return NULL;
        }
    }
    return array;
}

void tk_ledger_run(TkLedger *ledger, struct tk_evidence *plan, size_t nplan,
                   struct tk_evidence *observed, size_t nobs) {
    memset(ledger, 0, sizeof(*ledger));
    ledger->plan = plan;
    ledger->nplan = nplan;
    ledger->observed = observed;
    ledger->nobs = nobs;
    if (nplan && !plan) {
        ledger->gaps = 1;
        ledger->verdict = TK_INCOMPLETE;
        return;
    }
    if (nobs && !observed) {
        ledger->gaps = 1;
        ledger->verdict = TK_INCOMPLETE;
        return;
    }
    if (!nplan) ++ledger->gaps;
    size_t i = 0, j = 0;
    while (i < nplan || j < nobs) {
        if (i < nplan && !plan[i].key) {
            plan[i++].issue = TK_ISSUE_INVALID;
            ++ledger->gaps;
            continue;
        }
        if (j < nobs && !observed[j].key) {
            observed[j++].issue = TK_ISSUE_INVALID;
            ++ledger->gaps;
            continue;
        }
        if (i && i < nplan && strcmp(plan[i - 1].key, plan[i].key) >= 0) {
            plan[i++].issue = TK_ISSUE_DUPLICATE;
            ++ledger->gaps;
            continue;
        }
        if (j && j < nobs && strcmp(observed[j - 1].key, observed[j].key) >= 0) {
            observed[j++].issue = TK_ISSUE_DUPLICATE;
            ++ledger->gaps;
            continue;
        }
        int cmp = i == nplan ? 1 : (j == nobs ? -1 : strcmp(plan[i].key, observed[j].key));
        if (cmp < 0) {
            plan[i++].issue = TK_ISSUE_MISSING;
            ++ledger->gaps;
        } else if (cmp > 0) {
            observed[j++].issue = TK_ISSUE_UNEXPECTED;
            ++ledger->gaps;
        } else {
            switch (observed[j].status) {
                case TK_PASSED: break;
                case TK_VIOLATED: ++ledger->violations; break;
                case TK_INCOMPLETE: ++ledger->gaps; break;
                default: observed[j].issue = TK_ISSUE_INVALID; ++ledger->gaps;
            }
            ++i;
            ++j;
        }
    }
    ledger->verdict = ledger->gaps ? TK_INCOMPLETE : (ledger->violations ? TK_VIOLATED : TK_PASSED);
}
