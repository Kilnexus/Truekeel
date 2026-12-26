#include "cli_util.h"

void tk_string_list_init(TkStringList *list) {
    list->items = NULL;
    list->len = 0;
    list->cap = 0;
}

void tk_string_list_free(TkStringList *list) {
    for (size_t i = 0; i < list->len; ++i) free(list->items[i]);
    free(list->items);
    tk_string_list_init(list);
}

int tk_string_list_add(TkStringList *list, const char *text) {
    if (list->len == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 16;
        if (cap < list->cap || cap > SIZE_MAX / sizeof(char *)) return 0;
        char **next = (char **)tk_realloc(list->items, cap * sizeof(char *));
        if (!next) return 0;
        list->items = next;
        list->cap = cap;
    }
    char *copy = tk_strdup(text);
    if (!copy) return 0;
    list->items[list->len++] = copy;
    return 1;
}

static int tk_string_cmp(const void *left, const void *right) {
    const char *const *a = (const char *const *)left;
    const char *const *b = (const char *const *)right;
    return strcmp(*a, *b);
}

static int tk_name_excluded(const wchar_t *name) {
    static const wchar_t *const excluded[] = {
        L".git", L".agent", L".tmp", L".to_delete", L".zig-cache", L"zig-out", L"__pycache__"
    };
    for (size_t i = 0; i < TK_ARRAY_LEN(excluded); ++i) {
        if (!_wcsicmp(name, excluded[i])) return 1;
    }
    return 0;
}

static int tk_has_source_extension(const wchar_t *name) {
    const wchar_t *dot = wcsrchr(name, L'.');
    return dot && (!_wcsicmp(dot, L".c") || !_wcsicmp(dot, L".h") || !_wcsicmp(dot, L".zig"));
}

int tk_collect_budget_files(const char *directory, TkStringList *out,
                            char *err, size_t errcap) {
    char *pattern = tk_path_join(directory, "*");
    if (!pattern) {
        tk_set_error(err, errcap, "allocation failed");
        return 0;
    }
    wchar_t *pattern_wide = NULL;
    if (!tk_utf8_to_wide(pattern, &pattern_wide)) {
        tk_set_error(err, errcap, "invalid directory path");
        free(pattern);
        return 0;
    }
    free(pattern);
    WIN32_FIND_DATAW data;
    HANDLE handle = FindFirstFileW(pattern_wide, &data);
    free(pattern_wide);
    if (handle == INVALID_HANDLE_VALUE) {
        DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_NO_MORE_FILES) return 1;
        tk_set_error(err, errcap, "cannot enumerate directory (win32 error %lu)", (unsigned long)code);
        return 0;
    }
    int ok = 1;
    for (;;) {
        if (wcscmp(data.cFileName, L".") && wcscmp(data.cFileName, L"..")) {
            char *name = tk_wide_to_utf8(data.cFileName);
            char *full = name ? tk_path_join(directory, name) : NULL;
            free(name);
            if (!full) {
                tk_set_error(err, errcap, "allocation failed while enumerating");
                ok = 0;
                break;
            }
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!tk_name_excluded(data.cFileName) &&
                    !(data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    if (!tk_collect_budget_files(full, out, err, errcap)) ok = 0;
                }
                free(full);
                if (!ok) break;
            } else if (tk_has_source_extension(data.cFileName)) {
                if (!tk_string_list_add(out, full)) {
                    tk_set_error(err, errcap, "allocation failed while enumerating");
                    free(full);
                    ok = 0;
                    break;
                }
                free(full);
            } else {
                free(full);
            }
        }
        if (!FindNextFileW(handle, &data)) {
            DWORD code = GetLastError();
            if (code != ERROR_NO_MORE_FILES) {
                tk_set_error(err, errcap, "directory enumeration failed (win32 error %lu)",
                             (unsigned long)code);
                ok = 0;
            }
            break;
        }
    }
    FindClose(handle);
    if (ok && out->len > 1) qsort(out->items, out->len, sizeof(char *), tk_string_cmp);
    return ok;
}

char *tk_relative_label(const char *root, const char *path, int root_is_dir) {
    const char *label = path;
    char *allocated = NULL;
    if (root_is_dir) {
        size_t root_len = strlen(root);
        while (root_len > 1 && (root[root_len - 1] == '/' || root[root_len - 1] == '\\')) --root_len;
        if (root_len && _strnicmp(path, root, root_len) == 0 &&
            (path[root_len] == '/' || path[root_len] == '\\')) {
            label = path + root_len + 1;
        }
    }
    allocated = tk_strdup(label);
    if (!allocated) return NULL;
    for (char *p = allocated; *p; ++p) {
        if (*p == '\\') *p = '/';
    }
    return allocated;
}

int tk_parse_positive_int(const char *text, unsigned long long *out) {
    if (!text || !*text) return 0;
    for (const char *p = text; *p; ++p) {
        if (*p < '0' || *p > '9') return 0;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno != 0 || !end || *end || !value) return 0;
    *out = value;
    return 1;
}

void tk_print_findings(const TkFindings *findings) {
    for (size_t i = 0; i < findings->len; ++i) {
        const TkFinding *item = &findings->items[i];
        if (item->has_line) {
            printf("  %s [%s] %s:%lld  %s\n", tk_status_name(item->status), item->rule,
                   item->path, item->line, item->detail);
        } else {
            printf("  %s [%s] %s  %s\n", tk_status_name(item->status), item->rule,
                   item->path, item->detail);
        }
    }
}

TkJson *tk_new_json_string_array(const char *const *items, size_t count) {
    TkJson *array = tk_json_new_array(count);
    if (!array) return NULL;
    for (size_t i = 0; i < count; ++i) {
        TkJson *text = tk_json_new_string_z(items[i]);
        if (!text || !tk_json_array_push(array, text)) {
            tk_json_free(text);
            tk_json_free(array);
            return NULL;
        }
    }
    return array;
}

int tk_evidence_cmp(const void *left, const void *right) {
    const struct tk_evidence *a = (const struct tk_evidence *)left;
    const struct tk_evidence *b = (const struct tk_evidence *)right;
    return strcmp(a->key, b->key);
}

TkJson *tk_evidence_rows_json(struct tk_evidence *rows, size_t count, int observed) {
    TkJson *array = tk_json_new_array(count);
    if (!array) return NULL;
    for (size_t i = 0; i < count; ++i) {
        TkJson *entry = tk_json_new_object(observed ? 4 : 3);
        if (!entry ||
            !tk_json_object_set_z(entry, "key", rows[i].key ? rows[i].key : "") ||
            !tk_json_object_set_z(entry, "issue", tk_issue_name(rows[i].issue)) ||
            (observed && !tk_json_object_set_z(entry, "status", tk_status_name(rows[i].status))) ||
            !tk_json_array_push(array, entry)) {
            tk_json_free(entry);
            tk_json_free(array);
            return NULL;
        }
    }
    return array;
}

int tk_json_take(TkJson *object, const char *key, TkJson **value) {
    if (!object || !key || !value || !*value) return 0;
    if (!tk_json_object_set(object, key, *value)) return 0;
    *value = NULL;
    return 1;
}

int tk_publish_report(const char *path, const TkJson *report, int create_parent,
                      char *err, size_t errcap) {
    TkBuf text;
    tk_buf_init(&text);
    if (!tk_json_write(&text, report, 1, 0) || !tk_buf_putc(&text, '\n')) {
        tk_set_error(err, errcap, "cannot serialize report");
        tk_buf_free(&text);
        return 0;
    }
    if (create_parent) {
        char *dir = tk_path_dirname(path);
        int made = dir && tk_path_ensure_dir(dir);
        free(dir);
        if (!made) {
            tk_set_error(err, errcap, "cannot create report directory");
            tk_buf_free(&text);
            return 0;
        }
    }
    int ok = tk_write_atomic(path, text.data, text.len, err, errcap);
    tk_buf_free(&text);
    return ok;
}
