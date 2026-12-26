#include "workspace.h"

static int tk_snapshot_name_excluded(const wchar_t *name) {
    static const wchar_t *const excluded[] = {
        L".git", L".agent", L".tmp", L".to_delete", L".zig-cache", L"zig-out", L"__pycache__"
    };
    for (size_t i = 0; i < TK_ARRAY_LEN(excluded); ++i) {
        if (!_wcsicmp(name, excluded[i])) return 1;
    }
    return 0;
}

static int tk_snapshot_entry_cmp(const void *left, const void *right) {
    const TkSnapEntry *a = (const TkSnapEntry *)left;
    const TkSnapEntry *b = (const TkSnapEntry *)right;
    return strcmp(a->path, b->path);
}

static int tk_snapshot_add(TkSnapshot *snap, const char *rel, const char *sha,
                           size_t bytes, size_t lines) {
    if (snap->len == snap->cap) {
        size_t cap = snap->cap ? snap->cap * 2 : 32;
        if (cap > SIZE_MAX / sizeof(TkSnapEntry)) return 0;
        TkSnapEntry *next = (TkSnapEntry *)tk_realloc(snap->items, cap * sizeof(TkSnapEntry));
        if (!next) return 0;
        snap->items = next;
        snap->cap = cap;
    }
    TkSnapEntry *entry = &snap->items[snap->len];
    memset(entry, 0, sizeof(*entry));
    entry->path = tk_strdup(rel);
    if (!entry->path) return 0;
    memcpy(entry->sha, sha, 65);
    entry->bytes = bytes;
    entry->lines = lines;
    ++snap->len;
    return 1;
}

static int tk_walk_dir(const char *root_abs, const wchar_t *dir_wide, const char *prefix,
                       TkSnapshot *snap) {
    (void)root_abs;
    size_t dir_len = wcslen(dir_wide);
    size_t pattern_len = dir_len;
    wchar_t *pattern = (wchar_t *)tk_malloc((dir_len + 3) * sizeof(wchar_t));
    if (!pattern) {
        tk_set_error(snap->error, sizeof(snap->error), "allocation failed while enumerating");
        return 0;
    }
    memcpy(pattern, dir_wide, pattern_len * sizeof(wchar_t));
    if (pattern_len && pattern[pattern_len - 1] != L'\\' && pattern[pattern_len - 1] != L'/') {
        pattern[pattern_len++] = L'\\';
    }
    pattern[pattern_len] = L'*';
    pattern[pattern_len + 1] = L'\0';
    WIN32_FIND_DATAW data;
    HANDLE handle = FindFirstFileW(pattern, &data);
    free(pattern);
    if (handle == INVALID_HANDLE_VALUE) {
        DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_NO_MORE_FILES) return 1;
        tk_set_error(snap->error, sizeof(snap->error),
                     "cannot enumerate directory (win32 error %lu)", (unsigned long)code);
        return 0;
    }
    int ok = 1;
    for (;;) {
        if (wcscmp(data.cFileName, L".") && wcscmp(data.cFileName, L"..")) {
            char *name = tk_wide_to_utf8(data.cFileName);
            if (!name) {
                tk_set_error(snap->error, sizeof(snap->error), "allocation failed");
                ok = 0;
                break;
            }
            TkBuf rel_buf;
            tk_buf_init(&rel_buf);
            if (!tk_buf_puts(&rel_buf, prefix) || !tk_buf_puts(&rel_buf, name)) {
                free(name);
                tk_buf_free(&rel_buf);
                tk_set_error(snap->error, sizeof(snap->error), "allocation failed");
                ok = 0;
                break;
            }
            if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                tk_set_error(snap->error, sizeof(snap->error),
                             "links/junctions are not accepted in a snapshot: %s", rel_buf.data);
                free(name);
                tk_buf_free(&rel_buf);
                ok = 0;
                break;
            }
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!tk_snapshot_name_excluded(data.cFileName)) {
                    if (!tk_buf_putc(&rel_buf, '/')) {
                        free(name);
                        tk_buf_free(&rel_buf);
                        tk_set_error(snap->error, sizeof(snap->error), "allocation failed");
                        ok = 0;
                        break;
                    }
                    size_t child_len = dir_len;
                    if (child_len && (dir_wide[child_len - 1] == L'\\' ||
                                      dir_wide[child_len - 1] == L'/')) --child_len;
                    wchar_t *child = (wchar_t *)tk_malloc((child_len + wcslen(data.cFileName) + 2) *
                                                          sizeof(wchar_t));
                    if (!child) {
                        free(name);
                        tk_buf_free(&rel_buf);
                        tk_set_error(snap->error, sizeof(snap->error), "allocation failed");
                        ok = 0;
                        break;
                    }
                    memcpy(child, dir_wide, child_len * sizeof(wchar_t));
                    child[child_len] = L'\\';
                    wcscpy(child + child_len + 1, data.cFileName);
                    int child_ok = tk_walk_dir(root_abs, child, rel_buf.data, snap);
                    free(child);
                    if (!child_ok) ok = 0;
                }
                free(name);
                tk_buf_free(&rel_buf);
                if (!ok) break;
            } else {
                size_t child_len = dir_len;
                if (child_len && (dir_wide[child_len - 1] == L'\\' ||
                                  dir_wide[child_len - 1] == L'/')) --child_len;
                size_t name_len = wcslen(data.cFileName);
                wchar_t *full_wide = (wchar_t *)tk_malloc((child_len + name_len + 2) * sizeof(wchar_t));
                char *full_utf8 = NULL;
                TkBuf bytes;
                tk_buf_init(&bytes);
                char read_err[256] = "";
                int good = full_wide != NULL;
                if (good) {
                    memcpy(full_wide, dir_wide, child_len * sizeof(wchar_t));
                    full_wide[child_len] = L'\\';
                    memcpy(full_wide + child_len + 1, data.cFileName,
                           (name_len + 1) * sizeof(wchar_t));
                    full_utf8 = tk_wide_to_utf8(full_wide);
                    good = full_utf8 != NULL;
                }
                if (good) {
                    good = tk_read_file(full_utf8, &bytes, 256U * 1024U * 1024U,
                                        read_err, sizeof(read_err));
                }
                if (good) {
                    char sha[65];
                    tk_sha256_hex(bytes.data, bytes.len, sha);
                    size_t lines = bytes.len && bytes.data[bytes.len - 1] != '\n';
                    for (size_t i = 0; i < bytes.len; ++i) lines += bytes.data[i] == '\n';
                    good = tk_snapshot_add(snap, rel_buf.data, sha, bytes.len, lines);
                }
                if (!good && !snap->error[0]) {
                    tk_set_error(snap->error, sizeof(snap->error),
                                 "cannot read snapshot file %s: %s", rel_buf.data,
                                 read_err[0] ? read_err : "allocation failed");
                }
                tk_buf_free(&bytes);
                free(full_utf8);
                free(full_wide);
                free(name);
                tk_buf_free(&rel_buf);
                if (!good) {
                    ok = 0;
                    break;
                }
            }
        }
        if (!FindNextFileW(handle, &data)) {
            DWORD code = GetLastError();
            if (code != ERROR_NO_MORE_FILES) {
                tk_set_error(snap->error, sizeof(snap->error),
                             "directory enumeration failed (win32 error %lu)", (unsigned long)code);
                ok = 0;
            }
            break;
        }
    }
    FindClose(handle);
    return ok;
}

int tk_snapshot_take(const char *root_abs, TkSnapshot *out) {
    memset(out, 0, sizeof(*out));
    if (!root_abs || !*root_abs) {
        tk_set_error(out->error, sizeof(out->error), "empty snapshot root");
        return 0;
    }
    if (!tk_path_is_dir(root_abs)) {
        tk_set_error(out->error, sizeof(out->error), "snapshot root is not a directory: %s", root_abs);
        return 0;
    }
    wchar_t *root_wide = NULL;
    if (!tk_utf8_to_wide(root_abs, &root_wide)) {
        tk_set_error(out->error, sizeof(out->error), "invalid snapshot root path");
        return 0;
    }
    DWORD needed = GetFullPathNameW(root_wide, 0, NULL, NULL);
    wchar_t *full = needed ? (wchar_t *)tk_malloc((size_t)needed * sizeof(wchar_t)) : NULL;
    if (!full || !GetFullPathNameW(root_wide, needed, full, NULL)) {
        free(root_wide);
        free(full);
        tk_set_error(out->error, sizeof(out->error), "cannot resolve snapshot root path");
        return 0;
    }
    free(root_wide);
    int ok = tk_walk_dir(root_abs, full, "", out);
    free(full);
    if (!ok) {
        tk_snapshot_free(out);
        return 0;
    }
    if (out->len > 1) qsort(out->items, out->len, sizeof(TkSnapEntry), tk_snapshot_entry_cmp);
    TkJson *map = tk_json_new_object(out->len);
    if (!map) {
        tk_set_error(out->error, sizeof(out->error), "allocation failed");
        tk_snapshot_free(out);
        return 0;
    }
    for (size_t i = 0; i < out->len; ++i) {
        if (!tk_json_object_set_z(map, out->items[i].path, out->items[i].sha)) {
            tk_json_free(map);
            tk_snapshot_free(out);
            tk_set_error(out->error, sizeof(out->error), "allocation failed");
            return 0;
        }
    }
    int digested = tk_json_digest(map, out->id);
    tk_json_free(map);
    if (!digested) {
        tk_set_error(out->error, sizeof(out->error), "cannot compute snapshot identity");
        tk_snapshot_free(out);
        return 0;
    }
    out->ok = 1;
    return 1;
}

void tk_snapshot_free(TkSnapshot *snap) {
    if (!snap) return;
    for (size_t i = 0; i < snap->len; ++i) free(snap->items[i].path);
    free(snap->items);
    snap->items = NULL;
    snap->len = 0;
    snap->cap = 0;
    snap->id[0] = '\0';
    snap->ok = 0;
}

const TkSnapEntry *tk_snapshot_find(const TkSnapshot *snap, const char *path) {
    if (!snap || !path) return NULL;
    size_t lo = 0, hi = snap->len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int cmp = strcmp(snap->items[mid].path, path);
        if (cmp < 0) lo = mid + 1;
        else if (cmp > 0) hi = mid;
        else return &snap->items[mid];
    }
    return NULL;
}

int tk_snapshot_same(const TkSnapshot *left, const TkSnapshot *right) {
    if (!left || !right || !left->ok || !right->ok) return 0;
    if (left->len != right->len || strcmp(left->id, right->id) != 0) return 0;
    for (size_t i = 0; i < left->len; ++i) {
        if (strcmp(left->items[i].path, right->items[i].path) ||
            strcmp(left->items[i].sha, right->items[i].sha)) return 0;
    }
    return 1;
}
