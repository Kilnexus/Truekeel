#include "proj_internal.h"

int tk_proj_finding(TkFindings *list, int status, const char *rule,
                    const char *path, const char *detail) {
    return tk_findings_add(list, status, rule, path ? path : "truekeel.json",
                           -1, NULL, detail ? detail : rule);
}

TkJson *tk_json_deep_copy(const TkJson *value) {
    if (!value) return NULL;
    switch (value->kind) {
        case TK_JSON_NULL: return tk_json_new_null();
        case TK_JSON_BOOL: return tk_json_new_bool(value->as.boolean);
        case TK_JSON_INT: return tk_json_new_int(value->as.integer);
        case TK_JSON_DOUBLE: return tk_json_new_double(value->as.number);
        case TK_JSON_STRING: return tk_json_new_string(value->as.string.data, value->as.string.len);
        case TK_JSON_ARRAY: {
            TkJson *out = tk_json_new_array(value->as.array.len);
            if (!out) return NULL;
            for (size_t i = 0; i < value->as.array.len; ++i) {
                TkJson *item = tk_json_deep_copy(value->as.array.items[i]);
                if (!item || !tk_json_array_push(out, item)) {
                    tk_json_free(item);
                    tk_json_free(out);
                    return NULL;
                }
            }
            return out;
        }
        case TK_JSON_OBJECT: {
            TkJson *out = tk_json_new_object(value->as.object.len);
            if (!out) return NULL;
            for (size_t i = 0; i < value->as.object.len; ++i) {
                TkJson *item = tk_json_deep_copy(value->as.object.members[i].value);
                if (!item || !tk_json_object_set(out, value->as.object.members[i].key, item)) {
                    tk_json_free(item);
                    tk_json_free(out);
                    return NULL;
                }
            }
            return out;
        }
    }
    return NULL;
}

char *tk_proj_full_path(const char *path) {
    wchar_t *wide = NULL;
    if (!path || !tk_utf8_to_wide(path, &wide)) return NULL;
    DWORD needed = GetFullPathNameW(wide, 0, NULL, NULL);
    wchar_t *full = needed ? (wchar_t *)tk_malloc((size_t)needed * sizeof(wchar_t)) : NULL;
    if (full && !GetFullPathNameW(wide, needed, full, NULL)) {
        free(full);
        full = NULL;
    }
    free(wide);
    if (!full) return NULL;
    char *utf8 = tk_wide_to_utf8(full);
    free(full);
    return utf8;
}

char *tk_proj_clean_relative(const char *value) {
    if (!value || !*value) return NULL;
    size_t len = strlen(value);
    char *out = (char *)tk_malloc(len + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < len; ++i) out[i] = value[i] == '\\' ? '/' : value[i];
    out[len] = 0;
    if (out[0] == '/' || out[len - 1] == '/' || strchr(out, ':') || strstr(out, "//")) {
        free(out);
        return NULL;
    }
    const char *p = out;
    while (*p) {
        const char *q = strchr(p, '/');
        size_t n = q ? (size_t)(q - p) : strlen(p);
        if (!n || (n == 1 && p[0] == '.') || (n == 2 && p[0] == '.' && p[1] == '.')) {
            free(out);
            return NULL;
        }
        if (!q) break;
        p = q + 1;
    }
    return out;
}

int tk_proj_remove_tree(const char *path) {
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) return 0;
    DWORD attrs = GetFileAttributesW(wide);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        free(wide);
        return 1;
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        BOOL ok = DeleteFileW(wide);
        free(wide);
        return ok != 0;
    }
    size_t len = wcslen(wide);
    wchar_t *pattern = (wchar_t *)tk_malloc((len + 3) * sizeof(wchar_t));
    if (!pattern) {
        free(wide);
        return 0;
    }
    memcpy(pattern, wide, len * sizeof(wchar_t));
    if (len && wide[len - 1] != L'\\' && wide[len - 1] != L'/') pattern[len++] = L'\\';
    pattern[len] = L'*';
    pattern[len + 1] = 0;
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    int ok = 1;
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(data.cFileName, L".") || !wcscmp(data.cFileName, L"..")) continue;
            size_t clen = wcslen(data.cFileName);
            wchar_t *child = (wchar_t *)tk_malloc((len + clen + 2) * sizeof(wchar_t));
            if (!child) {
                ok = 0;
                break;
            }
            memcpy(child, wide, (len - 1) * sizeof(wchar_t));
            child[len - 1] = L'\\';
            memcpy(child + len, data.cFileName, (clen + 1) * sizeof(wchar_t));
            char *child_utf8 = tk_wide_to_utf8(child);
            free(child);
            if (!child_utf8 || !tk_proj_remove_tree(child_utf8)) ok = 0;
            free(child_utf8);
            if (!ok) break;
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }
    free(pattern);
    if (ok) ok = RemoveDirectoryW(wide) != 0;
    free(wide);
    return ok;
}

TkJson *tk_proj_read_json(const char *path, char *err, size_t errcap) {
    TkBuf buf;
    tk_buf_init(&buf);
    if (!tk_read_file(path, &buf, 128U * 1024U * 1024U, err, errcap)) {
        tk_buf_free(&buf);
        return NULL;
    }
    TkJson *value = tk_json_parse(buf.data ? buf.data : "", buf.len, err, errcap, 1);
    tk_buf_free(&buf);
    return value;
}

int tk_proj_write_json(const char *path, const TkJson *value, char *err, size_t errcap) {
    TkBuf buf;
    tk_buf_init(&buf);
    if (!tk_json_write(&buf, value, 1, 0)) {
        tk_buf_free(&buf);
        snprintf(err, errcap, "cannot serialize JSON");
        return 0;
    }
    if (!buf.len || buf.data[buf.len - 1] != '\n') tk_buf_putc(&buf, '\n');
    int ok = tk_write_atomic(path, buf.data, buf.len, err, errcap);
    tk_buf_free(&buf);
    return ok;
}

TkJson *tk_proj_snapshot_records(const TkSnapshot *snap, int packed, const char *root_abs) {
    TkJson *records = tk_json_new_array(snap->len);
    if (!records) return NULL;
    for (size_t i = 0; i < snap->len; ++i) {
        const TkSnapEntry *entry = &snap->items[i];
        TkJson *item = tk_json_new_object(4);
        if (!item || !tk_json_object_set_z(item, "path", entry->path) ||
            !tk_json_object_set_z(item, "sha256", entry->sha) ||
            !tk_json_object_set_int(item, "bytes", (long long)entry->bytes)) {
            tk_json_free(item);
            tk_json_free(records);
            return NULL;
        }
        if (packed) {
            char *full = tk_path_join(root_abs, entry->path);
            TkBuf data;
            tk_buf_init(&data);
            char err[256] = "";
            int ok = full && tk_read_file(full, &data, 128U * 1024U * 1024U, err, sizeof(err));
            free(full);
            char *encoded = ok ? tk_proj_b64_encode((const unsigned char *)data.data, data.len) : NULL;
            tk_buf_free(&data);
            if (!encoded || !tk_json_object_set_z(item, "data", encoded)) {
                free(encoded);
                tk_json_free(item);
                tk_json_free(records);
                return NULL;
            }
            free(encoded);
        }
        if (!tk_json_array_push(records, item)) {
            tk_json_free(item);
            tk_json_free(records);
            return NULL;
        }
    }
    return records;
}

int tk_proj_package_identity(const char *name, const char *version, const TkSnapshot *snap,
                             char out_hex[65], TkJson **records_out) {
    TkJson *records = tk_proj_snapshot_records(snap, 0, NULL);
    TkJson *obj = tk_json_new_object(3);
    if (!records || !obj || !tk_json_object_set_z(obj, "name", name) ||
        !tk_json_object_set_z(obj, "version", version) ||
        !tk_json_object_set(obj, "files", records)) {
        if (!records) tk_json_free(obj);
        else tk_json_free(obj);
        return 0;
    }
    int ok = tk_json_digest(obj, out_hex);
    if (ok && records_out) *records_out = tk_json_deep_copy(records);
    tk_json_free(obj);
    if (!ok) return 0;
    return 1;
}

static int tk_proj_blob_add(ProjBlobList *list, char *path, unsigned char *data, size_t len) {
    if (list->len == list->cap) {
        size_t next = list->cap ? list->cap * 2 : 16;
        ProjBlob *items = (ProjBlob *)tk_realloc(list->items, next * sizeof(ProjBlob));
        if (!items) return 0;
        list->items = items;
        list->cap = next;
    }
    list->items[list->len++] = (ProjBlob){path, data, len};
    return 1;
}

static int tk_proj_obj_exact_keys(const TkJson *obj, const char *const *keys, size_t count) {
    if (!obj || obj->kind != TK_JSON_OBJECT || obj->as.object.len != count) return 0;
    for (size_t i = 0; i < obj->as.object.len; ++i) {
        int found = 0;
        for (size_t k = 0; k < count; ++k) {
            if (!strcmp(obj->as.object.members[i].key, keys[k])) found = 1;
        }
        if (!found) return 0;
    }
    return 1;
}

int tk_proj_unpack_records(const TkJson *records, const char *label, ProjBlobList *out,
                           const char **rule, char *err, size_t errcap) {
    static const char *const keys[] = {"path", "sha256", "bytes", "data"};
    if (!records || records->kind != TK_JSON_ARRAY) {
        *rule = "TK.LOCK.FORMAT";
        snprintf(err, errcap, "%s records must be a list", label);
        return 0;
    }
    for (size_t i = 0; i < records->as.array.len; ++i) {
        const TkJson *item = records->as.array.items[i];
        if (!tk_proj_obj_exact_keys(item, keys, 4)) {
            *rule = "TK.LOCK.FORMAT";
            snprintf(err, errcap, "%s file record %zu has invalid fields", label, i);
            return 0;
        }
        const char *raw_path = tk_json_get_str(item, "path", NULL);
        char *path = tk_proj_clean_relative(raw_path);
        if (!path) {
            *rule = "TK.LOCK.PATH";
            snprintf(err, errcap, "%s file path is not a clean relative path", label);
            return 0;
        }
        for (size_t j = 0; j < out->len; ++j) {
            if (!_stricmp(out->items[j].path, path)) {
                *rule = "TK.LOCK.DUPLICATE";
                snprintf(err, errcap, "%s duplicate file path %s", label, path);
                free(path);
                return 0;
            }
        }
        const TkJson *data_value = tk_json_get(item, "data");
        const TkJson *bytes_value = tk_json_get(item, "bytes");
        const char *sha = tk_json_get_str(item, "sha256", NULL);
        size_t decoded_len = 0;
        unsigned char *data = data_value && data_value->kind == TK_JSON_STRING
            ? tk_proj_b64_decode(data_value->as.string.data, data_value->as.string.len, &decoded_len)
            : NULL;
        if (!data) {
            *rule = "TK.LOCK.FORMAT";
            snprintf(err, errcap, "%s invalid encoded data for %s", label, path);
            free(path);
            return 0;
        }
        if (!bytes_value || bytes_value->kind != TK_JSON_INT ||
            bytes_value->as.integer < 0 || (size_t)bytes_value->as.integer != decoded_len) {
            *rule = "TK.LOCK.CONTENT";
            snprintf(err, errcap, "%s byte count mismatch for %s", label, path);
            free(data);
            free(path);
            return 0;
        }
        char digest[65];
        tk_sha256_hex(data, decoded_len, digest);
        if (!sha || strcmp(sha, digest)) {
            *rule = "TK.LOCK.CONTENT";
            snprintf(err, errcap, "%s SHA-256 mismatch for %s", label, path);
            free(data);
            free(path);
            return 0;
        }
        if (memchr(data, 0, decoded_len)) {
            *rule = "TK.LOCK.CONTENT";
            snprintf(err, errcap, "%s NUL byte in %s", label, path);
            free(data);
            free(path);
            return 0;
        }
        if (!tk_proj_blob_add(out, path, data, decoded_len)) {
            free(data);
            free(path);
            snprintf(err, errcap, "allocation failed");
            return 0;
        }
    }
    return 1;
}
