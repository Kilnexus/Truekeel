#include "proj_internal.h"

static int pj_dir_is_empty(const char *path) {
    wchar_t *wide = NULL;
    if (!tk_utf8_to_wide(path, &wide)) return 0;
    size_t len = wcslen(wide);
    wchar_t *pattern = (wchar_t *)tk_malloc((len + 3) * sizeof(wchar_t));
    if (!pattern) { free(wide); return 0; }
    memcpy(pattern, wide, len * sizeof(wchar_t));
    pattern[len] = L'\\';
    pattern[len + 1] = L'*';
    pattern[len + 2] = 0;
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    int empty = 1;
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(data.cFileName, L".") && wcscmp(data.cFileName, L"..")) {
                empty = 0;
                break;
            }
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }
    free(pattern);
    free(wide);
    return empty;
}

static int pj_restore_blob_check(const ProjBlobList *list, const char *path) {
    size_t len = strlen(path);
    for (size_t i = 0; i < list->len; ++i) {
        const char *old = list->items[i].path;
        if (!_stricmp(old, path)) return 0;
        size_t olen = strlen(old);
        if (olen < len && !_strnicmp(path, old, olen) && path[olen] == '/') return 0;
        if (len < olen && !_strnicmp(old, path, len) && old[len] == '/') return 0;
    }
    return 1;
}

static int pj_restore_append(ProjBlobList *list, const char *path, const unsigned char *data,
                             size_t len) {
    if (!pj_restore_blob_check(list, path)) return 0;
    if (list->len == list->cap) {
        size_t next = list->cap ? list->cap * 2 : 32;
        ProjBlob *items = (ProjBlob *)tk_realloc(list->items, next * sizeof(ProjBlob));
        if (!items) return 0;
        list->items = items;
        list->cap = next;
    }
    unsigned char *copy = (unsigned char *)tk_malloc(len + 1);
    if (!copy) return 0;
    if (len) memcpy(copy, data, len);
    copy[len] = 0;
    list->items[list->len].path = tk_strdup(path);
    list->items[list->len].data = copy;
    list->items[list->len].len = len;
    if (!list->items[list->len].path) { free(copy); return 0; }
    ++list->len;
    return 1;
}

static int pj_restore_move_dir(const char *staging, const char *into, char *err, size_t errcap) {
    wchar_t *src = NULL, *dst = NULL;
    if (!tk_utf8_to_wide(staging, &src) || !tk_utf8_to_wide(into, &dst)) {
        free(src); free(dst);
        snprintf(err, errcap, "cannot convert restore paths");
        return 0;
    }
    if (tk_path_exists(into) && !RemoveDirectoryW(dst)) {
        free(src); free(dst);
        snprintf(err, errcap, "cannot replace the empty restore destination");
        return 0;
    }
    int ok = MoveFileExW(src, dst, MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) {
        DWORD code = GetLastError();
        snprintf(err, errcap, "cannot publish restored tree (windows error %lu)", (unsigned long)code);
    }
    free(src);
    free(dst);
    return ok;
}

static int pj_restore_file_cmp(const void *a, const void *b) {
    const TkJson *left = *(const TkJson *const *)a;
    const TkJson *right = *(const TkJson *const *)b;
    return strcmp(left->as.string.data, right->as.string.data);
}

int tk_proj_restore(const char *lock_path, const char *into, TkJson **report,
                    const char **rule, char *err, size_t errcap) {
    *report = NULL;
    *rule = "TK.RESTORE";
    char *into_abs = tk_proj_full_path(into);
    if (!into_abs) {
        snprintf(err, errcap, "cannot resolve restore destination");
        return 0;
    }
    if (tk_path_exists(into_abs)) {
        if (!tk_path_is_dir(into_abs) || !pj_dir_is_empty(into_abs)) {
            *rule = "TK.RESTORE.CONFLICT";
            snprintf(err, errcap, "restore destination must be empty: %s", into_abs);
            free(into_abs);
            return 0;
        }
    }
    TkBuf lock_data;
    tk_buf_init(&lock_data);
    if (!tk_read_file(lock_path, &lock_data, 128U * 1024U * 1024U, err, errcap)) {
        free(into_abs);
        tk_buf_free(&lock_data);
        *rule = "TK.LOCK.MISSING";
        return 0;
    }
    char parse_err[256] = "";
    TkJson *raw = tk_json_parse(lock_data.data ? lock_data.data : "", lock_data.len,
                                parse_err, sizeof(parse_err), 1);
    if (!raw) {
        snprintf(err, errcap, "cannot read lock: %s", parse_err);
        free(into_abs);
        tk_buf_free(&lock_data);
        return 0;
    }
    ProjBlobList project_files = {0}, deps = {0}, all = {0};
    TkJson *graph = NULL, *tests = NULL;
    int ok = tk_proj_validate_lock(raw, NULL, NULL, &project_files, &deps, &graph, &tests,
                                   rule, err, errcap);
    if (!ok) {
        tk_json_free(raw);
        free(into_abs);
        tk_buf_free(&lock_data);
        return 0;
    }
    for (size_t i = 0; i < project_files.len && ok; ++i) {
        TkBuf path;
        tk_buf_init(&path);
        tk_buf_printf(&path, "project/%s", project_files.items[i].path);
        ok = pj_restore_append(&all, path.data, project_files.items[i].data, project_files.items[i].len);
        tk_buf_free(&path);
    }
    for (size_t i = 0; i < deps.len && ok; ++i) {
        TkBuf path;
        tk_buf_init(&path);
        tk_buf_printf(&path, "project/%s", deps.items[i].path);
        ok = pj_restore_append(&all, path.data, deps.items[i].data, deps.items[i].len);
        tk_buf_free(&path);
    }
    const ProjBlob *manifest = NULL;
    for (size_t i = 0; i < project_files.len; ++i) {
        if (!strcmp(project_files.items[i].path, "truekeel.json"))
            manifest = &project_files.items[i];
    }
    if (ok && manifest) {
        char merr[256] = "";
        TkJson *m = tk_json_parse((const char *)manifest->data, manifest->len, merr, sizeof(merr), 1);
        if (m) {
            const TkJson *ml = tk_json_get(m, "dependency_lock");
            if (ml && ml->kind == TK_JSON_STRING) {
                char *clean = tk_proj_clean_relative(ml->as.string.data);
                if (!clean) ok = 0;
                if (ok) {
                    TkBuf path;
                    tk_buf_init(&path);
                    tk_buf_printf(&path, "project/%s", clean);
                    ok = pj_restore_append(&all, path.data, (const unsigned char *)lock_data.data,
                                           lock_data.len);
                    tk_buf_free(&path);
                }
                free(clean);
            }
            tk_json_free(m);
        }
    }
    if (!ok && !err[0]) {
        *rule = "TK.LOCK.DUPLICATE";
        snprintf(err, errcap, "restored path collision or allocation failure");
    }
    char staging[1024] = "";
    if (ok) {
        char *parent = tk_path_dirname(into_abs);
        char *base = tk_path_basename(into_abs);
        char rid[33];
        tk_run_id(rid);
        snprintf(staging, sizeof(staging), "%s/.%s.restore-%s", parent ? parent : ".", base ? base : "project", rid);
        free(parent);
        free(base);
        char *parent2 = tk_path_dirname(staging);
        if (!parent2 || !tk_path_ensure_dir(parent2)) ok = 0;
        free(parent2);
        if (ok && tk_path_exists(staging)) ok = tk_proj_remove_tree(staging);
        if (ok) ok = tk_path_ensure_dir(staging);
        if (!ok && !err[0]) {
            *rule = "TK.RESTORE.WRITE";
            snprintf(err, errcap, "cannot prepare restore staging directory");
        }
    }
    for (size_t i = 0; i < all.len && ok; ++i) {
        TkBuf target;
        tk_buf_init(&target);
        tk_buf_printf(&target, "%s/%s", staging, all.items[i].path);
        char *dir = tk_path_dirname(target.data);
        if (!dir || !tk_path_ensure_dir(dir)) ok = 0;
        free(dir);
        if (ok) ok = tk_write_atomic(target.data, all.items[i].data, all.items[i].len, err, errcap);
        tk_buf_free(&target);
        if (!ok && !err[0]) {
            *rule = "TK.RESTORE.WRITE";
            snprintf(err, errcap, "cannot write restored file");
        }
    }
    for (size_t i = 0; i < all.len && ok; ++i) {
        TkBuf target;
        tk_buf_init(&target);
        tk_buf_printf(&target, "%s/%s", staging, all.items[i].path);
        TkBuf check;
        tk_buf_init(&check);
        char rerr[256] = "";
        ok = tk_read_file(target.data, &check, 128U * 1024U * 1024U, rerr, sizeof(rerr)) &&
             check.len == all.items[i].len &&
             (!all.items[i].len || !memcmp(check.data, all.items[i].data, all.items[i].len));
        tk_buf_free(&check);
        tk_buf_free(&target);
        if (!ok) {
            *rule = "TK.RESTORE.CONTENT";
            snprintf(err, errcap, "restored content mismatch for %s", all.items[i].path);
        }
    }
    if (ok) ok = pj_restore_move_dir(staging, into_abs, err, errcap);
    if (!ok && !err[0]) {
        *rule = "TK.RESTORE.WRITE";
        snprintf(err, errcap, "cannot publish restored tree");
    }
    if (!ok) {
        if (staging[0] && tk_path_exists(staging)) tk_proj_remove_tree(staging);
    } else {
        *report = tk_json_new_object(8);
        if (*report) {
            char digest[65];
            tk_sha256_hex((const unsigned char *)lock_data.data, lock_data.len, digest);
            char *project_root = tk_path_join(into_abs, "project");
            TkJson *packages = tk_json_new_array(0);
            const TkJson *raw_deps = tk_json_get(raw, "dependencies");
            for (size_t i = 0; raw_deps && raw_deps->kind == TK_JSON_ARRAY && i < raw_deps->as.array.len; ++i) {
                const TkJson *dep = raw_deps->as.array.items[i];
                TkJson *obj = tk_json_new_object(4);
                tk_json_object_set_z(obj, "name", tk_json_get_str(dep, "name", ""));
                tk_json_object_set_z(obj, "version", tk_json_get_str(dep, "version", ""));
                tk_json_object_set_z(obj, "path", tk_json_get_str(dep, "path", ""));
                tk_json_object_set_z(obj, "content_sha256", tk_json_get_str(dep, "content_sha256", ""));
                tk_json_array_push(packages, obj);
            }
            TkJson *files = tk_json_new_array(all.len);
            for (size_t i = 0; i < all.len; ++i) tk_json_array_push(files, tk_json_new_string_z(all.items[i].path));
            TkJson *sorted_files = tk_json_new_array(all.len);
            if (files->as.array.len > 1)
                qsort(files->as.array.items, files->as.array.len, sizeof(TkJson *), pj_restore_file_cmp);
            for (size_t i = 0; i < files->as.array.len; ++i) {
                tk_json_array_push(sorted_files, files->as.array.items[i]);
                files->as.array.items[i] = NULL;
            }
            tk_json_free(files);
            tk_json_object_set_z(*report, "status", "PASSED");
            tk_json_object_set_z(*report, "lock_sha256", digest);
            tk_json_object_set_z(*report, "root", into_abs);
            tk_json_object_set_z(*report, "project_root", project_root ? project_root : "");
            tk_json_object_set(*report, "packages", packages);
            tk_json_object_set(*report, "files", sorted_files);
            tk_json_object_set(*report, "tests", tests ? tests : tk_json_new_array(0));
            tests = NULL;
            free(project_root);
            *rule = NULL;
        } else {
            ok = 0;
            *rule = "TK.RESTORE.WRITE";
            snprintf(err, errcap, "allocation failed");
        }
    }
    tk_json_free(graph);
    if (tests) tk_json_free(tests);
    tk_proj_blobs_free(&project_files);
    tk_proj_blobs_free(&deps);
    tk_proj_blobs_free(&all);
    tk_json_free(raw);
    tk_buf_free(&lock_data);
    free(into_abs);
    return ok;
}
