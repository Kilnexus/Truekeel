#include "proj_internal.h"

struct tk_tpl_file {
    const char *path;
    const char *data;
    size_t len;
};

#include "proj_template_data.h"

static int pj_tpl_dir_empty(const char *path) {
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

static int pj_tpl_publish(const char *staging, const char *root, char *err, size_t errcap) {
    wchar_t *src = NULL, *dst = NULL;
    if (!tk_utf8_to_wide(staging, &src) || !tk_utf8_to_wide(root, &dst)) {
        free(src); free(dst);
        snprintf(err, errcap, "cannot convert template paths");
        return 0;
    }
    if (tk_path_exists(root) && !RemoveDirectoryW(dst)) {
        free(src); free(dst);
        snprintf(err, errcap, "target directory is not empty");
        return 0;
    }
    int ok = MoveFileExW(src, dst, MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) snprintf(err, errcap, "cannot publish created project");
    free(src);
    free(dst);
    return ok;
}

TkJson *tk_proj_create_template(const char *root, const char *template_name,
                                const char **rule, char *err, size_t errcap) {
    *rule = "TK.TEMPLATE.UNKNOWN";
    err[0] = '\0';
    const struct tk_tpl_file *files = NULL;
    size_t count = 0;
    if (!strcmp(template_name, "c")) {
        files = tk_tpl_files_c;
        count = sizeof(tk_tpl_files_c) / sizeof(tk_tpl_files_c[0]);
    } else if (!strcmp(template_name, "zig")) {
        files = tk_tpl_files_zig;
        count = sizeof(tk_tpl_files_zig) / sizeof(tk_tpl_files_zig[0]);
    } else if (!strcmp(template_name, "mixed")) {
        files = tk_tpl_files_mixed;
        count = sizeof(tk_tpl_files_mixed) / sizeof(tk_tpl_files_mixed[0]);
    } else {
        snprintf(err, errcap, "unknown template '%s'", template_name);
        return NULL;
    }
    char *root_abs = tk_proj_full_path(root);
    if (!root_abs) {
        *rule = "TK.PROJECT";
        snprintf(err, errcap, "cannot resolve project directory");
        return NULL;
    }
    if (tk_path_exists(root_abs) &&
        (!tk_path_is_dir(root_abs) || !pj_tpl_dir_empty(root_abs))) {
        *rule = "TK.CREATE.CONFLICT";
        snprintf(err, errcap, "target directory exists and is not empty: %s", root_abs);
        free(root_abs);
        return NULL;
    }
    char *parent = tk_path_dirname(root_abs);
    char *base = tk_path_basename(root_abs);
    char staging[1024] = "";
    if (!parent || !base || !tk_path_ensure_dir(parent)) goto io_fail;
    char rid[33];
    tk_run_id(rid);
    snprintf(staging, sizeof(staging), "%s/.%s.create-%s", parent, base, rid);
    if (tk_path_exists(staging) && !tk_proj_remove_tree(staging)) goto io_fail;
    if (!tk_path_ensure_dir(staging)) goto io_fail;
    for (size_t i = 0; i < count; ++i) {
        TkBuf target;
        tk_buf_init(&target);
        tk_buf_printf(&target, "%s/%s", staging, files[i].path);
        char *dir = tk_path_dirname(target.data);
        int ok = dir && tk_path_ensure_dir(dir);
        free(dir);
        if (ok) ok = tk_write_atomic(target.data, files[i].data, files[i].len, err, errcap);
        tk_buf_free(&target);
        if (!ok) goto io_fail;
    }
    if (!pj_tpl_publish(staging, root_abs, err, errcap)) goto io_fail;
    TkJson *report = tk_json_new_object(5);
    TkJson *file_list = tk_json_new_array(count);
    if (!report || !file_list) {
        tk_json_free(report);
        tk_json_free(file_list);
        free(root_abs); free(parent); free(base);
        *rule = "TK.PROJECT";
        snprintf(err, errcap, "allocation failed");
        return NULL;
    }
    for (size_t i = 0; i < count; ++i) tk_json_array_push(file_list, tk_json_new_string_z(files[i].path));
    char digest[65] = "";
    for (size_t i = 0; i < count; ++i) {
        if (!strcmp(files[i].path, "truekeel.json"))
            tk_sha256_hex((const unsigned char *)files[i].data, files[i].len, digest);
    }
    tk_json_object_set_z(report, "status", "PASSED");
    tk_json_object_set_z(report, "root", root_abs);
    tk_json_object_set_z(report, "template", template_name);
    tk_json_object_set(report, "files", file_list);
    tk_json_object_set_z(report, "manifest_sha256", digest);
    *rule = NULL;
    free(root_abs);
    free(parent);
    free(base);
    return report;
io_fail:
    if (!err[0]) snprintf(err, errcap, "cannot create template files");
    if (staging[0] && tk_path_exists(staging)) tk_proj_remove_tree(staging);
    free(root_abs);
    free(parent);
    free(base);
    return NULL;
}
