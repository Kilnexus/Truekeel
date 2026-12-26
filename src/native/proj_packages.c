#include "proj_internal.h"

static char *pj_norm_path(const char *base, const char *rel) {
    char *clean = tk_proj_clean_relative(rel);
    if (!clean) return NULL;
    char *joined = tk_path_join(base, clean);
    free(clean);
    return joined;
}

void pj_pkg_free(PjPkg *pkg) {
    free(pkg->name);
    free(pkg->version);
    free(pkg->path);
    free(pkg->content);
    tk_json_free(pkg->manifest);
    tk_snapshot_free(&pkg->snap);
    memset(pkg, 0, sizeof(*pkg));
}

static int pj_only_keys(const TkJson *obj, const char *const *keys, size_t count) {
    if (!obj || obj->kind != TK_JSON_OBJECT) return 0;
    for (size_t i = 0; i < obj->as.object.len; ++i) {
        int found = 0;
        for (size_t k = 0; k < count; ++k) {
            if (!strcmp(obj->as.object.members[i].key, keys[k])) found = 1;
        }
        if (!found) return 0;
    }
    return 1;
}

int pj_load_package(const char *root, const TkJson *decl, PjPkg *pkg,
                           TkFindings *findings) {
    memset(pkg, 0, sizeof(*pkg));
    const char *name = tk_json_get_str(decl, "name", "");
    const char *version = tk_json_get_str(decl, "version", "");
    const char *path = tk_json_get_str(decl, "path", "");
    pkg->name = tk_strdup(name);
    pkg->version = tk_strdup(version);
    pkg->path = tk_strdup(path);
    if (!pkg->name || !pkg->version || !pkg->path) return 0;
    char *pkg_root = pj_norm_path(root, path);
    if (!pkg_root || !tk_path_is_dir(pkg_root)) {
        TkBuf detail;
        tk_buf_init(&detail);
        tk_buf_printf(&detail, "dependency %s path is missing or outside project: %s", name, path);
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.DEP.MISSING", path, detail.data);
        tk_buf_free(&detail);
        free(pkg_root);
        return 1;
    }
    char *manifest_path = tk_path_join(pkg_root, "truekeel.package.json");
    if (!manifest_path || !tk_path_is_file(manifest_path)) {
        TkBuf detail;
        tk_buf_init(&detail);
        tk_buf_printf(&detail, "dependency %s has no truekeel.package.json", name);
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.DEP.MISSING", path, detail.data);
        tk_buf_free(&detail);
        free(manifest_path);
        free(pkg_root);
        return 1;
    }
    char err[256] = "";
    pkg->manifest = tk_proj_read_json(manifest_path, err, sizeof(err));
    if (!pkg->manifest) {
        TkBuf detail;
        tk_buf_init(&detail);
        tk_buf_printf(&detail, "dependency %s manifest invalid: %s", name, err);
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.DEP.INVALID", path, detail.data);
        tk_buf_free(&detail);
        free(manifest_path);
        free(pkg_root);
        return 1;
    }
    static const char *const pkg_keys[] = {"name", "version", "dependencies"};
    const char *mn = tk_json_get_str(pkg->manifest, "name", "");
    const char *mv = tk_json_get_str(pkg->manifest, "version", "");
    const TkJson *deps = tk_json_get(pkg->manifest, "dependencies");
    int deps_ok = !deps || deps->kind == TK_JSON_OBJECT;
    if (deps && deps_ok) {
        for (size_t i = 0; i < deps->as.object.len; ++i) {
            if (deps->as.object.members[i].value->kind != TK_JSON_STRING) deps_ok = 0;
        }
    }
    if (!pj_only_keys(pkg->manifest, pkg_keys, 3) || !deps_ok) {
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.DEP.INVALID", path,
                        "dependency manifest has invalid fields");
        free(manifest_path);
        free(pkg_root);
        return 1;
    }
    if (strcmp(mn, name) || strcmp(mv, version)) {
        TkBuf detail;
        tk_buf_init(&detail);
        tk_buf_printf(&detail, "registry declares %s@%s but package manifest says %s@%s",
                      name, version, mn, mv);
        tk_proj_finding(findings, TK_VIOLATED, "TK.DEP.CONFLICT", path, detail.data);
        tk_buf_free(&detail);
        free(manifest_path);
        free(pkg_root);
        return 1;
    }
    if (!tk_snapshot_take(pkg_root, &pkg->snap)) {
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.DEP.INVALID", path,
                        pkg->snap.error[0] ? pkg->snap.error : "dependency tree is invalid");
        free(manifest_path);
        free(pkg_root);
        return 1;
    }
    char digest[65];
    if (!tk_proj_package_identity(name, version, &pkg->snap, digest, NULL)) {
        free(manifest_path);
        free(pkg_root);
        return 0;
    }
    pkg->content = tk_strdup(digest);
    free(manifest_path);
    free(pkg_root);
    return pkg->content != NULL;
}
