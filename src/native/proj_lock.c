#include "proj_internal.h"

static int pj_cmp_str(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int pj_is_lock_path(const char *root, const TkSnapEntry *entry, const char *lock_abs) {
    if (!lock_abs) return 0;
    char *full = tk_path_join(root, entry->path);
    int same = full && !_stricmp(full, lock_abs);
    free(full);
    return same;
}

static int pj_under_package(const char *path, const TkJson *packages) {
    if (!packages || packages->kind != TK_JSON_ARRAY) return 0;
    for (size_t i = 0; i < packages->as.array.len; ++i) {
        const char *prefix = tk_json_get_str(packages->as.array.items[i], "path", "");
        size_t len = strlen(prefix);
        if (!len) continue;
        if (!strncmp(path, prefix, len) && (path[len] == '\0' || path[len] == '/')) return 1;
    }
    return 0;
}

static TkJson *pj_pack_snapshot_filtered(const TkSnapshot *snap, const char *root_abs,
                                         const char *lock_abs, const TkJson *packages) {
    TkJson *records = tk_json_new_array(snap->len);
    if (!records) return NULL;
    for (size_t i = 0; i < snap->len; ++i) {
        const TkSnapEntry *entry = &snap->items[i];
        if (pj_under_package(entry->path, packages) || pj_is_lock_path(root_abs, entry, lock_abs))
            continue;
        char *full = tk_path_join(root_abs, entry->path);
        TkBuf data;
        tk_buf_init(&data);
        char err[128];
        int ok = full && tk_read_file(full, &data, 128U * 1024U * 1024U, err, sizeof(err));
        free(full);
        char *encoded = ok ? tk_proj_b64_encode((const unsigned char *)data.data, data.len) : NULL;
        tk_buf_free(&data);
        TkJson *item = tk_json_new_object(4);
        if (!encoded || !item || !tk_json_object_set_z(item, "path", entry->path) ||
            !tk_json_object_set_z(item, "sha256", entry->sha) ||
            !tk_json_object_set_int(item, "bytes", (long long)entry->bytes) ||
            !tk_json_object_set_z(item, "data", encoded) ||
            !tk_json_array_push(records, item)) {
            free(encoded);
            tk_json_free(item);
            tk_json_free(records);
            return NULL;
        }
        free(encoded);
    }
    return records;
}

static TkJson *pj_filter_graph(const TkJson *graph) {
    TkJson *out = tk_json_new_object(2);
    TkJson *nodes = tk_json_new_array(0);
    TkJson *edges = tk_json_new_array(0);
    if (!out || !nodes || !edges) {
        tk_json_free(out); tk_json_free(nodes); tk_json_free(edges);
        return NULL;
    }
    static const char *const node_keys[] = {"id", "kind", "name", "version", "path", "config",
                                            "content_sha256"};
    const TkJson *gnodes = tk_json_get(graph, "nodes");
    for (size_t i = 0; gnodes && gnodes->kind == TK_JSON_ARRAY && i < gnodes->as.array.len; ++i) {
        const TkJson *src = gnodes->as.array.items[i];
        TkJson *node = tk_json_new_object(7);
        if (!node) goto fail;
        for (size_t k = 0; k < 7; ++k) {
            const TkJson *value = tk_json_get(src, node_keys[k]);
            if (value && !tk_json_object_set(node, node_keys[k], tk_json_deep_copy(value))) goto fail;
        }
        if (!tk_json_array_push(nodes, node)) { tk_json_free(node); goto fail; }
    }
    const TkJson *gedges = tk_json_get(graph, "edges");
    for (size_t i = 0; gedges && gedges->kind == TK_JSON_ARRAY && i < gedges->as.array.len; ++i) {
        const TkJson *src = gedges->as.array.items[i];
        TkJson *edge = tk_json_new_object(3);
        if (!edge) goto fail;
        const char *keys[] = {"from", "to", "kind"};
        for (size_t k = 0; k < 3; ++k) {
            if (!tk_json_object_set_z(edge, keys[k], tk_json_get_str(src, keys[k], ""))) {
                tk_json_free(edge);
                goto fail;
            }
        }
        if (!tk_json_array_push(edges, edge)) { tk_json_free(edge); goto fail; }
    }
    tk_json_object_set(out, "nodes", nodes);
    tk_json_object_set(out, "edges", edges);
    return out;
fail:
    tk_json_free(out); tk_json_free(nodes); tk_json_free(edges);
    return NULL;
}

TkJson *tk_proj_build_lock(const char *root_abs, const TkJson *config, const char *lock_path,
                           TkJson **evaluation_out) {
    *evaluation_out = NULL;
    TkJson *eval = tk_proj_evaluate(root_abs, config);
    if (!eval) return NULL;
    *evaluation_out = eval;
    if (strcmp(tk_json_get_str(eval, "status", ""), "PASSED")) return NULL;
    TkSnapshot snap;
    if (!tk_snapshot_take(root_abs, &snap)) return NULL;
    char *lock_abs = lock_path ? tk_proj_full_path(lock_path) : NULL;
    const char *config_str = tk_json_get_str(eval, "settings", "");
    (void)config_str;
    const TkJson *settings = tk_json_get(eval, "settings");
    const TkJson *packages = tk_json_get(eval, "packages");
    TkJson *project_files = pj_pack_snapshot_filtered(&snap, root_abs, lock_abs, packages);
    TkJson *dependencies = tk_json_new_array(0);
    TkJson *lock = NULL;
    if (!project_files || !dependencies) goto done;
    size_t package_count = packages && packages->kind == TK_JSON_ARRAY ? packages->as.array.len : 0;
    char **package_names = (char **)tk_calloc(package_count ? package_count : 1, sizeof(char *));
    for (size_t i = 0; i < package_count; ++i)
        package_names[i] = (char *)tk_json_get_str(packages->as.array.items[i], "name", "");
    if (package_count > 1) qsort(package_names, package_count, sizeof(char *), pj_cmp_str);
    for (size_t i = 0; i < package_count; ++i) {
        const char *name = package_names[i];
        const TkJson *pkg = NULL;
        for (size_t j = 0; packages && packages->kind == TK_JSON_ARRAY && j < packages->as.array.len; ++j) {
            if (!strcmp(tk_json_get_str(packages->as.array.items[j], "name", ""), name)) {
                pkg = packages->as.array.items[j];
                break;
            }
        }
        if (!pkg) continue;
        const char *path = tk_json_get_str(pkg, "path", "");
        const char *version = tk_json_get_str(pkg, "version", "");
        const char *content = tk_json_get_str(pkg, "content_sha256", "");
        char *pkg_root = tk_path_join(root_abs, path);
        TkSnapshot ps;
        char digest[65];
        int ok = pkg_root && tk_snapshot_take(pkg_root, &ps) &&
                 tk_proj_package_identity(name, version, &ps, digest, NULL) &&
                 !strcmp(digest, content);
        TkJson *records = ok ? tk_proj_snapshot_records(&ps, 1, pkg_root) : NULL;
        if (ok && ps.ok) tk_snapshot_free(&ps);
        free(pkg_root);
        if (!ok || !records) {
            free(records);
            free(package_names);
            goto done;
        }
        TkJson *dep = tk_json_new_object(5);
        if (!dep || !tk_json_object_set_z(dep, "name", name) ||
            !tk_json_object_set_z(dep, "version", version) ||
            !tk_json_object_set_z(dep, "path", path) ||
            !tk_json_object_set_z(dep, "content_sha256", content) ||
            !tk_json_object_set(dep, "files", records) ||
            !tk_json_array_push(dependencies, dep)) {
            tk_json_free(dep);
            tk_json_free(records);
            free(package_names);
            goto done;
        }
    }
    free(package_names);
    const TkJson *config_project = tk_json_get(config, "project");
    const TkJson *raw_tests = config_project ? tk_json_get(config_project, "tests") : NULL;
    const TkJson *raw_required = config_project ? tk_json_get(config_project, "required_tests") : NULL;
    const TkSnapEntry *manifest = tk_snapshot_find(&snap, "truekeel.json");
    TkJson *project = tk_json_new_object(6);
    if (!project || !manifest) {
        tk_json_free(project);
        goto done;
    }
    const char *name = tk_json_get_str(settings, "name", "");
    const char *version = tk_json_get_str(settings, "version", "0.0.0");
    TkJson *tests_copy = raw_tests && raw_tests->kind == TK_JSON_ARRAY
        ? tk_json_deep_copy(raw_tests) : tk_json_new_array(0);
    TkJson *required_copy = raw_required && raw_required->kind == TK_JSON_ARRAY
        ? tk_json_deep_copy(raw_required) : tk_json_new_array(0);
    if (!tests_copy || !required_copy ||
        !tk_json_object_set_z(project, "name", name) ||
        !tk_json_object_set_z(project, "version", version) ||
        !tk_json_object_set_z(project, "manifest_sha256", manifest->sha) ||
        !tk_json_object_set(project, "files", project_files) ||
        !tk_json_object_set(project, "tests", tests_copy) ||
        !tk_json_object_set(project, "required_tests", required_copy)) {
        tk_json_free(tests_copy);
        tk_json_free(required_copy);
        tk_json_free(project);
        goto done;
    }
    project_files = NULL;
    tests_copy = NULL;
    required_copy = NULL;
    TkJson *graph = pj_filter_graph(tk_json_get(eval, "graph"));
    lock = tk_json_new_object(6);
    if (!graph || !lock ||
        !tk_json_object_set_z(lock, "format", "truekeel.lock/1") ||
        !tk_json_object_set_z(lock, "resolver", "truekeel-project/1") ||
        !tk_json_object_set(lock, "project", project) ||
        !tk_json_object_set(lock, "dependencies", dependencies) ||
        !tk_json_object_set(lock, "graph", graph)) {
        if (!lock) tk_json_free(project);
        tk_json_free(lock);
        lock = NULL;
        project_files = NULL;
        tk_json_free(graph);
        if (lock == NULL) {
            // Objects may already have been transferred into the failed lock.
        }
        goto done;
    }
    project = NULL;
    dependencies = NULL;
    char digest[65];
    if (!tk_json_digest(lock, digest) || !tk_json_object_set_z(lock, "lock_sha256", digest)) {
        tk_json_free(lock);
        lock = NULL;
    }
done:
    tk_snapshot_free(&snap);
    tk_json_free(project_files);
    tk_json_free(dependencies);
    free(lock_abs);
    return lock;
}
