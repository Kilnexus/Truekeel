#include "proj_internal.h"

static int pj_lock_only_keys(const TkJson *obj, const char *const *keys, size_t count) {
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

static int pj_lock_digest_matches(const TkJson *lock, const char *expected) {
    TkJson *copy = tk_json_new_object(5);
    if (!copy) return 0;
    for (size_t i = 0; i < lock->as.object.len; ++i) {
        const char *key = lock->as.object.members[i].key;
        if (!strcmp(key, "lock_sha256")) continue;
        TkJson *value = tk_json_deep_copy(lock->as.object.members[i].value);
        if (!value || !tk_json_object_set(copy, key, value)) {
            tk_json_free(value);
            tk_json_free(copy);
            return 0;
        }
    }
    char digest[65];
    int ok = tk_json_digest(copy, digest) && !strcmp(digest, expected);
    tk_json_free(copy);
    return ok;
}

static int pj_blob_list_append(ProjBlobList *list, char *path, unsigned char *data, size_t len) {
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

static TkJson *pj_records_from_blobs(const ProjBlobList *blobs) {
    TkJson *records = tk_json_new_array(blobs->len);
    if (!records) return NULL;
    for (size_t i = 0; i < blobs->len; ++i) {
        char digest[65];
        tk_sha256_hex(blobs->items[i].data, blobs->items[i].len, digest);
        TkJson *item = tk_json_new_object(3);
        if (!item || !tk_json_object_set_z(item, "path", blobs->items[i].path) ||
            !tk_json_object_set_z(item, "sha256", digest) ||
            !tk_json_object_set_int(item, "bytes", (long long)blobs->items[i].len) ||
            !tk_json_array_push(records, item)) {
            tk_json_free(item);
            tk_json_free(records);
            return NULL;
        }
    }
    return records;
}

static int pj_validate_identity(const char *name, const char *version,
                                const ProjBlobList *blobs, const char *expected) {
    TkJson *records = pj_records_from_blobs(blobs);
    TkJson *obj = tk_json_new_object(3);
    if (!records || !obj || !tk_json_object_set_z(obj, "name", name) ||
        !tk_json_object_set_z(obj, "version", version) ||
        !tk_json_object_set(obj, "files", records)) {
        tk_json_free(records);
        tk_json_free(obj);
        return 0;
    }
    char digest[65];
    int ok = tk_json_digest(obj, digest) && !strcmp(digest, expected);
    tk_json_free(obj);
    return ok;
}

int tk_proj_validate_lock(const TkJson *lock, const unsigned char **lock_bytes, size_t *lock_len,
                          ProjBlobList *project_files, ProjBlobList *dependencies,
                          TkJson **graph_out, TkJson **tests_out, const char **rule,
                          char *err, size_t errcap) {
    (void)lock_bytes; (void)lock_len;
    memset(project_files, 0, sizeof(*project_files));
    memset(dependencies, 0, sizeof(*dependencies));
    if (graph_out) *graph_out = NULL;
    if (tests_out) *tests_out = NULL;
    *rule = "TK.LOCK.FORMAT";
    if (!lock || lock->kind != TK_JSON_OBJECT) {
        snprintf(err, errcap, "lock has invalid top-level fields");
        return 0;
    }
    const char *format = tk_json_get_str(lock, "format", NULL);
    if (!format || strcmp(format, "truekeel.lock/1")) {
        if (format && !strncmp(format, "truekeel.lock/", 14)) {
            *rule = "TK.LOCK.VERSION";
            snprintf(err, errcap, "unsupported lock format '%s'", format);
        } else {
            *rule = "TK.LOCK.LEGACY";
            snprintf(err, errcap,
                     "legacy dependency_lock is not a restorable truekeel.lock/1; run `project lock --update` to migrate explicitly");
        }
        return 0;
    }
    static const char *const top_keys[] = {"format", "resolver", "project", "dependencies",
                                            "graph", "lock_sha256"};
    if (!pj_lock_only_keys(lock, top_keys, 6)) {
        snprintf(err, errcap, "lock has invalid top-level fields");
        return 0;
    }
    if (strcmp(tk_json_get_str(lock, "resolver", ""), "truekeel-project/1")) {
        *rule = "TK.LOCK.VERSION";
        snprintf(err, errcap, "unsupported lock resolver '%s'",
                 tk_json_get_str(lock, "resolver", ""));
        return 0;
    }
    if (!pj_lock_digest_matches(lock, tk_json_get_str(lock, "lock_sha256", ""))) {
        *rule = "TK.LOCK.TAMPERED";
        snprintf(err, errcap, "lock digest does not match its content");
        return 0;
    }
    const TkJson *project = tk_json_get(lock, "project");
    if (!project || project->kind != TK_JSON_OBJECT) {
        snprintf(err, errcap, "lock project is not an object");
        return 0;
    }
    if (!tk_proj_unpack_records(tk_json_get(project, "files"), "project", project_files,
                                rule, err, errcap)) goto fail;
    const ProjBlob *manifest = NULL;
    for (size_t i = 0; i < project_files->len; ++i) {
        if (!strcmp(project_files->items[i].path, "truekeel.json")) manifest = &project_files->items[i];
    }
    if (!manifest) {
        *rule = "TK.LOCK.MISSING";
        snprintf(err, errcap, "lock project has no truekeel.json");
        goto fail;
    }
    char manifest_digest[65];
    tk_sha256_hex(manifest->data, manifest->len, manifest_digest);
    if (strcmp(manifest_digest, tk_json_get_str(project, "manifest_sha256", ""))) {
        *rule = "TK.LOCK.CONTENT";
        snprintf(err, errcap, "lock manifest digest does not match embedded manifest");
        goto fail;
    }
    const TkJson *tests = tk_json_get(project, "tests");
    if (tests_out) *tests_out = tests && tests->kind == TK_JSON_ARRAY
        ? tk_json_deep_copy(tests) : tk_json_new_array(0);
    const TkJson *raw_deps = tk_json_get(lock, "dependencies");
    if (!raw_deps || raw_deps->kind != TK_JSON_ARRAY) {
        snprintf(err, errcap, "lock dependencies must be a list");
        goto fail;
    }
    static const char *const dep_keys[] = {"name", "version", "path", "content_sha256", "files"};
    char **dep_names = (char **)tk_calloc(raw_deps->as.array.len ? raw_deps->as.array.len : 1, sizeof(char *));
    size_t dep_count = 0;
    for (size_t i = 0; i < raw_deps->as.array.len; ++i) {
        const TkJson *item = raw_deps->as.array.items[i];
        if (!pj_lock_only_keys(item, dep_keys, 5)) {
            snprintf(err, errcap, "lock dependency has invalid fields");
            free(dep_names);
            goto fail;
        }
        const char *name = tk_json_get_str(item, "name", NULL);
        const char *version = tk_json_get_str(item, "version", "");
        const char *path = tk_json_get_str(item, "path", NULL);
        if (!name || !*name) {
            *rule = "TK.LOCK.DUPLICATE";
            snprintf(err, errcap, "lock dependency name invalid or duplicated");
            free(dep_names);
            goto fail;
        }
        for (size_t j = 0; j < dep_count; ++j) {
            if (!strcmp(dep_names[j], name)) {
                *rule = "TK.LOCK.DUPLICATE";
                snprintf(err, errcap, "lock dependency name invalid or duplicated: %s", name);
                free(dep_names);
                goto fail;
            }
        }
        char *clean_path = tk_proj_clean_relative(path);
        if (!clean_path) {
            *rule = "TK.LOCK.PATH";
            snprintf(err, errcap, "lock dependency %s path is invalid", name);
            free(dep_names);
            goto fail;
        }
        ProjBlobList temp = {0};
        TkBuf label;
        tk_buf_init(&label);
        tk_buf_printf(&label, "dependency %s", name);
        int unpacked = tk_proj_unpack_records(tk_json_get(item, "files"), label.data, &temp,
                                              rule, err, errcap);
        tk_buf_free(&label);
        if (!unpacked) {
            tk_proj_blobs_free(&temp);
            free(clean_path);
            free(dep_names);
            goto fail;
        }
        const char *content = tk_json_get_str(item, "content_sha256", "");
        if (!pj_validate_identity(name, version, &temp, content)) {
            *rule = "TK.LOCK.CONTENT";
            snprintf(err, errcap, "dependency %s content identity mismatch", name);
            tk_proj_blobs_free(&temp);
            free(clean_path);
            free(dep_names);
            goto fail;
        }
        dep_names[dep_count++] = tk_strdup(name);
        for (size_t f = 0; f < temp.len; ++f) {
            TkBuf full;
            tk_buf_init(&full);
            tk_buf_printf(&full, "%s/%s", clean_path, temp.items[f].path);
            if (!pj_blob_list_append(dependencies, tk_strdup(full.data), temp.items[f].data,
                                     temp.items[f].len)) {
                tk_buf_free(&full);
                free(dep_names);
                free(clean_path);
                tk_proj_blobs_free(&temp);
                goto fail;
            }
            tk_buf_free(&full);
            temp.items[f].data = NULL;
        }
        tk_proj_blobs_free(&temp);
        free(clean_path);
    }
    const TkJson *graph = tk_json_get(lock, "graph");
    static const char *const graph_keys[] = {"nodes", "edges"};
    if (!pj_lock_only_keys(graph, graph_keys, 2) ||
        tk_json_get(graph, "nodes")->kind != TK_JSON_ARRAY ||
        tk_json_get(graph, "edges")->kind != TK_JSON_ARRAY) {
        snprintf(err, errcap, "lock graph is invalid");
        free(dep_names);
        goto fail;
    }
    const TkJson *nodes = tk_json_get(graph, "nodes");
    const TkJson *edges = tk_json_get(graph, "edges");
    char **node_ids = (char **)tk_calloc(nodes->as.array.len ? nodes->as.array.len : 1, sizeof(char *));
    size_t node_count = 0;
    char **pkg_seen = (char **)tk_calloc(dep_count ? dep_count : 1, sizeof(char *));
    for (size_t i = 0; i < nodes->as.array.len; ++i) {
        const TkJson *node = nodes->as.array.items[i];
        const char *id = tk_json_get_str(node, "id", NULL);
        if (!node || node->kind != TK_JSON_OBJECT || !id) {
            snprintf(err, errcap, "lock graph node has no stable id");
            free(node_ids); free(pkg_seen); free(dep_names);
            goto fail;
        }
        for (size_t j = 0; j < node_count; ++j) {
            if (!strcmp(node_ids[j], id)) {
                *rule = "TK.LOCK.DUPLICATE";
                snprintf(err, errcap, "duplicate graph node %s", id);
                free(node_ids); free(pkg_seen); free(dep_names);
                goto fail;
            }
        }
        node_ids[node_count++] = tk_strdup(id);
        if (!strcmp(tk_json_get_str(node, "kind", ""), "package")) {
            const char *name = tk_json_get_str(node, "name", "");
            int found = -1;
            for (size_t d = 0; d < dep_count; ++d) {
                if (!strcmp(dep_names[d], name)) {
                    const TkJson *dep = raw_deps->as.array.items[d];
                    if (strcmp(tk_json_get_str(node, "version", ""),
                               tk_json_get_str(dep, "version", "")) ||
                        strcmp(tk_json_get_str(node, "path", ""),
                               tk_json_get_str(dep, "path", "")) ||
                        strcmp(tk_json_get_str(node, "content_sha256", ""),
                               tk_json_get_str(dep, "content_sha256", ""))) {
                        *rule = "TK.LOCK.CONTENT";
                        snprintf(err, errcap, "lock graph node disagrees with dependency %s", name);
                        free(node_ids); free(pkg_seen); free(dep_names);
                        goto fail;
                    }
                    pkg_seen[d] = (char *)1;
                    found = (int)d;
                    break;
                }
            }
            if (found < 0) {
                *rule = "TK.LOCK.MISSING";
                snprintf(err, errcap, "lock graph package nodes do not match locked dependencies");
                free(node_ids); free(pkg_seen); free(dep_names);
                goto fail;
            }
        }
    }
    for (size_t d = 0; d < dep_count; ++d) {
        if (!pkg_seen[d]) {
            *rule = "TK.LOCK.MISSING";
            snprintf(err, errcap, "lock graph package nodes do not match locked dependencies (missing=%s)",
                     dep_names[d]);
            free(node_ids); free(pkg_seen); free(dep_names);
            goto fail;
        }
    }
    for (size_t e = 0; e < edges->as.array.len; ++e) {
        const TkJson *edge = edges->as.array.items[e];
        static const char *const edge_keys[] = {"from", "to", "kind"};
        if (!pj_lock_only_keys(edge, edge_keys, 3) ||
            tk_json_get_str(edge, "from", NULL) == NULL ||
            tk_json_get_str(edge, "to", NULL) == NULL ||
            tk_json_get_str(edge, "kind", NULL) == NULL) {
            snprintf(err, errcap, "lock graph edge %zu has invalid fields", e);
            free(node_ids); free(pkg_seen); free(dep_names);
            goto fail;
        }
        int from_ok = 0, to_ok = 0;
        for (size_t j = 0; j < node_count; ++j) {
            if (!strcmp(node_ids[j], tk_json_get_str(edge, "from", ""))) from_ok = 1;
            if (!strcmp(node_ids[j], tk_json_get_str(edge, "to", ""))) to_ok = 1;
        }
        if (!from_ok || !to_ok) {
            *rule = "TK.LOCK.MISSING";
            snprintf(err, errcap, "lock graph edge %zu is orphaned", e);
            free(node_ids); free(pkg_seen); free(dep_names);
            goto fail;
        }
    }
    free(node_ids);
    free(pkg_seen);
    free(dep_names);
    if (graph_out) *graph_out = tk_json_deep_copy(graph);
    *rule = NULL;
    return 1;
fail:
    tk_proj_blobs_free(project_files);
    tk_proj_blobs_free(dependencies);
    if (tests_out && *tests_out) { tk_json_free(*tests_out); *tests_out = NULL; }
    return 0;
}
