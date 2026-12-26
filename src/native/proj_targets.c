#include "proj_internal.h"

static int pj_cmp_str(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

static const char **pj_sorted_keys(const TkJson *obj, size_t *count) {
    *count = 0; if (!obj || obj->kind != TK_JSON_OBJECT) return NULL;
    *count = obj->as.object.len; const char **keys = (const char **)tk_calloc(*count ? *count : 1, sizeof(char *));
    if (!keys) return NULL; for (size_t i = 0; i < *count; ++i) keys[i] = obj->as.object.members[i].key;
    qsort(keys, *count, sizeof(char *), pj_cmp_str); return keys;
}

static int pj_target_cycle(const char *const *names, size_t count, int *state, char **trail, int depth, int *cycle, const TkJson *targets, TkFindings *findings) {
    const char *name = trail[depth - 1]; const TkJson *target = tk_json_get(targets, name);
    const TkJson *links = target ? tk_json_get(target, "links") : NULL;
    if (links && links->kind == TK_JSON_ARRAY) {
        for (size_t i = 0; i < links->as.array.len; ++i) {
            if (links->as.array.items[i]->kind != TK_JSON_STRING) continue;
            const char *dep = links->as.array.items[i]->as.string.data; int to = -1;
            for (size_t j = 0; j < count; ++j) if (!strcmp(names[j], dep)) to = (int)j;
            if (to < 0) continue;
            if (state[to] == 1) {
                int pos = 0; while (pos < depth && strcmp(trail[pos], dep)) ++pos;
                TkBuf detail; tk_buf_init(&detail); tk_buf_puts(&detail, "target link cycle: ");
                for (int k = pos; k < depth; ++k) { if (k > pos) tk_buf_puts(&detail, " -> "); tk_buf_puts(&detail, trail[k]); }
                tk_buf_printf(&detail, " -> %s", dep);
                const char *path = tk_json_get_str(target, "compile_commands", ""); if (!*path) path = tk_json_get_str(target, "zig", "");
                tk_findings_add(findings, TK_VIOLATED, "TK.LINK.CYCLE", path, -1, name, detail.data);
                tk_buf_free(&detail); *cycle = 1;
            } else if (state[to] == 0) { state[to] = 1; trail[depth] = (char *)names[to]; pj_target_cycle(names, count, state, trail, depth + 1, cycle, targets, findings); trail[depth] = NULL; }
        }
    }
    for (size_t j = 0; j < count; ++j) if (!strcmp(names[j], name)) state[j] = 2;
    return 1;
}

static char *pj_target_config_hash(const char *root, const char *name, const TkJson *target) {
    TkJson *hashes = tk_json_new_object(2); TkJson *array = tk_json_new_array(3);
    if (!hashes || !array) { tk_json_free(hashes); tk_json_free(array); return NULL; }
    const char *keys[] = {"compile_commands", "zig"};
    for (size_t i = 0; i < 2; ++i) {
        const char *rel = tk_json_get_str(target, keys[i], NULL); char *path = rel ? tk_path_join(root, rel) : NULL;
        TkBuf data; tk_buf_init(&data); char err[128];
        if (path && tk_path_is_file(path) && tk_read_file(path, &data, 64U * 1024U * 1024U, err, sizeof(err))) {
            char digest[65]; tk_sha256_hex((const unsigned char *)data.data, data.len, digest); tk_json_object_set_z(hashes, keys[i], digest);
        }
        tk_buf_free(&data); free(path);
    }
    const TkJson *modules = tk_json_get(target, "modules");
    if (modules && modules->kind == TK_JSON_OBJECT) {
        for (size_t i = 0; i < modules->as.object.len; ++i) {
            const char *module = modules->as.object.members[i].key; const TkJson *value = modules->as.object.members[i].value;
            if (value->kind != TK_JSON_STRING) continue; char *path = tk_path_join(root, value->as.string.data);
            TkBuf data; tk_buf_init(&data); char err[128];
            if (path && tk_path_is_file(path) && tk_read_file(path, &data, 64U * 1024U * 1024U, err, sizeof(err))) {
                char digest[65]; tk_sha256_hex((const unsigned char *)data.data, data.len, digest);
                TkBuf key; tk_buf_init(&key); tk_buf_printf(&key, "module:%s", module); tk_json_object_set_z(hashes, key.data, digest); tk_buf_free(&key);
            }
            tk_buf_free(&data); free(path);
        }
    }
    TkJson *target_copy = tk_json_deep_copy(target); TkJson *name_value = tk_json_new_string_z(name);
    if (!target_copy || !name_value || !tk_json_array_push(array, name_value)) { tk_json_free(name_value); tk_json_free(target_copy); tk_json_free(hashes); tk_json_free(array); return NULL; }
    if (!tk_json_array_push(array, target_copy)) { tk_json_free(target_copy); tk_json_free(hashes); tk_json_free(array); return NULL; }
    if (!tk_json_array_push(array, hashes)) { tk_json_free(hashes); tk_json_free(array); return NULL; }
    char digest[65]; if (!tk_json_digest(array, digest)) { tk_json_free(array); return NULL; } tk_json_free(array); return tk_strdup(digest);
}

void tk_proj_target_graph(const char *root_abs, const TkJson *config, const TkJson *packages,
                          TkJson *nodes, TkJson *edges, TkFindings *findings, TkJson *targets_out) {
    const TkJson *targets = tk_json_get(config, "targets");
size_t target_count = 0;
const char **target_names = pj_sorted_keys(targets, &target_count);
char **target_ids = (char **)tk_calloc(target_count ? target_count : 1, sizeof(char *));
for (size_t i = 0; i < target_count; ++i) {
    TkJson *tname = tk_json_new_string_z(target_names[i]);
    if (tname) tk_json_array_push(targets_out, tname);
    const TkJson *target = tk_json_get(targets, target_names[i]);
    if (!target || target->kind != TK_JSON_OBJECT) continue;
    char *hash = pj_target_config_hash(root_abs, target_names[i], target);
    if (!hash) continue;
    TkBuf id;
    tk_buf_init(&id);
    tk_buf_printf(&id, "target/%s@%.12s", target_names[i], hash);
    target_ids[i] = tk_strdup(id.data);
    TkJson *node = tk_json_new_object(7);
    const char *path = tk_json_get_str(target, "zig", NULL);
    if (!path) path = tk_json_get_str(target, "compile_commands", "");
    if (!node || !tk_json_object_set_z(node, "id", id.data) ||
        !tk_json_object_set_z(node, "kind", "target") ||
        !tk_json_object_set_z(node, "name", target_names[i]) ||
        !tk_json_object_set_z(node, "version", "1") ||
        !tk_json_object_set_z(node, "config", hash) ||
        !tk_json_object_set_z(node, "path", path) ||
        !tk_json_array_push(nodes, node)) {
        tk_json_free(node);
    }
    free(hash);
    tk_buf_free(&id);
}
int *target_state = (int *)tk_calloc(target_count ? target_count : 1, sizeof(int));
for (size_t i = 0; i < target_count; ++i) {
    const TkJson *target = tk_json_get(targets, target_names[i]);
    if (!target || target->kind != TK_JSON_OBJECT || !target_ids[i]) continue;
    const TkJson *links = tk_json_get(target, "links");
    if (links && links->kind == TK_JSON_ARRAY) {
        for (size_t k = 0; k < links->as.array.len; ++k) {
            if (links->as.array.items[k]->kind != TK_JSON_STRING) continue;
            const char *link = links->as.array.items[k]->as.string.data;
            for (size_t j = 0; j < target_count; ++j) {
                if (!strcmp(target_names[j], link) && target_ids[j]) {
                    TkJson *edge = tk_json_new_object(3);
                    if (!edge || !tk_json_object_set_z(edge, "from", target_ids[i]) ||
                        !tk_json_object_set_z(edge, "to", target_ids[j]) ||
                        !tk_json_object_set_z(edge, "kind", "links") ||
                        !tk_json_array_push(edges, edge)) tk_json_free(edge);
                }
            }
        }
    }
    const TkJson *uses = tk_json_get(target, "uses");
    if (uses && uses->kind == TK_JSON_ARRAY) {
        for (size_t k = 0; k < uses->as.array.len; ++k) {
            if (uses->as.array.items[k]->kind != TK_JSON_STRING) continue;
            const char *used = uses->as.array.items[k]->as.string.data;
            int pi = -1;
                for (size_t pj = 0; packages && pj < packages->as.array.len; ++pj)
                    if (!strcmp(tk_json_get_str(packages->as.array.items[pj], "name", ""), used)) pi = (int)pj;
            if (pi < 0) {
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "target %s directly uses package %s, but no resolved provider exists",
                              target_names[i], used);
                const char *path = tk_json_get_str(target, "compile_commands", NULL);
                if (!path) path = tk_json_get_str(target, "zig", "truekeel.json");
                tk_proj_finding(findings, TK_VIOLATED, "TK.DEP.UNDECLARED", path, detail.data);
                tk_buf_free(&detail);
                continue;
            }
            TkBuf toid;
            tk_buf_init(&toid);
            const TkJson *used_pkg = packages->as.array.items[pi];
                tk_buf_printf(&toid, "package/%s@%s#%.12s", tk_json_get_str(used_pkg, "name", ""), tk_json_get_str(used_pkg, "version", ""), tk_json_get_str(used_pkg, "content_sha256", ""));
            TkJson *edge = tk_json_new_object(3);
            if (!edge || !tk_json_object_set_z(edge, "from", target_ids[i]) ||
                !tk_json_object_set_z(edge, "to", toid.data) ||
                !tk_json_object_set_z(edge, "kind", "uses") ||
                !tk_json_array_push(edges, edge)) tk_json_free(edge);
            tk_buf_free(&toid);
        }
    }
}
char **target_trail = (char **)tk_calloc(target_count + 1, sizeof(char *));
if (target_state && target_trail) {
    int link_cycle = 0;
    for (size_t i = 0; i < target_count; ++i) {
        if (!target_state[i]) {
            target_state[i] = 1;
            target_trail[0] = (char *)target_names[i];
            pj_target_cycle(target_names, target_count, target_state, target_trail,
                            1, &link_cycle, targets, findings);
        }
    }
}
free(target_state);
free(target_trail);
free(target_ids);
free(target_names);
}
