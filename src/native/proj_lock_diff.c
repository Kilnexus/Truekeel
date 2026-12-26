#include "proj_internal.h"

static int pj_cmp_str(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

typedef struct PjNames {
    char **items;
    size_t len;
    size_t cap;
} PjNames;

static int pj_names_has(const PjNames *set, const char *name) {
    for (size_t i = 0; i < set->len; ++i) if (!strcmp(set->items[i], name)) return 1;
    return 0;
}

static int pj_names_add(PjNames *set, const char *name) {
    if (pj_names_has(set, name)) return 1;
    if (set->len == set->cap) {
        size_t next = set->cap ? set->cap * 2 : 8;
        char **items = (char **)tk_realloc(set->items, next * sizeof(char *));
        if (!items) return 0;
        set->items = items;
        set->cap = next;
    }
    set->items[set->len] = tk_strdup(name);
    if (!set->items[set->len]) return 0;
    ++set->len;
    return 1;
}

static void pj_names_free(PjNames *set) {
    for (size_t i = 0; i < set->len; ++i) free(set->items[i]);
    free(set->items);
    memset(set, 0, sizeof(*set));
}

static char *pj_id_name(const char *id, const char *prefix) {
    if (!id || strncmp(id, prefix, strlen(prefix))) return NULL;
    const char *start = id + strlen(prefix);
    const char *end = strchr(start, '@');
    if (!end) end = start + strlen(start);
    char *name = (char *)tk_malloc((size_t)(end - start) + 1);
    if (!name) return NULL;
    memcpy(name, start, (size_t)(end - start));
    name[end - start] = 0;
    return name;
}

static const TkJson *pj_array_find_name(const TkJson *array, const char *name) {
    for (size_t i = 0; array && array->kind == TK_JSON_ARRAY && i < array->as.array.len; ++i) {
        if (!strcmp(tk_json_get_str(array->as.array.items[i], "name", ""), name))
            return array->as.array.items[i];
    }
    return NULL;
}

static int pj_project_files_changed(const TkJson *old_lock, const TkJson *current_lock) {
    if (!old_lock || !current_lock) return 0;
    const TkJson *old_files = tk_json_get(tk_json_get(old_lock, "project"), "files");
    const TkJson *new_files = tk_json_get(tk_json_get(current_lock, "project"), "files");
    if (!old_files || !new_files || old_files->kind != TK_JSON_ARRAY ||
        new_files->kind != TK_JSON_ARRAY) return 1;
    if (old_files->as.array.len != new_files->as.array.len) return 1;
    for (size_t i = 0; i < old_files->as.array.len; ++i) {
        const TkJson *a = old_files->as.array.items[i];
        const char *path = tk_json_get_str(a, "path", "");
        int found = 0;
        for (size_t j = 0; j < new_files->as.array.len; ++j) {
            const TkJson *b = new_files->as.array.items[j];
            if (!strcmp(path, tk_json_get_str(b, "path", "")) &&
                !strcmp(tk_json_get_str(a, "sha256", ""), tk_json_get_str(b, "sha256", "")) &&
                tk_json_get_int(a, "bytes", -1) == tk_json_get_int(b, "bytes", -2)) {
                found = 1;
                break;
            }
        }
        if (!found) return 1;
    }
    return 0;
}

static void pj_diff_edges(const TkJson *graph, const char *kind, PjNames *affected,
                          PjNames *targets, int reverse) {
    const TkJson *edges = graph ? tk_json_get(graph, "edges") : NULL;
    for (size_t i = 0; edges && edges->kind == TK_JSON_ARRAY && i < edges->as.array.len; ++i) {
        const TkJson *edge = edges->as.array.items[i];
        if (strcmp(tk_json_get_str(edge, "kind", ""), kind)) continue;
        char *from = pj_id_name(tk_json_get_str(edge, "from", ""),
                                reverse ? "package/" : "target/");
        char *to = pj_id_name(tk_json_get_str(edge, "to", ""), "package/");
        if (!from || !to) {
            free(from); free(to);
            continue;
        }
        if (!reverse) {
            if (pj_names_has(affected, to)) pj_names_add(targets, from);
        } else if (pj_names_has(affected, to)) {
            pj_names_add(affected, from);
        }
        free(from);
        free(to);
    }
}

TkJson *tk_proj_lock_diff(const TkJson *old_lock, const TkJson *evaluation,
                          const TkJson *current_lock) {
    PjNames names = {0};
    const TkJson *old_deps = old_lock ? tk_json_get(old_lock, "dependencies") : NULL;
    const TkJson *new_deps = tk_json_get(evaluation, "packages");
    for (size_t i = 0; old_deps && old_deps->kind == TK_JSON_ARRAY && i < old_deps->as.array.len; ++i)
        pj_names_add(&names, tk_json_get_str(old_deps->as.array.items[i], "name", ""));
    for (size_t i = 0; new_deps && new_deps->kind == TK_JSON_ARRAY && i < new_deps->as.array.len; ++i)
        pj_names_add(&names, tk_json_get_str(new_deps->as.array.items[i], "name", ""));
    qsort(names.items, names.len, sizeof(char *), pj_cmp_str);
    TkJson *changes = tk_json_new_array(names.len);
    PjNames changed = {0};
    for (size_t i = 0; i < names.len; ++i) {
        const char *name = names.items[i];
        const TkJson *before = pj_array_find_name(old_deps, name);
        const TkJson *after = pj_array_find_name(new_deps, name);
        if (!before && after) {
            TkJson *item = tk_json_new_object(4);
            tk_json_object_set_z(item, "kind", "added");
            tk_json_object_set_z(item, "name", name);
            tk_json_object_set_z(item, "after", tk_json_get_str(after, "version", ""));
            tk_json_object_set_z(item, "after_sha256", tk_json_get_str(after, "content_sha256", ""));
            tk_json_array_push(changes, item);
            pj_names_add(&changed, name);
        } else if (before && !after) {
            TkJson *item = tk_json_new_object(4);
            tk_json_object_set_z(item, "kind", "removed");
            tk_json_object_set_z(item, "name", name);
            tk_json_object_set_z(item, "before", tk_json_get_str(before, "version", ""));
            tk_json_object_set_z(item, "before_sha256", tk_json_get_str(before, "content_sha256", ""));
            tk_json_array_push(changes, item);
            pj_names_add(&changed, name);
        } else if (before && after &&
                   (strcmp(tk_json_get_str(before, "version", ""), tk_json_get_str(after, "version", "")) ||
                    strcmp(tk_json_get_str(before, "content_sha256", ""), tk_json_get_str(after, "content_sha256", "")))) {
            TkJson *item = tk_json_new_object(6);
            tk_json_object_set_z(item, "kind", "changed");
            tk_json_object_set_z(item, "name", name);
            tk_json_object_set_z(item, "before", tk_json_get_str(before, "version", ""));
            tk_json_object_set_z(item, "after", tk_json_get_str(after, "version", ""));
            tk_json_object_set_z(item, "before_sha256", tk_json_get_str(before, "content_sha256", ""));
            tk_json_object_set_z(item, "after_sha256", tk_json_get_str(after, "content_sha256", ""));
            tk_json_array_push(changes, item);
            pj_names_add(&changed, name);
        }
    }
    PjNames affected = {0};
    for (size_t i = 0; i < changed.len; ++i) pj_names_add(&affected, changed.items[i]);
    int progress = 1;
    while (progress) {
        progress = 0;
        size_t before = affected.len;
        if (old_lock) pj_diff_edges(tk_json_get(old_lock, "graph"), "depends", &affected, NULL, 1);
        if (evaluation) pj_diff_edges(tk_json_get(evaluation, "graph"), "depends", &affected, NULL, 1);
        if (affected.len != before) progress = 1;
    }
    PjNames targets = {0};
    if (old_lock) pj_diff_edges(tk_json_get(old_lock, "graph"), "uses", &affected, &targets, 0);
    if (evaluation) pj_diff_edges(tk_json_get(evaluation, "graph"), "uses", &affected, &targets, 0);
    PjNames affected_tests = {0};
    const TkJson *tests = tk_json_get(evaluation, "tests");
    for (size_t i = 0; tests && tests->kind == TK_JSON_ARRAY && i < tests->as.array.len; ++i) {
        const char *target = tk_json_get_str(tests->as.array.items[i], "target", "");
        if (pj_names_has(&targets, target))
            pj_names_add(&affected_tests, tk_json_get_str(tests->as.array.items[i], "id", ""));
    }
    qsort(affected.items, affected.len, sizeof(char *), pj_cmp_str);
    qsort(targets.items, targets.len, sizeof(char *), pj_cmp_str);
    qsort(affected_tests.items, affected_tests.len, sizeof(char *), pj_cmp_str);
    TkJson *result = tk_json_new_object(6);
    TkJson *ap = tk_json_new_array(affected.len), *at = tk_json_new_array(targets.len),
          *ate = tk_json_new_array(affected_tests.len);
    for (size_t i = 0; i < affected.len; ++i) tk_json_array_push(ap, tk_json_new_string_z(affected.items[i]));
    for (size_t i = 0; i < targets.len; ++i) tk_json_array_push(at, tk_json_new_string_z(targets.items[i]));
    for (size_t i = 0; i < affected_tests.len; ++i)
        tk_json_array_push(ate, tk_json_new_string_z(affected_tests.items[i]));
    int project_changed = pj_project_files_changed(old_lock, current_lock);
    tk_json_object_set(result, "changes", changes);
    tk_json_object_set_bool(result, "project_changed", project_changed);
    tk_json_object_set(result, "affected_packages", ap);
    tk_json_object_set(result, "affected_targets", at);
    tk_json_object_set(result, "affected_tests", ate);
    tk_json_object_set_bool(result, "lock_changed", changes->as.array.len > 0 || project_changed);
    pj_names_free(&names);
    pj_names_free(&changed);
    pj_names_free(&affected);
    pj_names_free(&targets);
    pj_names_free(&affected_tests);
    return result;
}
