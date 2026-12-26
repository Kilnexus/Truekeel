#include "proj_internal.h"

typedef struct PjEdge {
    char *from;
    char *to;
} PjEdge;

typedef struct PjEdges {
    PjEdge *items;
    size_t len;
    size_t cap;
} PjEdges;

static int pj_cmp_str(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int pj_edges_add(PjEdges *edges, const char *from, const char *to) {
    if (edges->len == edges->cap) {
        size_t next = edges->cap ? edges->cap * 2 : 8;
        PjEdge *items = (PjEdge *)tk_realloc(edges->items, next * sizeof(PjEdge));
        if (!items) return 0;
        edges->items = items;
        edges->cap = next;
    }
    edges->items[edges->len].from = tk_strdup(from);
    edges->items[edges->len].to = tk_strdup(to);
    if (!edges->items[edges->len].from || !edges->items[edges->len].to) return 0;
    ++edges->len;
    return 1;
}

static void pj_edges_free(PjEdges *edges) {
    for (size_t i = 0; i < edges->len; ++i) {
        free(edges->items[i].from);
        free(edges->items[i].to);
    }
    free(edges->items);
    memset(edges, 0, sizeof(*edges));
}

static int pj_pkg_index(PjPkg *pkgs, size_t count, const char *name) {
    for (size_t i = 0; i < count; ++i) {
        if (!strcmp(pkgs[i].name, name)) return (int)i;
    }
    return -1;
}

static int pj_pkg_sort_cmp(const void *a, const void *b) {
    return strcmp(((const PjPkg *)a)->name, ((const PjPkg *)b)->name);
}

static int pj_exact_constraint(const char *text, char **out) {
    *out = NULL;
    if (!text || !*text) return 0;
    const char *p = text;
    if (*p == '=') ++p;
    if (!*p) return 0;
    for (const char *q = p; *q; ++q) {
        unsigned char c = (unsigned char)*q;
        if (!(isalnum(c) || c == '.' || c == '_' || c == '+' || c == '-')) return 0;
    }
    *out = tk_strdup(p);
    return *out != NULL;
}

static void pj_dep_visit(PjPkg *pkgs, size_t count, PjEdges *edges, int v, int *state,
                         int *trail, int depth, int *cycle, TkFindings *findings) {
    state[v] = 1;
    trail[depth - 1] = v;
    for (size_t e = 0; e < edges->len; ++e) {
        if (strcmp(edges->items[e].from, pkgs[v].name)) continue;
        int to = pj_pkg_index(pkgs, count, edges->items[e].to);
        if (to < 0) continue;
        if (state[to] == 1) {
            int pos = 0;
            while (pos < depth && trail[pos] != to) ++pos;
            TkBuf detail;
            tk_buf_init(&detail);
            tk_buf_puts(&detail, "dependency cycle: ");
            for (int i = pos; i < depth; ++i) {
                if (i > pos) tk_buf_puts(&detail, " -> ");
                tk_buf_puts(&detail, pkgs[trail[i]].name);
            }
            tk_buf_printf(&detail, " -> %s", pkgs[to].name);
            tk_proj_finding(findings, TK_VIOLATED, "TK.DEP.CYCLE", pkgs[to].path, detail.data);
            tk_buf_free(&detail);
            *cycle = 1;
        } else if (state[to] == 0) {
            pj_dep_visit(pkgs, count, edges, to, state, trail, depth + 1, cycle, findings);
        }
    }
    state[v] = 2;
}

static int pj_emit_order(PjPkg *pkgs, size_t count, PjEdges *edges, int index,
                         int *state, TkJson *order) {
    if (state[index] != 0) return 1;
    state[index] = 1;
    for (size_t e = 0; e < edges->len; ++e) {
        if (!strcmp(edges->items[e].from, pkgs[index].name)) {
            int to = pj_pkg_index(pkgs, count, edges->items[e].to);
            if (to >= 0) pj_emit_order(pkgs, count, edges, to, state, order);
        }
    }
    TkJson *item = tk_json_new_string_z(pkgs[index].name);
    if (!item || !tk_json_array_push(order, item)) {
        tk_json_free(item);
        return 0;
    }
    state[index] = 2;
    return 1;
}

static const char **pj_sorted_keys(const TkJson *obj, size_t *count) {
    *count = 0;
    if (!obj || obj->kind != TK_JSON_OBJECT) return NULL;
    *count = obj->as.object.len;
    const char **keys = (const char **)tk_calloc(*count ? *count : 1, sizeof(char *));
    if (!keys) return NULL;
    for (size_t i = 0; i < *count; ++i) keys[i] = obj->as.object.members[i].key;
    qsort(keys, *count, sizeof(char *), pj_cmp_str);
    return keys;
}

static int pj_node_cmp(const void *a, const void *b) {
    const TkJson *left = *(const TkJson *const *)a;
    const TkJson *right = *(const TkJson *const *)b;
    return strcmp(tk_json_get_str(left, "id", ""), tk_json_get_str(right, "id", ""));
}

static int pj_edge_cmp(const void *a, const void *b) {
    const TkJson *left = *(const TkJson *const *)a;
    const TkJson *right = *(const TkJson *const *)b;
    int diff = strcmp(tk_json_get_str(left, "kind", ""), tk_json_get_str(right, "kind", ""));
    if (diff) return diff;
    diff = strcmp(tk_json_get_str(left, "from", ""), tk_json_get_str(right, "from", ""));
    if (diff) return diff;
    return strcmp(tk_json_get_str(left, "to", ""), tk_json_get_str(right, "to", ""));
}

TkJson *tk_proj_evaluate(const char *root_abs, const TkJson *config) {
    TkFindings findings;
    tk_findings_init(&findings);
    const char *settings_rule = NULL;
    char settings_err[256] = "";
    TkJson *settings = tk_proj_settings(config, &settings_rule, settings_err, sizeof(settings_err));
    TkJson *report = tk_json_new_object(10);
    if (!report) return NULL;
    if (!settings) {
        tk_proj_finding(&findings, TK_INCOMPLETE, "TK.PROJECT", "truekeel.json", settings_err);
        tk_json_object_set_z(report, "status", tk_status_name(TK_INCOMPLETE));
        tk_json_object_set(report, "findings", tk_findings_to_json(&findings));
        TkJson *empty_graph = tk_json_new_object(2);
        tk_json_object_set(empty_graph, "nodes", tk_json_new_array(0));
        tk_json_object_set(empty_graph, "edges", tk_json_new_array(0));
        tk_json_object_set(report, "graph", empty_graph);
        tk_json_object_set(report, "packages", tk_json_new_array(0));
        tk_json_object_set(report, "order", tk_json_new_array(0));
        tk_json_object_set(report, "tests", tk_json_new_array(0));
        tk_findings_free(&findings);
        return report;
    }
    const TkJson *dependencies = tk_json_get(settings, "dependencies");
    PjPkg *pkgs = NULL;
    size_t pkg_count = 0, pkg_cap = 0;
    char **decl_names = NULL, **decl_paths = NULL;
    size_t decl_count = 0;
    for (size_t i = 0; i < dependencies->as.array.len; ++i) {
        const TkJson *decl = dependencies->as.array.items[i];
        const char *name = tk_json_get_str(decl, "name", "");
        const char *path = tk_json_get_str(decl, "path", "");
        int duplicate = 0;
        for (size_t j = 0; j < decl_count; ++j) {
            if (!strcmp(decl_names[j], name)) {
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "ambiguous provider for %s: %s and %s", name,
                              decl_paths[j], path);
                tk_proj_finding(&findings, TK_VIOLATED, "TK.DEP.CONFLICT", "truekeel.json",
                                detail.data);
                tk_buf_free(&detail);
                duplicate = 1;
                break;
            }
            if (!strcmp(decl_paths[j], path)) {
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail, "two packages use the same path %s: %s and %s",
                              path, decl_names[j], name);
                tk_proj_finding(&findings, TK_VIOLATED, "TK.DEP.AMBIGUOUS", "truekeel.json",
                                detail.data);
                tk_buf_free(&detail);
                duplicate = 1;
                break;
            }
        }
        if (duplicate) continue;
        char **next_names = (char **)tk_realloc(decl_names, (decl_count + 1) * sizeof(char *));
        char **next_paths = (char **)tk_realloc(decl_paths, (decl_count + 1) * sizeof(char *));
        if (!next_names || !next_paths) {
            decl_names = next_names ? next_names : decl_names;
            decl_paths = next_paths ? next_paths : decl_paths;
            break;
        }
        decl_names = next_names;
        decl_paths = next_paths;
        decl_names[decl_count] = tk_strdup(name);
        decl_paths[decl_count] = tk_strdup(path);
        ++decl_count;
        if (pkg_count == pkg_cap) {
            size_t next_cap = pkg_cap ? pkg_cap * 2 : 8;
            PjPkg *next = (PjPkg *)tk_realloc(pkgs, next_cap * sizeof(PjPkg));
            if (!next) break;
            pkgs = next;
            pkg_cap = next_cap;
        }
        PjPkg loaded;
        int loaded_ok = pj_load_package(root_abs, decl, &loaded, &findings);
        if (loaded_ok && loaded.name && loaded.content) {
            pkgs[pkg_count++] = loaded;
        } else {
            pj_pkg_free(&loaded);
            if (!loaded_ok) tk_proj_finding(&findings, TK_INCOMPLETE, "TK.DEP.INVALID", path,
                                            "cannot load dependency");
        }
    }
    qsort(pkgs, pkg_count, sizeof(PjPkg), pj_pkg_sort_cmp);
    PjEdges deps_edges = {0};
    int cycle = 0;
    for (size_t i = 0; i < pkg_count; ++i) {
        const TkJson *manifest_deps = tk_json_get(pkgs[i].manifest, "dependencies");
        size_t key_count = 0;
        const char **keys = pj_sorted_keys(manifest_deps, &key_count);
        for (size_t k = 0; k < key_count; ++k) {
            const TkJson *constraint_value = tk_json_get(manifest_deps, keys[k]);
            const char *constraint = constraint_value && constraint_value->kind == TK_JSON_STRING
                ? constraint_value->as.string.data : "";
            char *exact = NULL;
            TkBuf mpath;
            tk_buf_init(&mpath);
            tk_buf_printf(&mpath, "%s/truekeel.package.json", pkgs[i].path);
            if (!pj_exact_constraint(constraint, &exact)) {
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail,
                              "dependency %s requires %s with unsupported version constraint %s; exact versions only",
                              pkgs[i].name, keys[k], constraint);
                tk_proj_finding(&findings, TK_INCOMPLETE, "TK.DEP.UNSUPPORTED_RANGE", mpath.data,
                                detail.data);
                tk_buf_free(&detail);
                tk_buf_free(&mpath);
                continue;
            }
            int to = pj_pkg_index(pkgs, pkg_count, keys[k]);
            if (to < 0) {
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail,
                              "dependency %s requires %s@%s, but no provider is declared (path root -> %s -> %s)",
                              pkgs[i].name, keys[k], exact, pkgs[i].name, keys[k]);
                tk_proj_finding(&findings, TK_INCOMPLETE, "TK.DEP.MISSING", mpath.data, detail.data);
                tk_buf_free(&detail);
                free(exact);
                tk_buf_free(&mpath);
                continue;
            }
            pj_edges_add(&deps_edges, pkgs[i].name, keys[k]);
            if (strcmp(pkgs[to].version, exact)) {
                TkBuf detail;
                tk_buf_init(&detail);
                tk_buf_printf(&detail,
                              "conflicting versions for %s: %s requires %s, provided %s (root -> %s@%s -> %s@%s; root -> %s@%s)",
                              keys[k], pkgs[i].name, exact, pkgs[to].version, pkgs[i].name,
                              pkgs[i].version, keys[k], exact, keys[k], pkgs[to].version);
                tk_proj_finding(&findings, TK_VIOLATED, "TK.DEP.CONFLICT", mpath.data, detail.data);
                tk_buf_free(&detail);
            }
            free(exact);
            tk_buf_free(&mpath);
        }
        free(keys);
    }
    int *dep_state = (int *)tk_calloc(pkg_count ? pkg_count : 1, sizeof(int));
    int *dep_trail = (int *)tk_calloc(pkg_count + 1, sizeof(int));
    if (dep_state && dep_trail) {
        for (size_t i = 0; i < pkg_count; ++i) {
            if (!dep_state[i]) pj_dep_visit(pkgs, pkg_count, &deps_edges, (int)i, dep_state,
                                            dep_trail, 1, &cycle, &findings);
        }
    }
    TkJson *order = tk_json_new_array(pkg_count);
    if (order && !cycle && dep_state) {
        memset(dep_state, 0, pkg_count * sizeof(int));
        for (size_t i = 0; i < pkg_count; ++i) {
            if (!dep_state[i]) pj_emit_order(pkgs, pkg_count, &deps_edges, (int)i, dep_state, order);
        }
    }
    free(dep_state);
    free(dep_trail);
    for (size_t i = 0; i < pkg_count; ++i) {
        for (size_t j = i + 1; j < pkg_count; ++j) {
            for (size_t a = 0; a < pkgs[i].snap.len; ++a) {
                const char *pa = pkgs[i].snap.items[a].path;
                if (strncmp(pa, "include/", 8)) continue;
                for (size_t b = 0; b < pkgs[j].snap.len; ++b) {
                    const char *pb = pkgs[j].snap.items[b].path;
                    if (!strncmp(pb, "include/", 8) && !strcmp(pa, pb)) {
                        TkBuf detail;
                        tk_buf_init(&detail);
                        tk_buf_printf(&detail, "public header %s is provided by both %s and %s",
                                      pa, pkgs[i].name, pkgs[j].name);
                        TkBuf path;
                        tk_buf_init(&path);
                        tk_buf_printf(&path, "%s/%s", pkgs[j].path, pb);
                        tk_proj_finding(&findings, TK_VIOLATED, "TK.DEP.AMBIGUOUS", path.data,
                                        detail.data);
                        tk_buf_free(&detail);
                        tk_buf_free(&path);
                    }
                }
            }
        }
    }
    TkJson *nodes = tk_json_new_array(0);
    TkJson *edges = tk_json_new_array(0);
    TkJson *packages_out = tk_json_new_array(pkg_count);
    for (size_t i = 0; i < pkg_count; ++i) {
        TkBuf id;
        tk_buf_init(&id);
        tk_buf_printf(&id, "package/%s@%s#%.12s", pkgs[i].name, pkgs[i].version, pkgs[i].content);
        TkJson *node = tk_json_new_object(7);
        if (!node || !tk_json_object_set_z(node, "id", id.data) ||
            !tk_json_object_set_z(node, "kind", "package") ||
            !tk_json_object_set_z(node, "name", pkgs[i].name) ||
            !tk_json_object_set_z(node, "version", pkgs[i].version) ||
            !tk_json_object_set_z(node, "path", pkgs[i].path) ||
            !tk_json_object_set_z(node, "content_sha256", pkgs[i].content) ||
            !tk_json_object_set_int(node, "files", (long long)pkgs[i].snap.len) ||
            !tk_json_array_push(nodes, node)) {
            tk_json_free(node);
            tk_buf_free(&id);
            goto cleanup;
        }
        TkJson *pobj = tk_json_new_object(5);
        const TkJson *mdeps = tk_json_get(pkgs[i].manifest, "dependencies");
        TkJson *depends = tk_json_new_array(mdeps && mdeps->kind == TK_JSON_OBJECT ? mdeps->as.object.len : 0);
        if (!pobj || !depends) {
            tk_json_free(pobj);
            tk_json_free(depends);
            tk_buf_free(&id);
            goto cleanup;
        }
        size_t key_count = 0;
        const char **keys = pj_sorted_keys(mdeps, &key_count);
        for (size_t k = 0; k < key_count; ++k) {
            TkJson *name = tk_json_new_string_z(keys[k]);
            if (!name || !tk_json_array_push(depends, name)) { tk_json_free(name); break; }
        }
        free(keys);
        if (!tk_json_object_set_z(pobj, "name", pkgs[i].name) ||
            !tk_json_object_set_z(pobj, "version", pkgs[i].version) ||
            !tk_json_object_set_z(pobj, "path", pkgs[i].path) ||
            !tk_json_object_set_z(pobj, "content_sha256", pkgs[i].content) ||
            !tk_json_object_set(pobj, "depends", depends) ||
            !tk_json_array_push(packages_out, pobj)) {
            tk_json_free(pobj);
            tk_buf_free(&id);
            goto cleanup;
        }
        tk_buf_free(&id);
    }
    for (size_t e = 0; e < deps_edges.len; ++e) {
        int from = pj_pkg_index(pkgs, pkg_count, deps_edges.items[e].from);
        int to = pj_pkg_index(pkgs, pkg_count, deps_edges.items[e].to);
        if (from < 0 || to < 0) continue;
        TkBuf fid, tid;
        tk_buf_init(&fid); tk_buf_init(&tid);
        tk_buf_printf(&fid, "package/%s@%s#%.12s", pkgs[from].name, pkgs[from].version, pkgs[from].content);
        tk_buf_printf(&tid, "package/%s@%s#%.12s", pkgs[to].name, pkgs[to].version, pkgs[to].content);
        TkJson *edge = tk_json_new_object(3);
        if (!edge || !tk_json_object_set_z(edge, "from", fid.data) ||
            !tk_json_object_set_z(edge, "to", tid.data) ||
            !tk_json_object_set_z(edge, "kind", "depends") ||
            !tk_json_array_push(edges, edge)) {
            tk_json_free(edge);
        }
        tk_buf_free(&fid); tk_buf_free(&tid);
    }
    TkJson *targets_out = tk_json_new_array(0);
    tk_proj_target_graph(root_abs, config, packages_out, nodes, edges, &findings, targets_out);
    tk_proj_generators(root_abs, config, nodes, edges, &findings);
    TkJson *tests = tk_proj_discover_tests(config, &findings);
    char plan_digest[65] = "";
    if (tests) tk_json_digest(tests, plan_digest);
    if (nodes->as.array.len > 1) qsort(nodes->as.array.items, nodes->as.array.len, sizeof(TkJson *), pj_node_cmp);
    if (edges->as.array.len > 1) qsort(edges->as.array.items, edges->as.array.len, sizeof(TkJson *), pj_edge_cmp);
    tk_findings_sort(&findings);
    int status = tk_findings_status(&findings, TK_PASSED);
    TkJson *graph = tk_json_new_object(2);
    TkJson *settings_out = tk_json_new_object(2);
    if (!graph || !settings_out || !tests) goto cleanup;
    tk_json_object_set(graph, "nodes", nodes);
    nodes = NULL;
    tk_json_object_set(graph, "edges", edges);
    edges = NULL;
    const char *sname = tk_json_get_str(settings, "name", "");
    const char *sversion = tk_json_get_str(settings, "version", "0.0.0");
    tk_json_object_set_z(settings_out, "name", sname);
    tk_json_object_set_z(settings_out, "version", sversion);
    tk_json_object_set(settings_out, "required_tests",
                       tk_json_deep_copy(tk_json_get(settings, "required_tests")));
    tk_json_object_set_z(report, "status", tk_status_name(status));
    tk_json_object_set(report, "findings", tk_findings_to_json(&findings));
    tk_json_object_set(report, "graph", graph);
    graph = NULL;
    tk_json_object_set(report, "packages", packages_out);
    packages_out = NULL;
    tk_json_object_set(report, "order", order);
    order = NULL;
    tk_json_object_set(report, "tests", tests);
    tests = NULL;
    tk_json_object_set_z(report, "test_plan_sha256", plan_digest);
    tk_json_object_set(report, "settings", settings_out);
    settings_out = NULL;
    tk_json_object_set(report, "targets", targets_out);
    targets_out = NULL;
cleanup:
    if (decl_names) { for (size_t i = 0; i < decl_count; ++i) free(decl_names[i]); free(decl_names); }
    if (decl_paths) { for (size_t i = 0; i < decl_count; ++i) free(decl_paths[i]); free(decl_paths); }
    for (size_t i = 0; i < pkg_count; ++i) pj_pkg_free(&pkgs[i]);
    free(pkgs);
    pj_edges_free(&deps_edges);
    tk_json_free(nodes);
    tk_json_free(edges);
    tk_json_free(packages_out);
    tk_json_free(order);
    tk_json_free(tests);
    tk_json_free(graph);
    tk_json_free(settings_out);
    tk_json_free(targets_out);
    tk_json_free(settings);
    tk_findings_free(&findings);
    return report;
}
