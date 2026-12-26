#include "proj_internal.h"

static char *pj_norm_path(const char *base, const char *rel) { char *clean = tk_proj_clean_relative(rel); if (!clean) return NULL; char *joined = tk_path_join(base, clean); free(clean); return joined; }

static int pj_gen_visit(const char **outputs, char **froms, size_t count, int v, int *state, int *trail, int depth, int *cycle, TkFindings *findings) {
    state[v] = 1; trail[depth - 1] = v;
    if (froms[v]) {
        int to = -1; for (size_t i = 0; i < count; ++i) if (!strcmp(outputs[i], froms[v])) to = (int)i;
        if (to >= 0) {
            if (state[to] == 1) {
                int pos = 0; while (pos < depth && trail[pos] != to) ++pos;
                TkBuf detail; tk_buf_init(&detail); tk_buf_puts(&detail, "generation cycle: ");
                for (int i = pos; i < depth; ++i) { if (i > pos) tk_buf_puts(&detail, " -> "); tk_buf_printf(&detail, "generator/%s", outputs[trail[i]]); }
                tk_buf_printf(&detail, " -> generator/%s", outputs[to]);
                tk_findings_add(findings, TK_VIOLATED, "TK.GEN.CYCLE", outputs[v], -1, NULL, detail.data);
                tk_buf_free(&detail); *cycle = 1;
            } else if (state[to] == 0) pj_gen_visit(outputs, froms, count, to, state, trail, depth + 1, cycle, findings);
        }
    }
    state[v] = 2; return 1;
}

void tk_proj_generators(const char *root_abs, const TkJson *config, TkJson *nodes, TkJson *edges, TkFindings *findings) {
    const TkJson *generators = tk_json_get(config, "generators");
size_t gen_count = 0, gen_cap = 0;
char **gen_outputs = NULL;
char **gen_from = NULL;
if (generators && generators->kind == TK_JSON_ARRAY) {
    for (size_t i = 0; i < generators->as.array.len; ++i) {
        const TkJson *g = generators->as.array.items[i];
        if (!g || g->kind != TK_JSON_OBJECT) {
            tk_proj_finding(findings, TK_VIOLATED, "TK.GEN.INVALID", "truekeel.json",
                            "generator is not an object");
            continue;
        }
        const char *kind = tk_json_get_str(g, "kind", "");
        char *output = tk_proj_clean_relative(tk_json_get_str(g, "output", ""));
        if (!output) {
            tk_proj_finding(findings, TK_VIOLATED, "TK.GEN.INVALID", "truekeel.json",
                            "generator output is not a clean relative path");
            continue;
        }
        int duplicate = 0;
        for (size_t j = 0; j < gen_count; ++j) if (!strcmp(gen_outputs[j], output)) duplicate = 1;
        if (duplicate) {
            TkBuf detail;
            tk_buf_init(&detail);
            tk_buf_printf(&detail, "generator output %s is produced more than once", output);
            tk_proj_finding(findings, TK_VIOLATED, "TK.GEN.DUPLICATE", output, detail.data);
            tk_buf_free(&detail);
        }
        if (gen_count == gen_cap) {
            size_t next = gen_cap ? gen_cap * 2 : 8;
            char **no = (char **)tk_realloc(gen_outputs, next * sizeof(char *));
            char **nf = (char **)tk_realloc(gen_from, next * sizeof(char *));
            if (!no || !nf) { free(output); break; }
            gen_outputs = no; gen_from = nf; gen_cap = next;
        }
        char *from = NULL;
        if (!strcmp(kind, "copy")) {
            from = tk_proj_clean_relative(tk_json_get_str(g, "from", ""));
            if (!from) {
                tk_proj_finding(findings, TK_VIOLATED, "TK.GEN.INVALID", "truekeel.json",
                                "generator source is not a clean relative path");
            }
        }
        gen_outputs[gen_count] = output;
        gen_from[gen_count] = from;
        ++gen_count;
        TkBuf id;
        tk_buf_init(&id);
        tk_buf_printf(&id, "generator/%s", output);
        TkJson *node = tk_json_new_object(5);
        TkBuf gname;
        tk_buf_init(&gname);
        tk_buf_printf(&gname, "%s:%s", kind, output);
        if (!node || !tk_json_object_set_z(node, "id", id.data) ||
            !tk_json_object_set_z(node, "kind", "generator") ||
            !tk_json_object_set_z(node, "path", output) ||
            !tk_json_object_set_z(node, "name", gname.data) ||
            !tk_json_object_set_z(node, "version", "1") ||
            !tk_json_array_push(nodes, node)) tk_json_free(node);
        tk_buf_free(&id);
        tk_buf_free(&gname);
    }
}
for (size_t i = 0; i < gen_count; ++i) {
    if (!gen_from[i]) continue;
    int from = -1;
    for (size_t j = 0; j < gen_count; ++j) if (!strcmp(gen_outputs[j], gen_from[i])) from = (int)j;
    if (from >= 0) {
        TkBuf fid, tid;
        tk_buf_init(&fid); tk_buf_init(&tid);
        tk_buf_printf(&fid, "generator/%s", gen_from[i]);
        tk_buf_printf(&tid, "generator/%s", gen_outputs[i]);
        TkJson *edge = tk_json_new_object(3);
        if (!edge || !tk_json_object_set_z(edge, "from", fid.data) ||
            !tk_json_object_set_z(edge, "to", tid.data) ||
            !tk_json_object_set_z(edge, "kind", "generator-input") ||
            !tk_json_array_push(edges, edge)) tk_json_free(edge);
        tk_buf_free(&fid); tk_buf_free(&tid);
    } else {
        char *source = pj_norm_path(root_abs, gen_from[i]);
        if (!source || !tk_path_is_file(source)) {
            TkBuf detail;
            tk_buf_init(&detail);
            tk_buf_printf(&detail, "generator source is missing: %s", gen_from[i]);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.GEN.MISSING", gen_from[i], detail.data);
            tk_buf_free(&detail);
        }
        free(source);
    }
}
int *gen_state = (int *)tk_calloc(gen_count ? gen_count : 1, sizeof(int));
int *gen_trail = (int *)tk_calloc(gen_count + 1, sizeof(int));
if (gen_state && gen_trail) {
    int gen_cycle = 0;
    for (size_t i = 0; i < gen_count; ++i) {
        if (!gen_state[i]) pj_gen_visit((const char **)gen_outputs, gen_from, gen_count, (int)i,
                                        gen_state, gen_trail, 1, &gen_cycle, findings);
    }
}
free(gen_state);
free(gen_trail);
for (size_t i = 0; i < gen_count; ++i) { free(gen_outputs[i]); free(gen_from[i]); }
free(gen_outputs);
free(gen_from);
}
