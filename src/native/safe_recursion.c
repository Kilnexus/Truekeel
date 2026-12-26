#include "safe_internal.h"
#include "cli_util.h"

static int rec_load(const TkJson *source_list, const TkJson *info, SafeTokens *toks, SafeFunc **fs_out,
                    size_t *fc_out, SafeFunc *target_out) {
    const char *abs = tk_json_get_str(info, "abs", "");
    TkBuf content; char err[512] = "";
    const TkJson *src = source_list->as.array.items[tk_json_get_int(info,"source_index",0)];
    if (!safe_source_content(abs,tk_json_get_str(src,"expanded",NULL),&content,err,sizeof(err))) return 0;
    int ok = safe_tokenize(content.data ? content.data : "", content.len, toks);
    tk_buf_free(&content);
    if (!ok) return 0;
    toks->layouts = tk_json_get(src,"layouts");
    SafeFunc *fs = NULL; size_t fc = 0;
    safe_extract_functions(toks, (int)tk_json_get_int(info, "lang", 0), &fs, &fc);
    const char *name = tk_json_get_str(info, "symbol", "");
    for (size_t i = 0; i < fc; ++i) {
        if (strcmp(fs[i].name, name)) continue;
        *fs_out = fs; *fc_out = fc; *target_out = fs[i];
        return 1;
    }
    safe_functions_free(fs, fc); safe_tokens_free(toks);
    return 0;
}

static int rec_unique_symbol(const TkJson *fns, const char *name) {
    int found = -1, count = 0;
    for (size_t i = 0; i < fns->as.array.len; ++i)
        if (!strcmp(tk_json_get_str(fns->as.array.items[i], "symbol", ""), name)) {
            found = (int)i; ++count;
        }
    return count == 1 ? found : -1;
}

static TkJson *rec_aggregate(const TkJson *exits, const TkJson *old,
                             const TkJson *info, int round, const char *analysis_status) {
    (void)old;
    TkJson *s = tk_json_new_object(16);
    tk_json_object_set_z(s, "symbol", tk_json_get_str(info, "symbol", ""));
    tk_json_object_set_z(s, "target", tk_json_get_str(info, "target", ""));
    tk_json_object_set_z(s, "language", tk_json_get_int(info, "lang", 0) ? "Zig" : "C");
    tk_json_object_set_z(s, "file", tk_json_get_str(info, "file", ""));
    tk_json_object_set_int(s, "line", tk_json_get_int(info, "line", -1));
    tk_json_object_set_int(s, "round", round);
    tk_json_object_set_bool(s, "ready", 0);
    tk_json_object_set_bool(s, "converged", 0);
    tk_json_object_set_z(s, "analysis_status", analysis_status ? analysis_status : "INCOMPLETE");
    TkJson *pps = tk_json_new_array(0);
    size_t ne = exits && exits->kind == TK_JSON_ARRAY ? exits->as.array.len : 0;
    const TkJson *first_pp = NULL;
    for (size_t e = 0; e < ne && !first_pp; ++e)
        first_pp = tk_json_get(exits->as.array.items[e], "pointer_params");
    if (first_pp && first_pp->kind == TK_JSON_ARRAY) {
        for (size_t p = 0; p < first_pp->as.array.len; ++p) {
            const TkJson *base = first_pp->as.array.items[p];
            long long idx = tk_json_get_int(base, "index", -1);
            int may_rel = 0, all_rel = 1, may_esc = 0;
            for (size_t e = 0; e < ne; ++e) {
                const TkJson *eps = tk_json_get(exits->as.array.items[e], "pointer_params");
                for (size_t k = 0; eps && eps->kind == TK_JSON_ARRAY && k < eps->as.array.len; ++k) {
                    const TkJson *ep = eps->as.array.items[k];
                    if (tk_json_get_int(ep, "index", -1) != idx) continue;
                    int rel = tk_json_get_bool(ep, "released", 0);
                    if (rel) may_rel = 1; else all_rel = 0;
                    if (tk_json_get_bool(ep, "escaped", 0)) may_esc = 1;
                }
            }
            TkJson *p = tk_json_new_object(5);
            tk_json_object_set_z(p, "name", tk_json_get_str(base, "name", ""));
            tk_json_object_set_int(p, "index", idx);
            tk_json_object_set_bool(p, "may_release", may_rel);
            tk_json_object_set_bool(p, "must_release", ne > 0 && all_rel);
            tk_json_object_set_bool(p, "may_escape", may_esc);
            tk_json_array_push(pps, p);
        }
    }
    tk_json_object_set(s, "pointer_params", pps);
    int all_alias = ne > 0, all_int = ne > 0, all_rr = ne > 0, first = 1;
    long long alias = -1, lo = 0, hi = 0, width = 32;
    int uns = 0;
    for (size_t e = 0; e < ne; ++e) {
        const TkJson *ex = exits->as.array.items[e];
        const char *rk = tk_json_get_str(ex, "return_kind", "unknown");
        if (strcmp(rk, "alias")) all_alias = 0;
        if (strcmp(rk, "int")) all_int = 0;
        if (all_alias) {
            long long a = tk_json_get_int(ex, "return_alias_index", -1);
            if (first) alias = a; else if (a != alias) all_alias = 0;
        }
        if (all_int) {
            int rr = tk_json_get_bool(ex, "return_range_known", 0);
            long long l = tk_json_get_int(ex, "return_lo", 0), h = tk_json_get_int(ex, "return_hi", 0);
            if (!rr) all_rr = 0;
            if (first) { lo = l; hi = h; width = tk_json_get_int(ex, "return_width", 32); uns = tk_json_get_bool(ex, "return_unsigned", 0); }
            else { if (l < lo) lo = l; if (h > hi) hi = h; }
        }
        first = 0;
    }
    if (all_alias && alias >= 0) {
        tk_json_object_set_z(s, "return_kind", "alias");
        tk_json_object_set_int(s, "return_alias_index", alias);
    } else if (all_int) {
        tk_json_object_set_z(s, "return_kind", "int");
        tk_json_object_set_bool(s, "return_range_known", all_rr);
        tk_json_object_set_int(s, "return_lo", lo); tk_json_object_set_int(s, "return_hi", hi);
        tk_json_object_set_int(s, "return_width", width); tk_json_object_set_bool(s, "return_unsigned", uns);
    } else {
        tk_json_object_set_z(s, "return_kind", "unknown");
    }
    tk_json_object_set_bool(s, "ready", ne > 0 ? 1 : 0);
    return s;
}

static int rec_summary_equal(const TkJson *a, const TkJson *b) {
    if (tk_json_get_bool(a, "ready", 0) != tk_json_get_bool(b, "ready", 0)) return 0;
    if (strcmp(tk_json_get_str(a, "analysis_status", ""), tk_json_get_str(b, "analysis_status", ""))) return 0;
    const char *ra = tk_json_get_str(a, "return_kind", "unknown");
    const char *rb = tk_json_get_str(b, "return_kind", "unknown");
    if (strcmp(ra, rb)) return 0;
    if (!strcmp(ra, "alias") && tk_json_get_int(a, "return_alias_index", -1) != tk_json_get_int(b, "return_alias_index", -1)) return 0;
    if (!strcmp(ra, "int")) {
        if (tk_json_get_bool(a, "return_range_known", 0) != tk_json_get_bool(b, "return_range_known", 0)) return 0;
        if (tk_json_get_int(a, "return_lo", 0) != tk_json_get_int(b, "return_lo", 0)) return 0;
        if (tk_json_get_int(a, "return_hi", 0) != tk_json_get_int(b, "return_hi", 0)) return 0;
    }
    const TkJson *pa = tk_json_get(a, "pointer_params"), *pb = tk_json_get(b, "pointer_params");
    size_t na = pa && pa->kind == TK_JSON_ARRAY ? pa->as.array.len : 0;
    size_t nb = pb && pb->kind == TK_JSON_ARRAY ? pb->as.array.len : 0;
    if (na != nb) return 0;
    for (size_t i = 0; i < na; ++i) {
        const TkJson *x = pa->as.array.items[i], *y = pb->as.array.items[i];
        if (tk_json_get_int(x, "index", -1) != tk_json_get_int(y, "index", -1)) return 0;
        if (tk_json_get_bool(x, "may_release", 0) != tk_json_get_bool(y, "may_release", 0)) return 0;
        if (tk_json_get_bool(x, "must_release", 0) != tk_json_get_bool(y, "must_release", 0)) return 0;
        if (tk_json_get_bool(x, "may_escape", 0) != tk_json_get_bool(y, "may_escape", 0)) return 0;
    }
    return 1;
}

int safe_solve_recursion(const char *root, const TkJson *source_list, const TkJson *providers,
                         const SafeEffectTable *effects, long long budget, int max_rounds,
                         TkFindings *findings, TkJson **summaries_out, TkJson **report_out) {
    (void)providers;
    if (max_rounds <= 0) max_rounds = 8;
    TkJson *all_fns = tk_json_new_array(0);
    for (size_t si = 0; source_list && source_list->kind == TK_JSON_ARRAY && si < source_list->as.array.len; ++si) {
        const TkJson *src = source_list->as.array.items[si];
        const char *abs = tk_json_get_str(src, "abs", "");
        TkBuf content; char err[512] = "";
        if (!safe_source_content(abs,tk_json_get_str(src,"expanded",NULL),&content,err,sizeof(err))) continue;
        SafeTokens toks;
        if (!safe_tokenize(content.data ? content.data : "", content.len, &toks)) { tk_buf_free(&content); continue; }
        tk_buf_free(&content);
        SafeFunc *fs = NULL; size_t fc = 0;
        safe_extract_functions(&toks, (int)tk_json_get_int(src, "lang", 0), &fs, &fc);
        for (size_t fi = 0; fi < fc; ++fi) {
            TkJson *info = tk_json_new_object(8);
            tk_json_object_set_z(info, "symbol", fs[fi].name);
            tk_json_object_set_z(info, "target", tk_json_get_str(src, "target", ""));
            tk_json_object_set_z(info, "file", tk_json_get_str(src, "rel", ""));
            tk_json_object_set_z(info, "abs", abs);
            tk_json_object_set_int(info, "source_index", (long long)si);
            tk_json_object_set_int(info, "lang", tk_json_get_int(src, "lang", 0));
            tk_json_object_set_int(info, "line", fs[fi].line);
            tk_json_array_push(all_fns, info);
        }
        safe_functions_free(fs, fc); safe_tokens_free(&toks);
    }
    size_t n = all_fns->as.array.len;
    unsigned char *reach = n ? (unsigned char *)tk_calloc(n * n, 1) : NULL;
    if (n && !reach) { tk_json_free(all_fns); return 0; }
    for (size_t i = 0; i < n; ++i) {
        const TkJson *info = all_fns->as.array.items[i];
        SafeTokens toks; SafeFunc *fs = NULL, f; size_t fc = 0;
        if (!rec_load(source_list,info, &toks, &fs, &fc, &f)) continue;
        const SafeTokens *t = &toks;
        for (size_t k = f.body_start + 1; k + 1 < f.body_end; ++k) {
            if (t->items[k].kind != SAFE_ST_IDENT || strcmp(t->items[k + 1].text, "(")) continue;
            int j = rec_unique_symbol(all_fns, t->items[k].text);
            if (j >= 0) reach[i * n + (size_t)j] = 1;
        }
        safe_functions_free(fs, fc); safe_tokens_free(&toks);
    }
    for (size_t k = 0; k < n; ++k)
        for (size_t i = 0; i < n; ++i)
            if (reach[i * n + k])
                for (size_t j = 0; j < n; ++j)
                    if (reach[k * n + j]) reach[i * n + j] = 1;
    TkJson *result_summaries = tk_json_new_array(0);
    TkJson *components = tk_json_new_array(0);
    unsigned char *assigned = n ? (unsigned char *)tk_calloc(n, 1) : NULL;
    int comp_id = 0, unresolved = 0;
    for (size_t i = 0; i < n; ++i) {
        if (assigned && assigned[i]) continue;
        size_t *group = n ? (size_t *)tk_calloc(n, sizeof(size_t)) : NULL;
        size_t gn = 0;
        if (!group) break;
        for (size_t j = 0; j < n; ++j) {
            int mutual = (i == j) || (reach[i * n + j] && reach[j * n + i]);
            if (mutual) { group[gn++] = j; assigned[j] = 1; }
        }
        int self = reach[i * n + i] ? 1 : 0;
        if (gn <= 1 && !self) { free(group); continue; }
        TkJson *summaries = tk_json_new_array(0);
        for (size_t g = 0; g < gn; ++g) {
            TkJson *z = tk_json_new_object(8);
            const TkJson *info = all_fns->as.array.items[group[g]];
            tk_json_object_set_z(z, "symbol", tk_json_get_str(info, "symbol", ""));
            tk_json_object_set_z(z, "target", tk_json_get_str(info, "target", ""));
            tk_json_object_set_z(z, "file", tk_json_get_str(info, "file", ""));
            tk_json_object_set_int(z, "lang", tk_json_get_int(info, "lang", 0));
            tk_json_object_set_bool(z, "ready", 0);
            tk_json_object_set_bool(z, "converged", 0);
            tk_json_object_set_z(z, "return_kind", "unknown");
            tk_json_object_set(z, "pointer_params", tk_json_new_array(0));
            tk_json_array_push(summaries, z);
        }
        int rounds = 0, converged = 0;
        for (int round = 1; round <= max_rounds; ++round) {
            rounds = round;
            TkJson *next = tk_json_new_array(0);
            for (size_t g = 0; g < gn; ++g) {
                const TkJson *info = all_fns->as.array.items[group[g]];
                SafeTokens toks; SafeFunc *fs = NULL, f; size_t fc = 0;
                if (!rec_load(source_list,info, &toks, &fs, &fc, &f)) {
                    tk_json_array_push(next, rec_aggregate(NULL, NULL, info, round, "UNRESOLVED_LOAD"));
                    continue;
                }
                TkJson *exits = NULL;
                int st = safe_summary_analyze(root, tk_json_get_str(info, "target", ""), &toks, &f,
                                               effects, providers, summaries, NULL, budget, &exits);
                TkJson *agg = rec_aggregate(exits, NULL, info, round, tk_status_name(st));
                tk_json_free(exits);
                safe_functions_free(fs, fc); safe_tokens_free(&toks);
                tk_json_array_push(next, agg);
            }
            int same = 1, all_ready = 1, all_pass = 1;
            for (size_t g = 0; g < gn; ++g) {
                const TkJson *a = summaries->as.array.items[g], *b = next->as.array.items[g];
                if (!rec_summary_equal(a, b)) same = 0;
                if (!tk_json_get_bool(b, "ready", 0)) all_ready = 0;
                if (strcmp(tk_json_get_str(b, "analysis_status", ""), "PASSED")) all_pass = 0;
            }
            tk_json_free(summaries);
            summaries = next;
            if (same && all_ready && all_pass) { converged = 1; break; }
        }
        TkJson *fnames = tk_json_new_array(0);
        TkJson *reports = tk_json_new_array(0);
        int tuple_arity = 0;
        for (size_t g = 0; g < gn; ++g) {
            TkJson *s = tk_json_deep_copy(summaries->as.array.items[g]);
            tk_json_object_set_bool(s, "converged", converged ? 1 : 0);
            tk_json_object_set_int(s, "rounds", rounds);
            tk_json_object_set_int(s, "max_rounds", max_rounds);
            if (!converged) tk_json_object_set_z(s, "unresolved_reason", "bounded fixed-point did not converge within rounds");
            const TkJson *pp = tk_json_get(s, "pointer_params");
            if (pp && pp->kind == TK_JSON_ARRAY && (int)pp->as.array.len > tuple_arity) tuple_arity = (int)pp->as.array.len;
            tk_json_array_push(fnames, tk_json_new_string_z(tk_json_get_str(s, "symbol", "")));
            if (converged) tk_json_array_push(result_summaries, tk_json_deep_copy(s));
            tk_json_array_push(reports, s);
        }
        TkJson *comp = tk_json_new_object(8);
        tk_json_object_set_int(comp, "id", comp_id++);
        tk_json_object_set(comp, "functions", fnames);
        tk_json_object_set_int(comp, "rounds", rounds);
        tk_json_object_set_int(comp, "max_rounds", max_rounds);
        tk_json_object_set_int(comp, "tuple_arity", tuple_arity);
        tk_json_object_set_bool(comp, "converged", converged ? 1 : 0);
        tk_json_object_set_z(comp, "status", converged ? "CONVERGED" : "UNRESOLVED_BUDGET");
        tk_json_object_set(comp, "summaries", reports);
        tk_json_array_push(components, comp);
        if (!converged) {
            ++unresolved;
            for (size_t g = 0; g < gn; ++g) {
                const TkJson *info = all_fns->as.array.items[group[g]];
                tk_findings_addf(findings, TK_INCOMPLETE, "TK.ANALYSIS.RECURSION_BUDGET",
                                 tk_json_get_str(info, "file", ""), tk_json_get_int(info, "line", -1),
                                 tk_json_get_str(info, "symbol", ""),
                                 "recursive SCC did not converge within %d fixed-point round(s); arrays/tuples are unresolved", max_rounds);
            }
        }
        tk_json_free(summaries);
        free(group);
    }
    if (assigned) free(assigned);
    if (reach) free(reach);
    TkJson *report = tk_json_new_object(6);
    tk_json_object_set_z(report, "mode", "bounded-scc-fixed-point");
    tk_json_object_set_int(report, "max_rounds", max_rounds);
    tk_json_object_set_int(report, "scc_count", comp_id);
    tk_json_object_set_int(report, "unresolved_count", unresolved);
    tk_json_object_set_z(report, "status", unresolved ? "INCOMPLETE" : "CONVERGED");
    tk_json_object_set(report, "components", components);
    tk_json_free(all_fns);
    *summaries_out = result_summaries;
    *report_out = report;
    return 1;
}
