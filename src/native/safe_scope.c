#include "safe_internal.h"
#include "cli_util.h"
#include <time.h>

static void safe_sources_free(SafeSources *s) {
    for (size_t i = 0; i < s->len; ++i) {
        free(s->items[i].target); free(s->items[i].abs); free(s->items[i].rel);
        free(s->items[i].expanded); tk_json_free(s->items[i].layouts);
    }
    free(s->items); memset(s, 0, sizeof(*s));
}

static int safe_source_exists(const SafeSources *s, const char *target, const char *abs) {
    for (size_t i = 0; i < s->len; ++i)
        if (!strcmp(s->items[i].target, target) && !strcmp(s->items[i].abs, abs)) return 1;
    return 0;
}

int safe_source_add(const char *root, const char *target, const char *path,
                           int lang, SafeSources *out, TkFindings *findings, int must_exist) {
    if (!path || !*path) return 1;
    char *abs = NULL;
    if (!tk_path_is_clean_relative(path)) {
        abs = tk_strdup(path);
    } else {
        abs = tk_path_join(root, path);
    }
    if (!abs) return 0;
    if (safe_source_exists(out, target, abs)) { free(abs); return 1; }
    if (!strcmp(target, "safety-config")) {
        for (size_t i = 0; i < out->len; ++i)
            if (!strcmp(out->items[i].abs, abs)) { free(abs); return 1; }
    }
    if (!tk_path_is_file(abs)) {
        if (must_exist) {
            TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "missing target source: %s", path);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.SOURCE", target, d.data);
            tk_buf_free(&d);
        }
        free(abs); return 1;
    }
    char *rel = tk_relative_label(root, abs, 1);
    SafeSource *next = (SafeSource *)tk_realloc(out->items, (out->len + 1) * sizeof(SafeSource));
    if (!next) { free(abs); free(rel); return 0; }
    out->items = next;
    SafeSource *s = &out->items[out->len++];
    memset(s,0,sizeof(*s));
    s->target = tk_strdup(target); s->abs = abs; s->rel = rel ? rel : tk_strdup(path); s->lang = lang;
    return 1;
}

static int safe_sha_config_hex(const char *root, char *out, size_t cap) {
    (void)root;
    snprintf(out, cap, "target-graph-auto");
    return 1;
}

int safe_run_analysis(const char *root, TkFindings *findings, TkJson *checked,
                      TkJson **functions_out, TkJson **scope_out, TkJson **summary_out,
                      TkJson **contracts_out) {
    *functions_out = tk_json_new_array(0);
    *scope_out = tk_json_new_object(8);
    *summary_out = tk_json_new_object(6);
    *contracts_out = tk_json_new_array(0);
    clock_t started = clock();
    char *cfg_path = tk_path_join(root, "truekeel.json");
    char err[512] = "";
    TkJson *config = cfg_path ? tk_proj_read_json(cfg_path, err, sizeof(err)) : NULL;
    int automatic = cfg_path && !tk_path_exists(cfg_path) && tk_path_local_file(root,"build.zig");
    free(cfg_path);
    if (automatic) config = tk_json_new_object(0);
    if (!config) {
        TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "cannot read truekeel.json: %s", err);
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.SCOPE", "truekeel.json", d.data);
        tk_buf_free(&d);
        if (!*functions_out) *functions_out = tk_json_new_array(0);
        return 1;
    }
    SafeEffectTable effects;
    safe_load_contracts(root, config, &effects, findings);
    const TkJson *ver = tk_json_get(config, "verification");
    const TkJson *safety = ver ? tk_json_get(ver, "safety") : NULL;
    long long budget = 200000;
    int rec_rounds = 8;
    if (safety && safety->kind == TK_JSON_OBJECT) {
        long long b = tk_json_get_int(safety, "budget", 0);
        if (b > 0) budget = b;
        long long rr = tk_json_get_int(safety, "recursion_rounds", 0);
        if (rr > 0) rec_rounds = rr > 32 ? 32 : (int)rr;
    }
    const TkJson *contracts = ver ? tk_json_get(ver, "contracts") : NULL;
    for (size_t i = 0; contracts && contracts->kind == TK_JSON_ARRAY && i < contracts->as.array.len; ++i)
        if (contracts->as.array.items[i]->kind == TK_JSON_STRING)
            tk_json_array_push(*contracts_out, tk_json_new_string_z(contracts->as.array.items[i]->as.string.data));
    SafeSources sources; memset(&sources, 0, sizeof(sources));
    TkJson *required = tk_json_new_array(0);
    TkJson *excluded = tk_json_new_array(0);
    TkJson *missing = tk_json_new_array(0);
    TkJson *entrypoints = tk_json_new_array(0);
    const TkJson *targets = tk_json_get(config, "targets");
    size_t target_count = 0, auto_source_count = 0;
    for (size_t ti = 0; targets && targets->kind == TK_JSON_OBJECT && ti < targets->as.object.len; ++ti) {
        const char *tname = targets->as.object.members[ti].key;
        const TkJson *target = targets->as.object.members[ti].value;
        if (!target || target->kind != TK_JSON_OBJECT) continue;
        ++target_count;
        const char *cc = tk_json_get_str(target, "compile_commands", NULL);
        if (cc && *cc) safe_load_compile_sources(root, tname, cc, &sources, findings);
        const char *zig = tk_json_get_str(target, "zig", NULL);
        if (zig && *zig) safe_add_zig_source(root, tname, zig, &sources, findings);
        const TkJson *mods = tk_json_get(target, "modules");
        for (size_t mi = 0; mods && mods->kind == TK_JSON_OBJECT && mi < mods->as.object.len; ++mi) {
            const TkJson *mv = mods->as.object.members[mi].value;
            if (mv && mv->kind == TK_JSON_STRING) safe_add_zig_source(root, tname, mv->as.string.data, &sources, findings);
        }
        if ((!cc || !*cc) && (!zig || !*zig) && !mods) {
            TkJson *ex = tk_json_new_object(3);
            tk_json_object_set_z(ex, "target", tname);
            tk_json_object_set_z(ex, "reason", "no C/Zig source/module in target");
            tk_json_array_push(excluded, ex);
        }
    }
    if (automatic) target_count = safe_zig_build(root,&sources,findings,*scope_out);
    if (automatic && target_count) safe_frontend_collect(root,&sources,findings,*scope_out);
    if (automatic) for (size_t i = 0; i < sources.len; ++i)
        if (!sources.items[i].expanded) sources.items[i].unavailable = 1;
    auto_source_count = sources.len;
    // Project-provided safety lists can only add required inputs, never remove target-graph inputs.
    const TkJson *cfg_sources = safety ? tk_json_get(safety, "sources") : NULL;
    for (size_t i = 0; cfg_sources && cfg_sources->kind == TK_JSON_ARRAY && i < cfg_sources->as.array.len; ++i) {
        if (cfg_sources->as.array.items[i]->kind != TK_JSON_STRING) continue;
        const char *p = cfg_sources->as.array.items[i]->as.string.data;
        int lang = strlen(p) >= 4 && !strcmp(p + strlen(p) - 4, ".zig") ? 1 : 0;
        safe_source_add(root, "safety-config", p, lang, &sources, findings, 1);
    }
    const TkJson *cfg_eps = safety ? tk_json_get(safety, "entrypoints") : NULL;
    for (size_t i = 0; cfg_eps && cfg_eps->kind == TK_JSON_ARRAY && i < cfg_eps->as.array.len; ++i)
        if (cfg_eps->as.array.items[i]->kind == TK_JSON_STRING)
            tk_json_array_push(entrypoints, tk_json_new_string_z(cfg_eps->as.array.items[i]->as.string.data));
    TkJson *providers = tk_json_new_array(0);
    for (size_t si = 0; si < sources.len; ++si) {
        SafeSource *src = &sources.items[si];
        if (src->unavailable) continue;
        TkBuf content; char read_err[512] = "";
        if (!safe_source_content(src->abs,src->expanded,&content,read_err,sizeof(read_err))) continue;
        SafeTokens toks;
        if (safe_tokenize(content.data ? content.data : "", content.len, &toks)) {
            SafeFunc *funcs = NULL; size_t func_count = 0;
            safe_extract_functions(&toks, src->lang, &funcs, &func_count);
            for (size_t fi = 0; fi < func_count; ++fi) {
                TkJson *pv = tk_json_new_object(5);
                tk_json_object_set_z(pv, "symbol", funcs[fi].name);
                tk_json_object_set_z(pv, "target", src->target);
                tk_json_object_set_z(pv, "language", src->lang ? "Zig" : "C");
                tk_json_object_set_z(pv, "file", src->rel);
                tk_json_object_set_int(pv, "line", funcs[fi].line);
                safe_provider_visibility(pv, targets, src, &toks, &funcs[fi]);
                tk_json_array_push(providers, pv);
            }
            safe_functions_free(funcs, func_count);
            safe_tokens_free(&toks);
        }
        tk_buf_free(&content);
    }
    long long total_steps = 0, total_states = 0, total_approx = 0, total_peak = 0;
    size_t passed = 0, violated = 0, incomplete = 0, function_count = 0;
    TkJson *source_list = tk_json_new_array(0);
    for (size_t si = 0; si < sources.len; ++si) {
        if (sources.items[si].unavailable) {
            tk_json_array_push(missing,tk_json_new_string_z(sources.items[si].rel));
            continue;
        }
        TkJson *si_obj = tk_json_new_object(4);
        tk_json_object_set_z(si_obj, "abs", sources.items[si].abs);
        tk_json_object_set_z(si_obj, "rel", sources.items[si].rel);
        tk_json_object_set_z(si_obj, "target", sources.items[si].target);
        tk_json_object_set_int(si_obj, "lang", sources.items[si].lang);
        if (sources.items[si].expanded) {
            tk_json_object_set_z(si_obj,"expanded",sources.items[si].expanded);
            if (sources.items[si].layouts) tk_json_object_set(si_obj,"layouts",tk_json_deep_copy(sources.items[si].layouts));
        }
        tk_json_array_push(source_list, si_obj);
    }
    TkJson *rec_summaries = NULL, *rec_report = NULL;
    (void)safe_solve_recursion(root, source_list, providers, &effects, budget, rec_rounds,
                               findings, &rec_summaries, &rec_report);
    TkJson *fn_summaries = safe_build_fn_summaries(root, source_list, providers, &effects, rec_summaries, budget);
    tk_json_free(source_list);
    char snapshot[65];
    if (automatic) {
        if (!tk_json_digest(*scope_out,snapshot)) {
            tk_proj_finding(findings,TK_INCOMPLETE,"TK.EVIDENCE","build.zig","cannot hash frontend inventory");
            snprintf(snapshot,sizeof(snapshot),"unavailable");
        }
        safe_frontend_evidence(*scope_out,snapshot,checked);
    } else safe_sha_config_hex(root,snapshot,sizeof(snapshot));
    for (size_t si = 0; si < sources.len; ++si) {
        SafeSource *src = &sources.items[si];
        if (src->unavailable) continue;
        TkBuf content; char read_err[512] = "";
        if (!safe_source_content(src->abs,src->expanded,&content,read_err,sizeof(read_err))) {
            TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "cannot read required source %s: %s", src->rel, read_err);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.SOURCE", src->rel, d.data); tk_buf_free(&d);
            tk_json_array_push(missing, tk_json_new_string_z(src->rel));
            continue;
        }
        TkBuf pp; tk_buf_init(&pp);
        if (src->expanded) { pp = content; tk_buf_init(&content); }
        else safe_preprocess(root, src->rel, content.data ? content.data : "", content.len, &pp);
        SafeTokens toks;
        if (!safe_tokenize(pp.data ? pp.data : "", pp.len, &toks)) {
            tk_buf_free(&pp);
            tk_buf_free(&content);
            TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "cannot tokenize required source %s", src->rel);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.PARSE", src->rel, d.data);
            tk_buf_free(&d);
            tk_json_array_push(missing, tk_json_new_string_z(src->rel));
            continue;
        }
        tk_buf_free(&pp);
        tk_buf_free(&content);
        toks.layouts = src->layouts;
        toks.rel = tk_strdup(src->rel);
        SafeFunc *funcs = NULL; size_t func_count = 0;
        safe_extract_functions(&toks, src->lang, &funcs, &func_count);
        if (!func_count) {
            TkJson *ex = tk_json_new_object(3);
            tk_json_object_set_z(ex, "target", src->target);
            tk_json_object_set_z(ex, "file", src->rel);
            tk_json_object_set_z(ex, "reason", "no functions; declarations/constants skipped");
            tk_json_array_push(excluded, ex);
        }
        for (size_t fi = 0; fi < func_count; ++fi) {
            funcs[fi].file = tk_strdup(src->rel);
            TkJson *req = tk_json_new_object(4);
            tk_json_object_set_z(req, "target", src->target);
            tk_json_object_set_z(req, "language", src->lang ? "Zig" : "C");
            tk_json_object_set_z(req, "function", funcs[fi].name);
            tk_json_object_set_z(req, "file", src->rel);
            tk_json_object_set_int(req, "line", funcs[fi].line);
            tk_json_array_push(required, req);
            TkJson *summary = NULL;
            int fstatus = safe_analyze_function(root, src->target, &toks, &funcs[fi], &effects,
                                                providers, rec_summaries, fn_summaries, budget, findings, &summary);
            ++function_count;
            if (fstatus == TK_PASSED) ++passed;
            else if (fstatus == TK_VIOLATED) ++violated;
            else ++incomplete;
            if (summary) {
                tk_json_array_push(*functions_out, summary);
                const TkJson *cost = tk_json_get(summary, "cost");
                total_steps += tk_json_get_int(cost, "steps", 0);
                total_states += tk_json_get_int(cost, "states", 0);
                total_approx += tk_json_get_int(cost, "approximations", 0);
                total_peak += tk_json_get_int(cost, "peak_bytes", 0);
                const TkJson *props = tk_json_get(summary, "properties");
                const char *pnames[4] = {"memory", "type", "numeric", "lifetime"};
                const char *rules[4] = {"TK.SAFETY.MEMORY", "TK.SAFETY.TYPE", "TK.SAFETY.NUMERIC", "TK.SAFETY.LIFETIME"};
                for (int p = 0; p < 4; ++p) {
                    const char *ps = tk_json_get_str(props, pnames[p], "INCOMPLETE");
                    TkJson *item = tk_json_new_object(13);
                    TkBuf obj; tk_buf_init(&obj);
                    tk_buf_printf(&obj, "%s::%s::%s:%ld::%s::%s", src->target, src->lang ? "Zig" : "C",
                                  src->rel, funcs[fi].line, funcs[fi].name, pnames[p]);
                    tk_json_object_set_z(item, "object", obj.data ? obj.data : "");
                    tk_json_object_set_z(item, "rule", rules[p]);
                    tk_json_object_set_int(item, "version", 1);
                    tk_json_object_set_z(item, "phase", "check");
                    tk_json_object_set_z(item, "target", src->target);
                    tk_json_object_set_z(item, "config", automatic ? "build.zig-static-frontend" : "automatic-target-graph+budget");
                    tk_json_object_set_z(item, "snapshot", snapshot);
                    tk_json_object_set_z(item, "producer", "truekeel-native/" TK_NATIVE_VERSION);
                    tk_json_object_set_z(item, "language", src->lang ? "Zig" : "C");
                    tk_json_object_set_z(item, "function", funcs[fi].name);
                    tk_json_object_set_z(item, "file", src->rel);
                    tk_json_object_set_int(item, "line", funcs[fi].line);
                    tk_json_object_set_z(item, "property", pnames[p]);
                    tk_json_object_set_z(item, "status", ps);
                    tk_json_array_push(checked, item);
                    tk_buf_free(&obj);
                }
            } else {
                ++incomplete;
                TkBuf d; tk_buf_init(&d);
                tk_buf_printf(&d, "function %s has no summary", funcs[fi].name);
                tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.REPORT", src->rel, d.data);
                tk_buf_free(&d);
            }
        }
        safe_functions_free(funcs, func_count);
        safe_tokens_free(&toks);
    }
    for (size_t i = 0; i < entrypoints->as.array.len; ++i) {
        const char *name = entrypoints->as.array.items[i]->as.string.data;
        int found = 0;
        for (size_t f = 0; f < (*functions_out)->as.array.len; ++f)
            if (!strcmp(tk_json_get_str((*functions_out)->as.array.items[f], "function", ""), name)) found = 1;
        if (!found) {
            TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "entrypoint %s not in required target set", name);
            tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.SCOPE", "truekeel.json", d.data);
            tk_buf_free(&d);
            tk_json_array_push(missing, tk_json_new_string_z(name));
        }
    }
    if (function_count == 0) {
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.SCOPE", root,
                        "target/source enumeration found zero functions; zero checked is never a pass");
    }
    tk_json_object_set_z(*scope_out, "mode", automatic ? "build.zig-static-frontend" : "automatic-target-graph");
    tk_json_object_set_bool(*scope_out, "trusted_auto_derivation", !automatic);
    tk_json_object_set_bool(*scope_out, "safety_config_cannot_remove_required", 1);
    tk_json_object_set_int(*scope_out, "target_count", (long long)target_count);
    tk_json_object_set_int(*scope_out, "auto_source_count", (long long)auto_source_count);
    tk_json_object_set_int(*scope_out, "source_count", (long long)sources.len);
    tk_json_object_set_int(*scope_out, "required_count", (long long)function_count);
    tk_json_object_set_int(*scope_out, "checked_function_count", (long long)function_count);
    tk_json_object_set(*scope_out, "required", required);
    tk_json_object_set(*scope_out, "excluded", excluded);
    tk_json_object_set(*scope_out, "missing", missing);
    tk_json_object_set(*scope_out, "configured_entrypoints", entrypoints);
    tk_json_object_set_z(*scope_out, "budget", "bounded-local");
    tk_json_free(*summary_out);
    *summary_out = tk_json_new_object(10);
    tk_json_object_set_int(*summary_out, "functions", (long long)function_count);
    tk_json_object_set_int(*summary_out, "passed_functions", (long long)passed);
    tk_json_object_set_int(*summary_out, "violated_functions", (long long)violated);
    tk_json_object_set_int(*summary_out, "incomplete_functions", (long long)incomplete);
    TkJson *cost = tk_json_new_object(6);
    tk_json_object_set_int(cost, "steps", total_steps);
    tk_json_object_set_int(cost, "states", total_states > 0 ? total_states : (long long)function_count);
    tk_json_object_set_int(cost, "approximations", total_approx);
    tk_json_object_set_int(cost, "peak_bytes", total_peak);
    tk_json_object_set_int(cost, "elapsed_ms", (long long)((clock() - started) * 1000.0 / CLOCKS_PER_SEC));
    tk_json_object_set_int(cost, "budget", budget);
    tk_json_object_set(*summary_out, "cost", cost);
    tk_json_object_set_int(*summary_out, "contract_effect_count", (long long)effects.len);
    tk_json_object_set_z(*summary_out, "scope_rule", automatic ? "read-only static frontend subset; full build graph unverified" : "target graph derived; sources additive; verify_contracts ignored");
    tk_json_object_set(*summary_out, "function_summaries", tk_json_deep_copy(fn_summaries));
    safe_scope_finish(*summary_out, *functions_out, providers, rec_report);
    if (rec_summaries) tk_json_free(rec_summaries);
    tk_json_free(fn_summaries);
    tk_json_free(providers);
    safe_sources_free(&sources);
    safe_effect_table_free(&effects);
    tk_json_free(config);
    return 1;
}
