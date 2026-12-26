#include "safe_walk_internal.h"

static void safe_add_param_vars(SafeCtx *ctx, SafeState *state, const SafeFunc *fn) {
    const SafeTokens *t = ctx->tokens;
    size_t start = fn->lparen + 1, end = fn->rparen;
    if (start >= end) return;
    size_t part = start;
    int par = 0, sq = 0;
    for (size_t i = start; i <= end; ++i) {
        int at_end = i == end;
        const char *s = at_end ? "," : t->items[i].text;
        int p = !at_end && t->items[i].kind == SAFE_ST_PUNCT;
        if (p && !strcmp(s, "(")) ++par; else if (p && !strcmp(s, ")")) --par;
        else if (p && !strcmp(s, "[")) ++sq; else if (p && !strcmp(s, "]")) --sq;
        if ((at_end || (p && !strcmp(s, ","))) && !par && !sq) {
            if (i > part) {
                size_t name_i = SIZE_MAX; char typebuf[200] = "";
                if (ctx->lang == 0) {
                    for (size_t k = i; k > part; --k)
                        if (t->items[k - 1].kind == SAFE_ST_IDENT && safe_is_type_start(t->items[k - 1].text) == 0) {
                            name_i = k - 1; break;
                        }
                    if (name_i != SIZE_MAX && name_i > part) {
                        TkBuf tb; tk_buf_init(&tb);
                        for (size_t k = part; k < name_i; ++k) {
                            if (tb.len) tk_buf_putc(&tb, ' ');
                            tk_buf_puts(&tb, t->items[k].text);
                        }
                        snprintf(typebuf, sizeof(typebuf), "%s", tb.data ? tb.data : "");
                        tk_buf_free(&tb);
                    }
                } else {
                    for (size_t k = part; k < i; ++k) if (!strcmp(t->items[k].text, ":")) { name_i = part; break; }
                    if (name_i != SIZE_MAX) {
                        TkBuf tb; tk_buf_init(&tb);
                        for (size_t k = part + 2; k < i; ++k) {
                            if (tb.len) tk_buf_putc(&tb, ' ');
                            tk_buf_puts(&tb, t->items[k].text);
                        }
                        snprintf(typebuf, sizeof(typebuf), "%s", tb.data ? tb.data : "");
                        tk_buf_free(&tb);
                    }
                }
                if (name_i != SIZE_MAX) {
                    const char *pn = t->items[name_i].text;
                    if (strcmp(pn, "void") && strcmp(pn, "_")) {
                        char canon[64] = ""; int is_ptr = 0, width = 0, is_unsigned = 0;
                        int ok = safe_type_from_text(typebuf, ctx->lang, canon, sizeof(canon), &is_ptr, &width, &is_unsigned);
                        int has_star = strchr(typebuf, '*') != NULL;
                        SafeVal pv = safe_val_unknown();
                        if ((ok && is_ptr) || has_star) {
                            pv.kind = SAFE_V_PTR; pv.ptr_state = SAFE_P_UNKNOWN; pv.maybe_null = 1; pv.res_id = -1;
                            pv.param_origin = 1;
                            const char *tb = typebuf; while (*tb == ' ' || *tb == '\t') ++tb;
                            if (!strncmp(tb, "const ", 6)) tb += 6; while (*tb == ' ' || *tb == '\t') ++tb;
                            if (!strncmp(tb, "volatile ", 9)) tb += 9; while (*tb == ' ' || *tb == '\t') ++tb;
                            size_t bplen = 0; while (tb[bplen] && tb[bplen] != '*' && bplen + 1 < sizeof(pv.ptr_type)) ++bplen;
                            while (bplen > 0 && tb[bplen - 1] == ' ') --bplen;
                            memcpy(pv.ptr_type, tb, bplen); pv.ptr_type[bplen] = 0;
                            pv.stack_name = tk_strdup(pn);
                            int stars = 0;
                            for (const char *q = typebuf; *q; ++q) if (*q == '*') ++stars;
                            int elem = (stars > 1) ? 8 : (ok && width > 0 ? width / 8 : 0);
                            SafeStructDef *sdef = stars <= 1 ? safe_struct_find(ctx, pv.ptr_type) : NULL;
                            if (sdef) elem = sdef->size > 0 ? (int)sdef->size : 1;
                            if (elem <= 0) elem = 1;
                            pv.ptr_elem_bytes = elem; pv.ptr_elem_align = elem; pv.ptr_base_align = elem;
                        }
                        else if (ok) { pv = safe_val_int(0, 0, width, is_unsigned, 0); }
                        if (!safe_state_add_var(state, pn, typebuf, pv))
                            safe_gap_local(ctx, "TK.ANALYSIS.REPORT", t->items[name_i].line, "cannot record parameter");
                    }
                }
            }
            part = i + 1;
        }
    }
}

static void safe_init_summary_params(SafeCtx *ctx, SafeState *state, const SafeFunc *fn) {
    ctx->summary_params = tk_json_new_array(0);
    ctx->summary_exits = tk_json_new_array(0);
    size_t np = state->var_count;
    for (size_t i = 0; i < np; ++i) {
        SafeVar *v = &state->vars[i];
        if (v->val.kind != SAFE_V_PTR || v->val.ptr_state != SAFE_P_UNKNOWN) continue;
        char canon[80] = ""; int is_ptr = 0, width = 0, is_unsigned = 0;
        int have_type = safe_type_from_text(v->type_name, ctx->lang, canon, sizeof(canon),
                                             &is_ptr, &width, &is_unsigned);
        const char *base = (have_type && canon[0]) ? canon : "int32";
        int elem_bytes = width > 0 ? width / 8 : 4;
        if (elem_bytes <= 0) elem_bytes = 4;
        SafeRes r; memset(&r, 0, sizeof(r));
        r.alive = 1; r.refcount = 1; r.type_name = (char *)base;
        r.elem_bytes = elem_bytes; r.elem_align = elem_bytes; r.source_file = (char *)ctx->file;
        r.line = fn->line; r.owner_var = v->name; r.param_index = (int)i; r.raw_bytes = 1;
        SafeStructDef *def = safe_struct_find(ctx, base);
        const char *ptype = base;
        if (def) {
            r.capacity = def->size;
            r.elem_bytes = def->size > 0 ? (int)def->size : 1;
            r.elem_align = (int)(def->align > 0 ? def->align : 1);
            ptype = def->name;
        } else {
            /* A bounded synthetic extent large enough for scalar dereferences;
               callers are still checked separately before a summary is consumed. */
            r.capacity = (long long)elem_bytes * 4;
        }
        int id = 0;
        if (!safe_add_resource(state, &r, &id)) {
            safe_gap(ctx, "TK.ANALYSIS.REPORT", fn->line, "cannot record pointer parameter resource");
            continue;
        }
        v->val.kind = SAFE_V_PTR; v->val.ptr_state = SAFE_P_RESOURCE; v->val.res_id = id;
        v->val.maybe_null = 0; v->val.nonzero = 1;
        v->val.ptr_elem_bytes = r.elem_bytes; v->val.ptr_elem_align = r.elem_bytes;
        v->val.ptr_base_align = r.elem_align;
        snprintf(v->val.ptr_type, sizeof(v->val.ptr_type), "%s", ptype);
        TkJson *p = tk_json_new_object(7);
        tk_json_object_set_z(p, "name", v->name);
        tk_json_object_set_int(p, "index", (long long)i);
        tk_json_object_set_z(p, "type", base);
        tk_json_object_set_int(p, "res_id", id);
        tk_json_object_set_int(p, "elem_bytes", r.elem_bytes);
        tk_json_object_set_bool(p, "aggregate", def != NULL);
        tk_json_array_push(ctx->summary_params, p);
    }
}

static int safe_has_converged_summary(const TkJson *summaries, const char *name) {
    if (!summaries || summaries->kind != TK_JSON_ARRAY) return 0;
    for (size_t i = 0; i < summaries->as.array.len; ++i) {
        const TkJson *s = summaries->as.array.items[i];
        if (!strcmp(tk_json_get_str(s, "symbol", ""), name) &&
            tk_json_get_bool(s, "ready", 0) && tk_json_get_bool(s, "converged", 0)) return 1;
    }
    return 0;
}

/* Export the abstract fields of a freshly allocated resource so that a caller
   can materialise the same generation graph with its ownership links. */
static TkJson *safe_export_resource(SafeCtx *ctx, SafeState *state, int id,
                                    const char *type_hint, int depth) {
    if (!state || depth > 4) return NULL;
    int ri = safe_res_find(state, id);
    if (ri < 0) return NULL;
    const SafeRes *r = &state->resources[ri];
    const char *type = type_hint && *type_hint ? type_hint : (r->type_name ? r->type_name : "void");
    SafeStructDef *def = safe_struct_find(ctx, type);
    int elem = r->elem_bytes > 0 ? r->elem_bytes : 1;
    if (def && def->size > 0) elem = (int)def->size;
    else {
        char canon[80] = ""; int ip = 0, width = 0, uns = 0;
        if (safe_type_from_text(type, ctx->lang, canon, sizeof(canon), &ip, &width, &uns) &&
            !ip && width > 0) elem = width / 8;
    }
    if (elem <= 0) elem = 1;
    TkJson *d = tk_json_new_object(8);
    tk_json_object_set_z(d, "type", type);
    tk_json_object_set_bool(d, "zeroed", r->zeroed);
    tk_json_object_set_int(d, "capacity", r->capacity);
    tk_json_object_set_int(d, "elem_bytes", elem);
    if (!def) return d;
    tk_json_object_set_int(d, "struct_size", def->size);
    TkJson *fields = tk_json_new_array(0);
    char prefix[40];
    snprintf(prefix, sizeof(prefix), "@r%d.", id);
    size_t plen = strlen(prefix);
    for (size_t fi = 0; fi < def->field_count; ++fi) {
        const SafeStructField *f = &def->fields[fi];
        TkJson *fd = tk_json_new_object(10);
        tk_json_object_set_z(fd, "name", f->name);
        tk_json_object_set_z(fd, "ctype", f->type);
        char key[192];
        snprintf(key, sizeof(key), "%s%s", prefix, f->name);
        int vi = safe_var_find(state, key);
        const SafeVal *v = vi >= 0 ? &state->vars[vi].val : NULL;
        if (v && v->kind == SAFE_V_INT) {
            tk_json_object_set_z(fd, "kind", "int");
            tk_json_object_set_bool(fd, "range_known", v->range_known);
            tk_json_object_set_int(fd, "lo", v->lo);
            tk_json_object_set_int(fd, "hi", v->hi);
            tk_json_object_set_int(fd, "width", v->width > 0 ? v->width : f->width);
            tk_json_object_set_bool(fd, "unsigned", v->is_unsigned);
        } else if (v && v->kind == SAFE_V_PTR && v->ptr_state == SAFE_P_NULL) {
            tk_json_object_set_z(fd, "kind", "null");
        } else if (v && v->kind == SAFE_V_PTR && v->ptr_state == SAFE_P_RESOURCE) {
            TkJson *child = safe_export_resource(ctx, state, v->res_id,
                                                 v->ptr_type[0] ? v->ptr_type : NULL, depth + 1);
            if (child) {
                tk_json_object_set_z(fd, "kind", "resource");
                tk_json_object_set(fd, "child", child);
                tk_json_object_set_bool(fd, "maybe_null", v->maybe_null);
                tk_json_object_set_int(fd, "elem_bytes", v->ptr_elem_bytes > 0 ? v->ptr_elem_bytes : 1);
            } else tk_json_object_set_z(fd, "kind", "unknown");
        } else if (v && v->kind == SAFE_V_PTR && v->ptr_state == SAFE_P_UNINIT) {
            tk_json_object_set_z(fd, "kind", "uninit");
        } else if (v && v->kind == SAFE_V_UNINIT) {
            tk_json_object_set_z(fd, "kind", "uninit");
        } else if (v) {
            tk_json_object_set_z(fd, "kind", "unknown");
        } else if (f->is_ptr) {
            tk_json_object_set_z(fd, "kind", r->zeroed ? "null" : (r->param_index >= 0 ? "unknown" : "uninit"));
        } else if (r->zeroed) {
            tk_json_object_set_z(fd, "kind", "int");
            tk_json_object_set_bool(fd, "range_known", 1);
            tk_json_object_set_int(fd, "lo", 0);
            tk_json_object_set_int(fd, "hi", 0);
            tk_json_object_set_int(fd, "width", f->width);
            tk_json_object_set_bool(fd, "unsigned", f->is_unsigned);
        } else if (r->param_index >= 0) {
            tk_json_object_set_z(fd, "kind", "int");
            tk_json_object_set_bool(fd, "range_known", 0);
            tk_json_object_set_int(fd, "lo", 0);
            tk_json_object_set_int(fd, "hi", 0);
            tk_json_object_set_int(fd, "width", f->width);
            tk_json_object_set_bool(fd, "unsigned", f->is_unsigned);
        } else tk_json_object_set_z(fd, "kind", "uninit");
        tk_json_array_push(fields, fd);
    }
    (void)plen;
    tk_json_object_set(d, "fields", fields);
    return d;
}

void safe_summary_exit(SafeCtx *ctx, SafeState *state, const SafeVal *rv, long line) {
    if (!ctx->summary_mode || !ctx->summary_exits) return;
    if (state->summary_bottom) return;
    TkJson *ex = tk_json_new_object(12);
    tk_json_object_set_int(ex, "line", line);
    const char *rk = "unknown";
    long long rlo = 0, rhi = 0, alias = -1;
    TkJson *return_resource = NULL;
    int rw = 32, ru = 0, rr = 0;
    if (rv && rv->kind == SAFE_V_INT) {
        if (rv->range_known && rv->lo == 0 && rv->hi == 0 && ctx->return_is_pointer) {
            /* C null pointer constant converted to the pointer return type. */
            rk = "null";
        } else {
            rk = "int"; rlo = rv->lo; rhi = rv->hi; rw = rv->width; ru = rv->is_unsigned;
            rr = rv->range_known ? 1 : 0;
        }
    } else if (rv && rv->kind == SAFE_V_PTR && rv->ptr_state == SAFE_P_RESOURCE) {
        for (size_t i = 0; ctx->summary_params && i < ctx->summary_params->as.array.len; ++i) {
            const TkJson *p = ctx->summary_params->as.array.items[i];
            int vi = safe_var_find(state, tk_json_get_str(p, "name", ""));
            if (vi >= 0 && state->vars[vi].val.kind == SAFE_V_PTR &&
                state->vars[vi].val.ptr_state == SAFE_P_RESOURCE &&
                state->vars[vi].val.res_id == rv->res_id)
                alias = tk_json_get_int(p, "index", -1);
        }
        if (alias >= 0) rk = "alias";
        else {
            return_resource = safe_export_resource(ctx, state, rv->res_id,
                                                   rv->ptr_type[0] ? rv->ptr_type : NULL, 0);
            if (return_resource) rk = "new_resource";
        }
    } else if (rv && rv->kind == SAFE_V_PTR && rv->ptr_state == SAFE_P_NULL) {
        rk = "null";
    }
    tk_json_object_set_z(ex, "return_kind", rk);
    tk_json_object_set_int(ex, "return_alias_index", alias);
    tk_json_object_set_int(ex, "return_range_known", rr);
    tk_json_object_set_int(ex, "return_lo", rlo);
    tk_json_object_set_int(ex, "return_hi", rhi);
    tk_json_object_set_int(ex, "return_width", rw);
    tk_json_object_set_bool(ex, "return_unsigned", ru);
    if (return_resource) tk_json_object_set(ex, "return_resource", return_resource);
    if (ctx->pointer_preconditions && ctx->pointer_preconditions->kind == TK_JSON_ARRAY &&
        ctx->pointer_preconditions->as.array.len > 0)
        tk_json_object_set(ex, "pointer_preconditions", tk_json_deep_copy(ctx->pointer_preconditions));
    TkJson *params = tk_json_new_array(0);
    for (size_t i = 0; ctx->summary_params && i < ctx->summary_params->as.array.len; ++i) {
        const TkJson *p = ctx->summary_params->as.array.items[i];
        const char *name = tk_json_get_str(p, "name", "");
        int rid = (int)tk_json_get_int(p, "res_id", -1);
        int ri = safe_res_find(state, rid);
        const SafeRes *pr = ri >= 0 ? &state->resources[ri] : NULL;
        int alive = pr ? pr->alive : 0;
        int escaped = pr ? pr->escaped : 1;
        int may_read = pr ? pr->may_read : 1;
        int may_write = pr ? pr->may_write : 1;
        int may_release = pr ? pr->may_release : 1;
        int may_retain = pr ? pr->may_retain : 1;
        int has_read = pr ? pr->has_read : 0;
        int has_write = pr ? pr->has_write : 0;
        TkJson *rp = tk_json_new_object(19);
        tk_json_object_set_z(rp, "name", name);
        tk_json_object_set_int(rp, "index", tk_json_get_int(p, "index", -1));
        tk_json_object_set_bool(rp, "alive", alive);
        tk_json_object_set_bool(rp, "released", alive ? 0 : 1);
        tk_json_object_set_bool(rp, "escaped", escaped);
        tk_json_object_set_bool(rp, "may_read", may_read);
        tk_json_object_set_bool(rp, "may_write", may_write);
        tk_json_object_set_bool(rp, "may_release", may_release);
        tk_json_object_set_bool(rp, "may_retain", may_retain);
        tk_json_object_set_bool(rp, "has_read", has_read);
        tk_json_object_set_int(rp, "read_lo", pr ? pr->read_lo : 0);
        tk_json_object_set_int(rp, "read_hi", pr ? pr->read_hi : 0);
        tk_json_object_set_bool(rp, "has_write", has_write);
        tk_json_object_set_int(rp, "write_lo", pr ? pr->write_lo : 0);
        tk_json_object_set_int(rp, "write_hi", pr ? pr->write_hi : 0);
        tk_json_array_push(params, rp);
    }
    tk_json_object_set(ex, "pointer_params", params);
    tk_json_array_push(ctx->summary_exits, ex);
}

static int safe_analyze_core(const char *root, const char *target, const SafeTokens *tokens,
                             const SafeFunc *fn, const SafeEffectTable *effects,
                             const TkJson *providers, const TkJson *summaries,
                             const TkJson *fn_summaries, long long budget,
                             int summary_mode, TkFindings *findings, TkJson **summary_out,
                             TkJson **exits_out) {
    SafeCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.root = root; ctx.target = target; ctx.file = fn->file; ctx.function = fn->name;
    ctx.lang = fn->lang; ctx.tokens = tokens; ctx.effects = effects; ctx.findings = findings;
    for (int i = 0; i < 4; ++i) ctx.prop_status[i] = TK_PASSED;
    ctx.budget = budget > 0 ? budget : 200000;
    ctx.phase_conditions = tk_json_new_array(0);
    ctx.exit_effects = tk_json_new_array(0);
    ctx.unknowns = tk_json_new_array(0);
    ctx.providers = providers;
    ctx.call_edges = tk_json_new_array(0);
    ctx.summary_mode = summary_mode;
    ctx.summaries = summaries;
    ctx.fn_summaries = fn_summaries;
    ctx.return_is_pointer = 0;
    {
        size_t name_i = SIZE_MAX;
        for (size_t k = fn->lparen; k > 0; --k)
            if (tokens->items[k - 1].kind == SAFE_ST_IDENT && !strcmp(tokens->items[k - 1].text, fn->name)) {
                name_i = k - 1; break;
            }
        if (name_i != SIZE_MAX) {
            size_t rs = name_i;
            while (rs > 0 && strcmp(tokens->items[rs - 1].text, ";") &&
                   strcmp(tokens->items[rs - 1].text, "}") && strcmp(tokens->items[rs - 1].text, "{")) --rs;
            for (size_t k = rs; k < name_i; ++k)
                if (strchr(tokens->items[k].text, '*')) ctx.return_is_pointer = 1;
        }
    }
    SafeState state; memset(&state, 0, sizeof(state));
    safe_add_param_vars(&ctx, &state, fn);
    int owned_params = summary_mode || safe_has_converged_summary(summaries, fn->name);
    if (owned_params) safe_init_summary_params(&ctx, &state, fn);
    int flow = 0;
    size_t start = fn->body_start + 1, end = fn->body_end;
    safe_walk_block(&ctx, &state, start, end, &flow);
    if (flow == 0) {
        safe_finish_path(&ctx, &state, fn->line);
        if (summary_mode) { SafeVal rv = safe_val_unknown(); safe_summary_exit(&ctx, &state, &rv, fn->line); }
    }
    int any_violated = 0, any_incomplete = 0;
    for (int i = 0; i < 4; ++i) {
        if (ctx.prop_status[i] == TK_VIOLATED) any_violated = 1;
        if (ctx.prop_status[i] == TK_INCOMPLETE) any_incomplete = 1;
    }
    int status = any_incomplete ? TK_INCOMPLETE : any_violated ? TK_VIOLATED : TK_PASSED;
    TkJson *summary = tk_json_new_object(16);
    tk_json_object_set_z(summary, "version", "safety-local-fn/1");
    tk_json_object_set_z(summary, "target", target ? target : "");
    tk_json_object_set_z(summary, "language", fn->lang ? "Zig" : "C");
    tk_json_object_set_z(summary, "function", fn->name);
    tk_json_object_set_z(summary, "file", fn->file);
    tk_json_object_set_int(summary, "line", fn->line);
    tk_json_object_set_z(summary, "status", tk_status_name(status));
    TkJson *preconditions = tk_json_new_array(4);
    tk_json_array_push(preconditions, tk_json_new_string_z(owned_params
        ? "pointer parameters are modelled as owned resource generations under the recursive summary premise"
        : "parameters have declared target types; pointer parameters start unconstrained"));
    tk_json_array_push(preconditions, tk_json_new_string_z("calls without a verified local effect contract remain unresolved gaps"));
    TkJson *ppre = ctx.pointer_preconditions ? ctx.pointer_preconditions : tk_json_new_array(0);
    if (ppre->as.array.len > 0)
        tk_json_array_push(preconditions, tk_json_new_string_z(
            "pointer parameter reads/writes are verified per call site: the actual must be non-null with an initialized readable extent (for reads) and a writable extent (for writes) covering every recorded byte range"));
    tk_json_object_set(summary, "preconditions", preconditions);
    tk_json_object_set(summary, "pointer_preconditions", ppre);
    tk_json_object_set(summary, "return_conditions", ctx.phase_conditions ? ctx.phase_conditions : tk_json_new_array(0));
    tk_json_object_set(summary, "exit_effects", ctx.exit_effects ? ctx.exit_effects : tk_json_new_array(0));
    tk_json_object_set(summary, "unknown_reasons", ctx.unknowns ? ctx.unknowns : tk_json_new_array(0));
    tk_json_object_set(summary, "call_edges", ctx.call_edges ? ctx.call_edges : tk_json_new_array(0));
    TkJson *props = tk_json_new_object(4);
    tk_json_object_set_z(props, "memory", tk_status_name(ctx.prop_status[0]));
    tk_json_object_set_z(props, "type", tk_status_name(ctx.prop_status[1]));
    tk_json_object_set_z(props, "numeric", tk_status_name(ctx.prop_status[2]));
    tk_json_object_set_z(props, "lifetime", tk_status_name(ctx.prop_status[3]));
    tk_json_object_set(summary, "properties", props);
    TkJson *cost = tk_json_new_object(5);
    tk_json_object_set_int(cost, "steps", ctx.steps);
    tk_json_object_set_int(cost, "states", ctx.states_explored > 0 ? ctx.states_explored : 1);
    tk_json_object_set_int(cost, "approximations", ctx.approximations);
    tk_json_object_set_int(cost, "budget", ctx.budget);
    long long peak = (long long)(state.var_count * sizeof(SafeVar) + state.res_count * sizeof(SafeRes) +
                                 state.borrow_count * sizeof(SafeBorrow));
    tk_json_object_set_int(cost, "peak_bytes", peak);
    tk_json_object_set(summary, "cost", cost);
    TkJson *assumptions = tk_json_new_array(1);
    tk_json_array_push(assumptions, tk_json_new_string_z("bounded local abstract interpretation; no runtime execution or global whole-program proof"));
    tk_json_object_set(summary, "assumptions", assumptions);
    *summary_out = summary;
    if (exits_out) *exits_out = ctx.summary_exits;
    else if (ctx.summary_exits) tk_json_free(ctx.summary_exits);
    if (ctx.summary_params) tk_json_free(ctx.summary_params);
    safe_struct_free(&ctx);
    safe_state_free(&state);
    (void)root;
    return status;
}

int safe_analyze_function(const char *root, const char *target, const SafeTokens *tokens,
                          const SafeFunc *fn, const SafeEffectTable *effects,
                          const TkJson *providers, const TkJson *summaries,
                          const TkJson *fn_summaries, long long budget,
                          TkFindings *findings, TkJson **summary_out) {
    return safe_analyze_core(root, target, tokens, fn, effects, providers, summaries, fn_summaries, budget,
                             0, findings, summary_out, NULL);
}

int safe_summary_analyze(const char *root, const char *target, const SafeTokens *tokens,
                         const SafeFunc *fn, const SafeEffectTable *effects,
                         const TkJson *providers, const TkJson *summaries,
                         const TkJson *previous, long long budget, TkJson **exits_out) {
    TkFindings tmp;
    tk_findings_init(&tmp);
    TkJson *summary = NULL;
    int st = safe_analyze_core(root, target, tokens, fn, effects, providers, summaries, previous, budget,
                               1, &tmp, &summary, exits_out);
    tk_findings_free(&tmp);
    tk_json_free(summary);
    return st;
}
