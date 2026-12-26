#include "safe_expr_internal.h"

void safe_eval_retain_ext(SafeCtx *ctx, SafeState *state, const SafeEffect *e,
                          const SafeVal *args, size_t argc, long line, SafeVal *result) {
    if (e->arg < 0 || (size_t)e->arg >= argc) {
        safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "retain effect argument is missing");
        *result = safe_val_unknown(); return;
    }
    SafeVal av = args[e->arg];
    if (av.kind == SAFE_V_PTR && av.ptr_state == SAFE_P_RESOURCE) {
        int ri = safe_res_find(state, av.res_id);
        if (ri < 0) safe_gap(ctx, "TK.LIFETIME.UNKNOWN_RETAIN", line, "retain of unknown resource");
        else if (!state->resources[ri].alive)
            safe_violation(ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line, "retain of released resource");
        else { state->resources[ri].refcount++; state->resources[ri].may_retain = 1; }
    } else if (av.kind == SAFE_V_PTR && av.ptr_state == SAFE_P_NULL) {
        safe_gap(ctx, "TK.LIFETIME.UNKNOWN_RETAIN", line, "retain of null is unproven");
    } else {
        safe_gap(ctx, "TK.LIFETIME.UNKNOWN_RETAIN", line, "retain bad");
    }
    *result = safe_val_int(0, 0, 32, 0, 1);
}

static int se_printf(SafeCtx *ctx, const char *fmt, const SafeVal *args, size_t argc, long line, SafeVal *result) {
    size_t n = strlen(fmt);
    if (n < 2 || fmt[0] != '"' || fmt[n - 1] != '"') {
        safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "printf no fmt"); return 0;
    }
    size_t ai = 1; int ok = 1;
    for (size_t i = 1; i + 1 < n; ++i) {
        if (fmt[i] != '%') continue;
        ++i; if (i + 1 >= n || fmt[i] == '%') { if (i + 1 >= n) { ok = 0; break; } continue; }
        while (i + 1 < n && (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' || fmt[i] == '#' || fmt[i] == '0')) ++i;
        if (i + 1 < n && fmt[i] == '*') {
        if (ai >= argc || args[ai].kind != SAFE_V_INT) { safe_gap(ctx, "TK.TYPE.FORMAT_ARGUMENT", line, "fmt w"); ok = 0; break; }
            ++ai; ++i;
        } else while (i + 1 < n && isdigit((unsigned char)fmt[i])) ++i;
        if (i + 1 < n && fmt[i] == '.') {
            ++i;
            if (i + 1 < n && fmt[i] == '*') {
        if (ai >= argc || args[ai].kind != SAFE_V_INT) { safe_gap(ctx, "TK.TYPE.FORMAT_ARGUMENT", line, "fmt p"); ok = 0; break; }
                ++ai; ++i;
            } else while (i + 1 < n && isdigit((unsigned char)fmt[i])) ++i;
        }
        while (i + 1 < n && (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 'z' || fmt[i] == 't' || fmt[i] == 'j')) ++i;
        if (i + 1 >= n) { safe_gap(ctx, "TK.TYPE.FORMAT_ARGUMENT", line, "fmtb"); ok = 0; break; }
        char cv = fmt[i];
        if (ai >= argc) {
        safe_violation(ctx, 1, "TK.TYPE.FORMAT_ARGUMENT", line, "fmt arg bad"); ok = 0; break;
        }
        SafeVal av = args[ai++];
        if (cv == 'd' || cv == 'i' || cv == 'u' || cv == 'x' || cv == 'X' || cv == 'o' || cv == 'c') {
        if (av.kind != SAFE_V_INT) { safe_gap(ctx, "TK.TYPE.FORMAT_ARGUMENT", line, "fmt i"); ok = 0; break; }
        } else if (cv == 's') {
        if (av.kind != SAFE_V_PTR || av.ptr_state != SAFE_P_LITERAL) { safe_gap(ctx, "TK.TYPE.FORMAT_ARGUMENT", line, "fmt s"); ok = 0; break; }
        } else if (cv == 'p') {
            if (av.kind != SAFE_V_PTR) { safe_gap(ctx, "TK.TYPE.FORMAT_ARGUMENT", line, "fmt p"); ok = 0; break; }
        } else {
        safe_gap(ctx, "TK.TYPE.FORMAT_ARGUMENT", line, "printf conversion unsupported"); ok = 0; break;
        }
    }
    if (!ok) return 0;
    *result = safe_val_int(0, 0, 32, 0, 0);
    return 1;
}

static const TkJson *se_unique_provider(SafeCtx *ctx, const char *name) {
    const TkJson *hit = NULL;
    size_t count = 0;
    for (size_t i = 0; ctx->providers && ctx->providers->kind == TK_JSON_ARRAY &&
                        i < ctx->providers->as.array.len; ++i) {
        const TkJson *pr = ctx->providers->as.array.items[i];
        if (strcmp(tk_json_get_str(pr, "symbol", ""), name)) continue;
        if (!safe_provider_visible(ctx, pr)) continue;
        hit = pr;
        ++count;
    }
    return count == 1 ? hit : NULL;
}

/* Classify one pointer formal's effect on one exit. Writes, escapes, releases,
   retains and missing proof are not dischargeable here. A read is accepted
   only when the summary records the exact nonnegative byte extent that the
   caller must prove readable. */
static int se_pointer_exit_ok(const TkJson *exit, long long index,
                              int *needs_read, long long *rlo, long long *rhi, int *releases) {
    *needs_read = 0; *rlo = 0; *rhi = 0; if (releases) *releases = 0;
    const TkJson *pp = tk_json_get(exit, "pointer_params");
    if (!pp || pp->kind != TK_JSON_ARRAY) return 0;
    for (size_t k = 0; k < pp->as.array.len; ++k) {
        const TkJson *q = pp->as.array.items[k];
        if (tk_json_get_int(q, "index", -1) != index) continue;
        if (tk_json_get_bool(q, "may_write", 1)) return 0;
        if (tk_json_get_bool(q, "escaped", 1)) return 0;
        if (tk_json_get_bool(q, "may_release", 0) && releases) *releases = 1;
        if (tk_json_get_bool(q, "may_retain", 1)) return 0;
        int may_read = tk_json_get_bool(q, "may_read", 1) ? 1 : 0;
        int has_read = tk_json_get_bool(q, "has_read", 0) ? 1 : 0;
        if (may_read || has_read) {
            long long lo = tk_json_get_int(q, "read_lo", LLONG_MIN);
            long long hi = tk_json_get_int(q, "read_hi", LLONG_MIN);
            if (!has_read || lo == LLONG_MIN || hi == LLONG_MIN || lo < 0 || hi <= lo) return 0;
            *needs_read = 1; *rlo = lo; *rhi = hi;
        }
        return 1;
    }
    return 0;
}

static int se_value_initialized(const SafeVal *v) {
    if (!v) return 0;
    if (v->kind == SAFE_V_UNINIT || v->kind == SAFE_V_UNKNOWN) return 0;
    if (v->kind == SAFE_V_PTR && v->ptr_state == SAFE_P_UNINIT) return 0;
    return 1;
}

/* Prove that bytes [need_lo,need_hi) of the named local object are
   initialized. Aggregate fields are backed by the same synthetic field
   variables the local model already uses for uninitialized-read checks. */
static int se_local_range_initialized(SafeCtx *ctx, SafeState *state, const char *base_name,
                                      const char *type_name, long long need_lo, long long need_hi) {
    if (!state || !base_name || !type_name || need_lo < 0 || need_hi <= need_lo) return 0;
    SafeStructDef *def = safe_struct_find(ctx, type_name);
    if (def) {
        if (def->size <= 0 || need_hi > def->size) return 0;
        for (size_t i = 0; i < def->field_count; ++i) {
            const SafeStructField *f = &def->fields[i];
            long long fs = f->offset, fe = f->offset + f->bytes;
            if (fe <= need_lo || fs >= need_hi) continue;
            if (f->is_array) {
                if (f->is_ptr) return 0;
                long long a = fs > need_lo ? fs : need_lo;
                long long b = fe < need_hi ? fe : need_hi;
                if (b <= a) continue;
                long long eb = f->elem_bytes > 0 ? f->elem_bytes : 1;
                long long e0 = (a - fs) / eb, e1 = (b - 1 - fs) / eb;
                if (e1 >= 1000000) return 0;
                for (long long k = e0; k <= e1; ++k) {
                    char ename[192];
                    snprintf(ename, sizeof(ename), "%s.%s[%lld]", base_name, f->name, k);
                    int vi = safe_var_find(state, ename);
                    if (vi < 0 || !se_value_initialized(&state->vars[vi].val)) return 0;
                }
            } else {
                char fname[192];
                snprintf(fname, sizeof(fname), "%s.%s", base_name, f->name);
                int vi = safe_var_find(state, fname);
                if (vi < 0 || !se_value_initialized(&state->vars[vi].val)) return 0;
            }
        }
        return 1;
    }
    char canon[80] = ""; int is_ptr = 0, width = 0, is_unsigned = 0;
    int ok = safe_type_from_text(type_name, ctx->lang, canon, sizeof(canon),
                                 &is_ptr, &width, &is_unsigned);
    long long size = is_ptr ? 8 : (ok && width > 0 ? width / 8 : 0);
    if (size <= 0 || need_hi > size) return 0;
    int vi = safe_var_find(state, base_name);
    if (vi < 0 || !se_value_initialized(&state->vars[vi].val)) return 0;
    return 1;
}

/* Prove at a call site that the actual pointer argument denotes a readable
   object covering [need_lo,need_hi) bytes and that its base type matches the
   formal pointee type. Unknown parameters, uninitialized variables, null, and
   unproven allocations are rejected: the caller must discharge the premise. */
static int se_actual_arg_readable(SafeCtx *ctx, SafeState *state, const TkJson *formal,
                                  const SafeVal *actual, long long need_lo, long long need_hi) {
    if (!state || need_lo < 0 || need_hi <= need_lo) return 0;
    if (actual->kind != SAFE_V_PTR) return 0;
    const char *fcanon = tk_json_get_str(formal, "canon", "");
    if (actual->ptr_state == SAFE_P_NULL) return 0;
    if (actual->ptr_state == SAFE_P_STACK) {
        if (!actual->stack_name || !*actual->stack_name) return 0;
        int vi = safe_var_find(state, actual->stack_name);
        if (vi < 0) return 0;
        const char *atype = state->vars[vi].type_name ? state->vars[vi].type_name : "";
        if (actual->view) {
            if (actual->view_offset != actual->view_base) return 0;
            int eb = actual->ptr_elem_bytes > 0 ? actual->ptr_elem_bytes : 1;
            if (actual->view_len <= 0) return 0;
            long long total = (long long)actual->view_len * eb;
            if (need_hi > total) return 0;
            if (fcanon[0] && actual->ptr_type[0] && strcmp(actual->ptr_type, fcanon)) return 0;
            long long e0 = need_lo / eb, e1 = (need_hi - 1) / eb;
            for (long long k = e0; k <= e1; ++k) {
                char ename[192];
                snprintf(ename, sizeof(ename), "%s[%lld]", actual->stack_name, k);
                int ei = safe_var_find(state, ename);
                if (ei < 0 || !se_value_initialized(&state->vars[ei].val)) return 0;
            }
            return 1;
        }
        char canon[80] = ""; int is_ptr = 0, width = 0, is_unsigned = 0;
        int ok = safe_type_from_text(atype, ctx->lang, canon, sizeof(canon),
                                     &is_ptr, &width, &is_unsigned);
        if (fcanon[0] && (!ok || strcmp(canon, fcanon))) return 0;
        return se_local_range_initialized(ctx, state, actual->stack_name, atype, need_lo, need_hi);
    }
    if (actual->ptr_state == SAFE_P_RESOURCE) {
        int ri = safe_res_find(state, actual->res_id);
        if (ri < 0) return 0;
        const SafeRes *res = &state->resources[ri];
        if (!res->alive || res->thread_pending || res->pending_transfer) return 0;
        if (res->symbolic_input) {
            if (actual->view) return 0;
            if (fcanon[0] && actual->ptr_type[0] && strcmp(actual->ptr_type, fcanon)) return 0;
            if (res->symbolic_access) return 1; /* opaque caller input; premise recorded at call site */
            return need_hi <= res->capacity;
        }
        if (!res->zeroed) return 0;
        if (actual->view) {
            if (actual->view_offset != actual->view_base) return 0;
            int eb = actual->ptr_elem_bytes > 0 ? actual->ptr_elem_bytes : 1;
            return need_hi <= (long long)actual->view_len * eb;
        }
        if (res->capacity < need_hi) return 0;
        if (fcanon[0] && actual->ptr_type[0] && strcmp(actual->ptr_type, fcanon) &&
            strcmp(actual->ptr_type, "void")) return 0;
        return 1;
    }
    return 0;
}

static int se_actual_arg_ok(const TkJson *formal, const SafeVal *actual) {
    if (tk_json_get_bool(formal, "is_pointer", 0)) {
        if (actual->kind != SAFE_V_PTR) return 0;
        switch (actual->ptr_state) {
        case SAFE_P_NULL: case SAFE_P_RESOURCE: case SAFE_P_STACK: case SAFE_P_LITERAL:
            return 1;
        default:
            return 0; /* unknown/uninitialized pointer provenance is not trusted */
        }
    }
    /* Scalar actuals must have a defined value; unknown or uninitialized
       expressions are not accepted merely because the callee ignores them. */
    return actual->kind == SAFE_V_INT;
}

static int se_scalar_summary(SafeCtx *ctx, SafeState *state, const char *name,
                             const SafeVal *args, size_t argc, long line, SafeVal *result) {
    (void)state; (void)line;
    const TkJson *list = ctx->fn_summaries;
    if (!list || list->kind != TK_JSON_ARRAY) return 0;
    const TkJson *prov = se_unique_provider(ctx, name);
    if (!prov) return 0;
    const char *pfile = tk_json_get_str(prov, "file", "");
    const char *plang = tk_json_get_str(prov, "language", "");
    long long pline = tk_json_get_int(prov, "line", -1);
    const TkJson *hit = NULL;
    size_t matches = 0;
    for (size_t i = 0; i < list->as.array.len; ++i) {
        const TkJson *s = list->as.array.items[i];
        if (strcmp(tk_json_get_str(s, "symbol", ""), name)) continue;
        if (strcmp(tk_json_get_str(s, "target", ""), tk_json_get_str(prov, "target", ""))) continue;
        if (strcmp(tk_json_get_str(s, "file", ""), pfile)) continue;
        hit = s;
        ++matches;
    }
    if (matches != 1 || !hit) return 0;
    if (strcmp(tk_json_get_str(hit, "status", ""), "PASSED")) return 0;
    if (strcmp(tk_json_get_str(hit, "file", ""), pfile)) return 0;
    if (strcmp(tk_json_get_str(hit, "language", ""), plang)) return 0;
    if (tk_json_get_int(hit, "line", -1) != pline) return 0;
    const TkJson *sig = tk_json_get(hit, "signature");
    if (!sig || sig->kind != TK_JSON_OBJECT) return 0;
    if (tk_json_get_bool(sig, "variadic", 1)) return 0;
    if (tk_json_get_bool(sig, "return_pointer", 1)) return 0;
    if (!*tk_json_get_str(sig, "return_type", "")) return 0;
    const TkJson *params = tk_json_get(sig, "params");
    if (!params || params->kind != TK_JSON_ARRAY) return 0;
    if (params->as.array.len != argc) return 0;
    const TkJson *plan = tk_json_get(hit, "field_effect");
    for (size_t i = 0; i < params->as.array.len; ++i) {
        const TkJson *formal = params->as.array.items[i];
        if (tk_json_get_int(formal, "index", -1) != (long long)i) return 0;
        /* The typed read effect validates a forwarded output parameter and
           exports its write obligation. Other unknown pointers still fail. */
        if (i == 2 && plan && !strcmp(tk_json_get_str(plan,"op",""),"read") &&
            args[i].kind == SAFE_V_PTR && args[i].param_origin) continue;
        if (!se_actual_arg_ok(formal, &args[i])) return 0;
    }
    const TkJson *exits = tk_json_get(hit, "exits");
    if (!exits || exits->kind != TK_JSON_ARRAY || exits->as.array.len == 0) return 0;
    if (plan && strcmp(tk_json_get_str(plan,"op",""),"release"))
        return safe_field_apply(ctx, state, hit, args, argc, line, result);
    long long lo = LLONG_MAX, hi = LLONG_MIN;
    int range = 1, unknown_return = 0, have_int = 0, width = 32, uns = 0;
    unsigned char any_release[16], all_release[16];
    if (params->as.array.len > sizeof(any_release)) return 0;
    memset(any_release, 0, sizeof(any_release));
    memset(all_release, 1, sizeof(all_release));
    for (size_t i = 0; i < exits->as.array.len; ++i) {
        const TkJson *e = exits->as.array.items[i];
        for (size_t f = 0; f < params->as.array.len; ++f) {
            const TkJson *formal = params->as.array.items[f];
            if (!tk_json_get_bool(formal, "is_pointer", 0)) continue;
            long long idx = tk_json_get_int(formal, "index", -1);
            int needs_read = 0, rel = 0; long long rlo = 0, rhi = 0;
            if (!se_pointer_exit_ok(e, idx, &needs_read, &rlo, &rhi, &rel)) return 0;
            if (rel) any_release[f] = 1; else all_release[f] = 0;
            if (needs_read) {
                if (idx < 0 || (size_t)idx >= argc) return 0;
                if (!se_actual_arg_readable(ctx, state, formal, &args[idx], rlo, rhi)) return 0;
                if (args[idx].kind == SAFE_V_PTR && args[idx].ptr_state == SAFE_P_RESOURCE) {
                    int ari = safe_res_find(state, args[idx].res_id);
                    if (ari >= 0 && state->resources[ari].symbolic_input &&
                        state->resources[ari].symbolic_access) {
                        const char *own = state->resources[ari].owner_var ? state->resources[ari].owner_var : "";
                        const char *dot = strchr(own, '.');
                        if (own[0] == '@' && own[1] == 'p' && dot && ctx->pointer_preconditions) {
                            TkJson *pp = tk_json_new_object(7);
                            tk_json_object_set_z(pp, "kind", "opaque_read");
                            size_t pn = (size_t)(dot - (own + 2));
                            char pbuf[96];
                            if (pn >= sizeof(pbuf)) pn = sizeof(pbuf) - 1;
                            memcpy(pbuf, own + 2, pn); pbuf[pn] = 0;
                            tk_json_object_set_z(pp, "param", pbuf);
                            tk_json_object_set_z(pp, "field", dot + 1);
                            tk_json_object_set_int(pp, "read_lo", rlo);
                            tk_json_object_set_int(pp, "read_hi", rhi);
                            tk_json_object_set_int(pp, "line", line);
                            tk_json_object_set_z(pp, "via", name);
                            tk_json_array_push(ctx->pointer_preconditions, pp);
                        }
                    }
                }
            }
        }
        const TkJson *requirements = tk_json_get(e,"pointer_preconditions");
        for (size_t j = 0; requirements && j < requirements->as.array.len; ++j) {
            const char *kind = tk_json_get_str(requirements->as.array.items[j],"kind","");
            if (!strncmp(kind,"field_buffer_",13) || !strcmp(kind,"nested_field")) return 0;
        }
        const char *rk = tk_json_get_str(e, "return_kind", "");
        if (!strcmp(rk, "unknown")) { unknown_return = 1; continue; }
        if (strcmp(rk, "int")) return 0;
        if (!tk_json_get_int(e, "return_range_known", 0)) range = 0;
        long long elo = tk_json_get_int(e, "return_lo", 0), ehi = tk_json_get_int(e, "return_hi", 0);
        if (elo < lo) lo = elo;
        if (ehi > hi) hi = ehi;
        int ew = (int)tk_json_get_int(e, "return_width", 32);
        int eu = tk_json_get_bool(e, "return_unsigned", 0) ? 1 : 0;
        if (!have_int) { width = ew; uns = eu; have_int = 1; }
        else if (ew != width || eu != uns) range = 0;
    }
    for (size_t f = 0; f < params->as.array.len; ++f) {
        if (!tk_json_get_bool(params->as.array.items[f], "is_pointer", 0)) continue;
        if (any_release[f] && !all_release[f]) return 0;
        if (!any_release[f]) continue;
        long long idx = tk_json_get_int(params->as.array.items[f], "index", -1);
        if (idx < 0 || (size_t)idx >= argc) return 0;
        const SafeVal *av = &args[idx];
        if (av->kind != SAFE_V_PTR || av->ptr_state != SAFE_P_RESOURCE) return 0;
        int ri = safe_res_find(state, av->res_id);
        if (ri < 0) return 0;
        SafeRes *r = &state->resources[ri];
        if (!r->alive || r->thread_pending || r->callback_registered || r->pending_transfer) return 0;
    }
    for (size_t f = 0; f < params->as.array.len; ++f) {
        if (!tk_json_get_bool(params->as.array.items[f], "is_pointer", 0)) continue;
        if (!(any_release[f] && all_release[f])) continue;
        long long idx = tk_json_get_int(params->as.array.items[f], "index", -1);
        int ri = safe_res_find(state, args[idx].res_id);
        if (ri >= 0) {
            state->resources[ri].alive = 0;
            state->resources[ri].refcount = 0;
            state->resources[ri].may_release = 1;
        }
    }
    if (unknown_return) { *result = safe_val_unknown(); return 1; }
    if (!have_int || !range) { *result = safe_val_int(0, 0, width, uns, 0); return 1; }
    *result = safe_val_int(lo, hi, width, uns, 1); return 1;
}

int safe_materialize_resource(SafeCtx *ctx, SafeState *state, const TkJson *desc,
                                   long line, int *id_out) {
    if (!desc || desc->kind != TK_JSON_OBJECT) return 0;
    const char *type = tk_json_get_str(desc, "type", "void");
    long long capacity = tk_json_get_int(desc, "capacity", -1);
    int elem_bytes = (int)tk_json_get_int(desc, "elem_bytes", 1);
    if (elem_bytes <= 0) elem_bytes = 1;
    if (capacity < 0) return 0;
    SafeStructDef *def = safe_struct_find(ctx, type);
    if (def && def->size > capacity) capacity = def->size;
    SafeRes r; memset(&r, 0, sizeof(r));
    r.alive = 1; r.refcount = 1; r.param_index = -1;
    r.zeroed = tk_json_get_bool(desc, "zeroed", 0) ? 1 : 0;
    r.capacity = capacity; r.type_name = (char *)type;
    r.raw_bytes = 1;
    r.source_file = (char *)ctx->file; r.line = line;
    r.elem_bytes = elem_bytes; r.elem_align = elem_bytes;
    int id = -1;
    if (!safe_add_resource(state, &r, &id)) return 0;
    const TkJson *fields = tk_json_get(desc, "fields");
    for (size_t i = 0; fields && fields->kind == TK_JSON_ARRAY && i < fields->as.array.len; ++i) {
        const TkJson *fd = fields->as.array.items[i];
        const char *fname = tk_json_get_str(fd, "name", "");
        const char *kind = tk_json_get_str(fd, "kind", "unknown");
        const char *ctype = tk_json_get_str(fd, "ctype", "int");
        if (!*fname) return 0;
        char key[192];
        snprintf(key, sizeof(key), "@r%d.%s", id, fname);
        SafeVal v = safe_val_unknown();
        if (!strcmp(kind, "int")) {
            int width = (int)tk_json_get_int(fd, "width", 32);
            int uns = tk_json_get_bool(fd, "unsigned", 0);
            v = safe_val_int(tk_json_get_int(fd, "lo", 0), tk_json_get_int(fd, "hi", 0),
                             width, uns, tk_json_get_bool(fd, "range_known", 0));
        } else if (!strcmp(kind, "null")) {
            v = safe_val_null();
        } else if (!strcmp(kind, "uninit")) {
            v = safe_val_uninit();
        } else if (!strcmp(kind, "resource")) {
            const TkJson *child = tk_json_get(fd, "child");
            int child_id = -1;
            if (!child || !safe_materialize_resource(ctx, state, child, line, &child_id)) return 0;
            int cri = safe_res_find(state, child_id);
            if (cri < 0) return 0;
            free(state->resources[cri].owner_var);
            state->resources[cri].owner_var = tk_strdup(key);
            v = safe_val_unknown(); v.kind = SAFE_V_PTR; v.ptr_state = SAFE_P_RESOURCE;
            v.res_id = child_id;
            v.maybe_null = tk_json_get_bool(fd, "maybe_null", 0) ? 1 : 0;
            v.nonzero = v.maybe_null ? 0 : 1;
            const char *child_type = tk_json_get_str(child, "type", "void");
            snprintf(v.ptr_type, sizeof(v.ptr_type), "%s", child_type[0] ? child_type : "void");
            int eb = (int)tk_json_get_int(fd, "elem_bytes", 1);
            if (eb <= 0) eb = 1;
            v.ptr_elem_bytes = eb; v.ptr_elem_align = eb; v.ptr_base_align = eb;
        } else {
            v = safe_val_unknown(); v.kind = SAFE_V_PTR; v.ptr_state = SAFE_P_UNKNOWN;
            v.maybe_null = 1; v.res_id = -1;
            snprintf(v.ptr_type, sizeof(v.ptr_type), "%s", ctype);
        }
        if (!safe_state_add_var(state, key, ctype, v)) return 0;
    }
    *id_out = id;
    return 1;
}

/* Consume a summary whose value on success exits is a freshly allocated
   generation graph. The returned generation and every owned child field are
   materialised in the caller state with owner links, so later field access and
   release checks apply to the same resource identities. */
static int se_object_summary(SafeCtx *ctx, SafeState *state, const char *name,
                             const SafeVal *args, size_t argc, long line, SafeVal *result) {
    const TkJson *list = ctx->fn_summaries;
    if (!list || list->kind != TK_JSON_ARRAY) return 0;
    const TkJson *prov = se_unique_provider(ctx, name);
    if (!prov) return 0;
    const char *pfile = tk_json_get_str(prov, "file", "");
    const char *plang = tk_json_get_str(prov, "language", "");
    long long pline = tk_json_get_int(prov, "line", -1);
    const TkJson *hit = NULL;
    size_t matches = 0;
    for (size_t i = 0; i < list->as.array.len; ++i) {
        const TkJson *s = list->as.array.items[i];
        if (strcmp(tk_json_get_str(s, "symbol", ""), name)) continue;
        if (strcmp(tk_json_get_str(s, "target", ""), tk_json_get_str(prov, "target", ""))) continue;
        if (strcmp(tk_json_get_str(s, "file", ""), pfile)) continue;
        hit = s; ++matches;
    }
    if (matches != 1 || !hit) return 0;
    if (strcmp(tk_json_get_str(hit, "status", ""), "PASSED")) return 0;
    if (strcmp(tk_json_get_str(hit, "file", ""), pfile) ||
        strcmp(tk_json_get_str(hit, "language", ""), plang) ||
        tk_json_get_int(hit, "line", -1) != pline) return 0;
    const TkJson *sig = tk_json_get(hit, "signature");
    if (!sig || sig->kind != TK_JSON_OBJECT) return 0;
    if (tk_json_get_bool(sig, "variadic", 1)) return 0;
    if (!tk_json_get_bool(sig, "return_pointer", 0)) return 0;
    const TkJson *params = tk_json_get(sig, "params");
    if (!params || params->kind != TK_JSON_ARRAY || params->as.array.len != argc) return 0;
    for (size_t i = 0; i < params->as.array.len; ++i) {
        const TkJson *formal = params->as.array.items[i];
        if (tk_json_get_int(formal, "index", -1) != (long long)i) return 0;
        if (!se_actual_arg_ok(formal, &args[i])) return 0;
    }
    const TkJson *exits = tk_json_get(hit, "exits");
    if (!exits || exits->kind != TK_JSON_ARRAY || exits->as.array.len == 0) return 0;
    const TkJson *desc = NULL;
    char desc_digest[65] = "";
    int null_exits = 0, new_exits = 0;
    for (size_t i = 0; i < exits->as.array.len; ++i) {
        const TkJson *e = exits->as.array.items[i];
        for (size_t f = 0; f < params->as.array.len; ++f) {
            const TkJson *formal = params->as.array.items[f];
            if (!tk_json_get_bool(formal, "is_pointer", 0)) continue;
            int needs_read = 0; long long rlo = 0, rhi = 0;
            int rel = 0;
            if (!se_pointer_exit_ok(e, tk_json_get_int(formal, "index", -1), &needs_read, &rlo, &rhi, &rel))
                return 0;
            if (needs_read) return 0;
            if (rel) return 0;
        }
        const TkJson *requirements = tk_json_get(e,"pointer_preconditions");
        for (size_t j = 0; requirements && j < requirements->as.array.len; ++j) {
            const char *kind = tk_json_get_str(requirements->as.array.items[j],"kind","");
            if (!strncmp(kind,"field_buffer_",13) || !strcmp(kind,"nested_field")) return 0;
        }
        const char *rk = tk_json_get_str(e, "return_kind", "");
        if (!strcmp(rk, "null")) { ++null_exits; continue; }
        if (strcmp(rk, "new_resource")) return 0;
        const TkJson *d = tk_json_get(e, "return_resource");
        if (!d || d->kind != TK_JSON_OBJECT) return 0;
        char dig[65] = "";
        if (!tk_json_digest(d, dig)) return 0;
        if (!desc) { desc = d; snprintf(desc_digest, sizeof(desc_digest), "%s", dig); }
        else if (strcmp(desc_digest, dig)) return 0;
        ++new_exits;
    }
    if (!desc || new_exits == 0) return 0;
    int id = -1;
    if (!safe_materialize_resource(ctx, state, desc, line, &id)) return 0;
    const char *type = tk_json_get_str(desc, "type", "void");
    SafeStructDef *def = safe_struct_find(ctx, type);
    SafeVal v = safe_val_unknown();
    v.kind = SAFE_V_PTR; v.ptr_state = SAFE_P_RESOURCE; v.res_id = id;
    v.maybe_null = null_exits > 0 ? 1 : 0;
    v.nonzero = v.maybe_null ? 0 : 1;
    v.ptr_elem_bytes = def && def->size > 0 ? (int)def->size : (int)tk_json_get_int(desc, "elem_bytes", 1);
    v.ptr_elem_align = v.ptr_elem_bytes;
    v.ptr_base_align = v.ptr_elem_bytes;
    snprintf(v.ptr_type, sizeof(v.ptr_type), "%s", type);
    *result = v;
    return 1;
}

static int se_alloc(SafeCtx *ctx, SafeState *state, const char *name, const SafeVal *args, size_t argc, long line, SafeVal *result) {
    long long total = 0;
    if (!strcmp(name, "malloc")) {
        if (argc < 1 || args[0].kind != SAFE_V_INT || !args[0].range_known || args[0].lo != args[0].hi || args[0].lo < 0) {
        safe_gap(ctx, "TK.MEMORY.BOUNDS_UNKNOWN", line, "malloc unknown"); *result = safe_val_unknown(); return 1;
        }
        total = args[0].lo;
    } else if (!strcmp(name, "calloc")) {
        if (argc < 2 || args[0].kind != SAFE_V_INT || args[1].kind != SAFE_V_INT || !args[0].range_known || !args[1].range_known ||
            args[0].lo < 0 || args[1].lo < 0 || (args[0].lo > 0 && args[1].lo > LLONG_MAX / args[0].lo)) {
            safe_gap(ctx, "TK.MEMORY.BOUNDS_UNKNOWN", line, "calloc unknown"); *result = safe_val_unknown(); return 1;
        }
        total = args[0].lo * args[1].lo;
    } else return 0;
    SafeRes r; memset(&r, 0, sizeof(r));
    r.alive = 1; r.refcount = 1; r.capacity = total; r.type_name = "void";
    r.param_index = -1;
    r.zeroed = !strcmp(name, "calloc");
    r.raw_bytes = 1;
    r.elem_bytes = 1; r.elem_align = 1; r.source_file = (char *)ctx->file; r.line = line;
    int id = -1;
    *result = safe_val_unknown();
    if (!safe_add_resource(state, &r, &id)) { safe_gap(ctx, "TK.ANALYSIS.MEMORY", line, "alloc record"); return 1; }
    result->kind = SAFE_V_PTR; result->ptr_state = SAFE_P_RESOURCE; result->res_id = id; result->nonzero = 1;
    snprintf(result->ptr_type, sizeof(result->ptr_type), "void");
    result->ptr_elem_bytes = 1; result->ptr_elem_align = 1; result->ptr_base_align = 1;
    result->ptr_base_align = 8;
    return 1;
}

static int se_free(SafeCtx *ctx, SafeState *state, const char *name, const SafeVal *args, size_t argc, long line, SafeVal *result) {
    if (strcmp(name, "free")) return 0;
    *result = safe_val_int(0, 0, 32, 0, 1);
    if (argc < 1) { safe_gap(ctx, "TK.LIFETIME.UNKNOWN_FREE", line, "free argument is missing"); return 1; }
    const SafeVal *av = &args[0];
    if (av->kind == SAFE_V_PTR && av->ptr_state == SAFE_P_NULL) return 1;
    if (av->kind == SAFE_V_INT && av->range_known && av->lo == 0 && av->hi == 0) return 1;
    if (av->kind == SAFE_V_PTR && av->ptr_state == SAFE_P_UNKNOWN && av->param_origin) {
        if (safe_param_released(ctx, av->stack_name)) {
            safe_violation(ctx, 3, "TK.LIFETIME.DOUBLE_FREE", line,
                           "pointer parameter is released more than once");
            return 1;
        }
        if (!ctx->pointer_preconditions) ctx->pointer_preconditions = tk_json_new_array(0);
        if (ctx->pointer_preconditions) {
            TkJson *pp = tk_json_new_object(3);
            tk_json_object_set_z(pp, "kind", "release");
            tk_json_object_set_z(pp, "param", av->stack_name ? av->stack_name : "");
            tk_json_object_set_int(pp, "line", line);
            tk_json_array_push(ctx->pointer_preconditions, pp);
        }
        return 1;
    }
    if (av->kind != SAFE_V_PTR || av->ptr_state != SAFE_P_RESOURCE) { safe_gap(ctx, "TK.LIFETIME.UNKNOWN_FREE", line, "free unknown"); return 1; }
    int ri = safe_res_find(state, av->res_id);
    if (ri < 0) { safe_gap(ctx, "TK.LIFETIME.UNKNOWN_FREE", line, "free unknown gen"); return 1; }
    SafeRes *res = &state->resources[ri];
    res->may_release = 1;
    if (!res->alive) { safe_violation(ctx, 3, "TK.LIFETIME.DOUBLE_FREE", line, "double free"); return 1; }
    if (res->thread_pending) { safe_violation(ctx, 3, "TK.THREAD.OWNER_CONFLICT", line, "free thread"); return 1; }
    if (res->callback_registered || res->callback_pending || res->callback_active) { safe_violation(ctx, 3, "TK.CALLBACK.REGISTERED_RELEASE", line, "free while callback lifecycle live"); return 1; }
    if (res->pending_transfer) { safe_violation(ctx, 3, "TK.TRANSFER.UNKNOWN_OUTCOME", line, "free transfer"); return 1; }
    if (res->refcount > 1) { res->refcount--; return 1; }
    {
        char pfx[40];
        snprintf(pfx, sizeof(pfx), "@r%d.", res->id);
        size_t n = strlen(pfx);
        for (size_t j = 0; j < state->res_count; ++j) {
            if (j == (size_t)ri || !state->resources[j].alive) continue;
            const char *owner = state->resources[j].owner_var;
            if (owner && !strncmp(owner, pfx, n)) {
                TkBuf d; tk_buf_init(&d);
                tk_buf_printf(&d, "resource generation %d is released while owned child generation %d (%s) is still live",
                              res->id, state->resources[j].id, owner);
                safe_violation(ctx, 3, "TK.LIFETIME.LEAK", line, d.data);
                tk_buf_free(&d);
                break;
            }
        }
    }
    res->alive = 0; res->refcount = 0;
    size_t keep = 0; for (size_t b = 0; b < state->borrow_count; ++b) if (state->borrows[b].res_id != av->res_id) state->borrows[keep++] = state->borrows[b];
    state->borrow_count = keep;
    return 1;
}

int safe_eval_extra_call(SafeCtx *ctx, SafeState *state, const char *name, const char *fmt,
                         const SafeVal *args, size_t argc, long line, SafeVal *result) {
    if (!strcmp(name, "printf")) {
    if (!fmt) { safe_gap(ctx, "TK.TYPE.FORMAT_ARGUMENT", line, "printf no fmt"); return 0; }
        (void)se_printf(ctx, fmt, args, argc, line, result);
        return 1;
    }
    if (!strcmp(name, "malloc") || !strcmp(name, "calloc")) return se_alloc(ctx, state, name, args, argc, line, result);
    if (!strcmp(name, "free")) return se_free(ctx, state, name, args, argc, line, result);
    if (se_scalar_summary(ctx, state, name, args, argc, line, result)) return 1;
    if (se_object_summary(ctx, state, name, args, argc, line, result)) return 1;
    return 0;
}

void safe_eval_close_ext(SafeCtx *ctx, SafeState *state, const SafeEffect *e,
                         const SafeVal *args, size_t argc, long line, SafeVal *result) {
    *result = safe_val_unknown();
    if (e->arg < 0 || (size_t)e->arg >= argc) { safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "close arg"); return; }
    SafeVal av = args[e->arg];
    if (av.kind != SAFE_V_PTR || av.ptr_state != SAFE_P_RESOURCE) {
        safe_gap(ctx, "TK.LIFETIME.UNKNOWN_CLOSE", line, "close unknown"); return;
    }
    int ri = safe_res_find(state, av.res_id);
    if (ri < 0) { safe_gap(ctx, "TK.LIFETIME.UNKNOWN_CLOSE", line, "close resource unknown"); return; }
    SafeRes *res = &state->resources[ri];
    res->may_release = 1;
    if (!res->alive) { safe_violation(ctx, 3, "TK.LIFETIME.DOUBLE_CLOSE", line, "double close"); return; }
    if (res->thread_pending) { safe_violation(ctx, 3, "TK.THREAD.OWNER_CONFLICT", line, "close thread"); return; }
    if (res->callback_registered || res->callback_pending || res->callback_active) {
        safe_violation(ctx, 3, "TK.CALLBACK.REGISTERED_RELEASE", line, "close callback live"); return;
    }
    if (res->pending_transfer) { safe_violation(ctx, 3, "TK.TRANSFER.UNKNOWN_OUTCOME", line, "close transfer"); return; }
    if (e->may_fail) {
        safe_gap(ctx, "TK.LIFETIME.CLOSE_UNKNOWN", line, "may-fail close outcome is not branch-resolved");
        return;
    }
    res->alive = 0; res->refcount = 0;
    size_t keep = 0;
    for (size_t b = 0; b < state->borrow_count; ++b) if (state->borrows[b].res_id != av.res_id) state->borrows[keep++] = state->borrows[b];
    state->borrow_count = keep;
    *result = safe_val_int(0, 0, 32, 0, 1);
}

void safe_eval_callback_ext(SafeCtx *ctx, SafeState *state, const SafeEffect *e,
                            const SafeVal *args, size_t argc, long line, SafeVal *result) {
    *result = safe_val_int(0, 0, 32, 0, 1);
    if (e->arg < 0 || (size_t)e->arg >= argc) { safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "cb arg missing"); return; }
    SafeVal av = args[e->arg];
    if (av.kind != SAFE_V_PTR || av.ptr_state != SAFE_P_RESOURCE) {
        safe_gap(ctx, "TK.CALLBACK.UNKNOWN", line, "callback subject unknown"); return;
    }
    int ri = safe_res_find(state, av.res_id);
    if (ri < 0) { safe_gap(ctx, "TK.CALLBACK.UNKNOWN", line, "callback resource bad"); return; }
    SafeRes *res = &state->resources[ri];
    if (!res->alive) { safe_violation(ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line, "cb after free"); return; }
    if (!res->callback_registered) { safe_violation(ctx, 3, "TK.CALLBACK.EVENT_UNREGISTERED", line, "cb unregistered"); return; }
    if (!strcmp(e->kind, "callback_save")) {
        if (res->callback_active || res->callback_saved || res->callback_pending)
            safe_violation(ctx, 3, "TK.CALLBACK.DOUBLE_SAVE", line, "callback active");
        else res->callback_saved = 1;
    } else if (!strcmp(e->kind, "callback_queue") || !strcmp(e->kind, "callback_post")) {
        if (res->callback_active) safe_violation(ctx, 3, "TK.CALLBACK.POST_ACTIVE", line, "cb queue active");
        else if (!res->callback_saved) safe_violation(ctx, 3, "TK.CALLBACK.QUEUE_UNSAVED", line, "cb unsaved");
        else if (res->callback_pending) safe_violation(ctx, 3, "TK.CALLBACK.DOUBLE_QUEUE", line, "callback queued");
        else { res->callback_pending = 1; res->callback_saved = 0; }
    } else if (!strcmp(e->kind, "callback_dispatch")) {
        if (res->callback_active) safe_violation(ctx, 3, "TK.CALLBACK.REENTRANT", line, "callback active");
        else if (!res->callback_pending) safe_violation(ctx, 3, "TK.CALLBACK.DISPATCH_UNQUEUED", line, "cb unqueued");
        else { res->callback_pending = 0; res->callback_active = 1; }
    }
}

void safe_eval_thread_ext(SafeCtx *ctx, SafeState *state, const SafeEffect *e,
                          const SafeVal *args, size_t argc, long line, SafeVal *result) {
    const char *kind = e->kind;
    if (e->arg < 0 || (size_t)e->arg >= argc) {
        safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "thread arg missing");
        *result = safe_val_unknown(); return;
    }
    SafeVal av = args[e->arg];
    if (av.kind == SAFE_V_PTR && av.ptr_state == SAFE_P_RESOURCE) {
        int ri = safe_res_find(state, av.res_id);
        if (ri < 0) { safe_gap(ctx, "TK.THREAD.UNKNOWN", line, "thread unknown"); *result = safe_val_unknown(); return; }
        SafeRes *res = &state->resources[ri];
        if (!res->alive) { safe_violation(ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line, "thread freed"); *result = safe_val_unknown(); return; }
        if (!strcmp(kind, "thread_send")) {
            if (res->thread_pending) safe_violation(ctx, 3, "TK.THREAD.OWNER_CONFLICT", line, "thread pending");
            else if (res->callback_registered) safe_violation(ctx, 3, "TK.CALLBACK.REGISTERED_RELEASE", line, "thread send while callback live");
            else res->thread_pending = 1;
        } else {
            if (!res->thread_pending) safe_violation(ctx, 3, "TK.THREAD.JOIN_INVALID", line, "thread_join without send");
            else res->thread_pending = 0;
        }
    } else {
        safe_gap(ctx, "TK.THREAD.UNKNOWN", line, "thread arg not a known resource");
    }
    *result = safe_val_int(0, 0, 32, 0, 1);
}

SafeVal safe_eval_sizeof_primary(ExprP *p, long line) {
    if (p->idx >= p->end || strcmp(p->ctx->tokens->items[p->idx].text, "(")) {
        safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "sizeof needs () operand");
        return safe_val_unknown();
    }
    size_t close = safe_match_delim(p->ctx->tokens, p->idx, p->end);
    if (close == SIZE_MAX) { safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unterminated sizeof operand"); return safe_val_unknown(); }
    size_t first = p->idx + 1;
    if (first + 2 == close && !strcmp(p->ctx->tokens->items[first].text, "&") && p->ctx->tokens->items[first + 1].kind == SAFE_ST_IDENT) {
        p->idx = close + 1; return safe_val_int(8, 8, 64, 1, 1);
    }
    if (first < close && p->ctx->tokens->items[first].kind == SAFE_ST_PUNCT && p->ctx->tokens->items[first].text[0] == '*') {
        size_t q = first; int stars = 0;
        while (q < close && p->ctx->tokens->items[q].kind == SAFE_ST_PUNCT && p->ctx->tokens->items[q].text[0] == '*' &&
               !p->ctx->tokens->items[q].text[strspn(p->ctx->tokens->items[q].text, "*")]) { stars += (int)strspn(p->ctx->tokens->items[q].text, "*"); ++q; }
        if (q + 1 == close && p->ctx->tokens->items[q].kind == SAFE_ST_IDENT) {
            long long bytes = 0; p->idx = close + 1;
            if (safe_sizeof_deref(p->ctx, p->state, p->ctx->tokens->items[q].text, stars, &bytes))
                return safe_val_int(bytes, bytes, 64, 1, 1);
            return safe_val_unknown();
        }
    }
    if (first + 1 < close && p->ctx->tokens->items[first].kind == SAFE_ST_IDENT &&
        !strcmp(p->ctx->tokens->items[first].text, "struct") && p->ctx->tokens->items[first + 1].kind == SAFE_ST_IDENT) {
        SafeStructDef *def = safe_struct_find(p->ctx, p->ctx->tokens->items[first + 1].text);
        p->idx = close + 1;
        if (def) return safe_val_int(def->size, def->size, 64, 1, 1);
        return safe_val_int(0, 0, 64, 1, 0);
    }
    if (first + 1 == close && p->ctx->tokens->items[first].kind == SAFE_ST_IDENT) {
        long long bytes = 0;
        if (safe_sizeof_var(p->ctx, p->state, p->ctx->tokens->items[first].text, &bytes)) {
            p->idx = close + 1; return safe_val_int(bytes, bytes, 64, 1, 1);
        }
    }
    if (first + 3 == close && p->ctx->tokens->items[first].kind == SAFE_ST_IDENT &&
        !strcmp(p->ctx->tokens->items[first + 1].text, ".") && p->ctx->tokens->items[first + 2].kind == SAFE_ST_IDENT) {
        long long bytes = 0;
        if (safe_sizeof_member(p->ctx, p->state, p->ctx->tokens->items[first].text, p->ctx->tokens->items[first + 2].text, &bytes)) {
            p->idx = close + 1; return safe_val_int(bytes, bytes, 64, 1, 1);
        }
    }
    if (first + 2 < close && p->ctx->tokens->items[first].kind == SAFE_ST_IDENT &&
        !strcmp(p->ctx->tokens->items[first + 1].text, "[") && !strcmp(p->ctx->tokens->items[close - 1].text, "]") &&
        safe_match_delim(p->ctx->tokens, first + 1, close) == close - 1) {
        long long bytes = 0;
        if (safe_sizeof_array_elem(p->ctx, p->state, p->ctx->tokens->items[first].text, &bytes)) {
            p->idx = close + 1; return safe_val_int(bytes, bytes, 64, 1, 1);
        }
    }
    if (first + 5 <= close && p->ctx->tokens->items[first].kind == SAFE_ST_IDENT && p->ctx->tokens->items[first + 2].kind == SAFE_ST_IDENT &&
        !strcmp(p->ctx->tokens->items[first + 1].text, ".") && !strcmp(p->ctx->tokens->items[first + 3].text, "[") && !strcmp(p->ctx->tokens->items[close - 1].text, "]") &&
        safe_match_delim(p->ctx->tokens, first + 3, close) == close - 1) {
        long long bytes = 0;
        if (safe_sizeof_member_elem(p->ctx, p->state, p->ctx->tokens->items[first].text, p->ctx->tokens->items[first + 2].text, &bytes)) {
            p->idx = close + 1; return safe_val_int(bytes, bytes, 64, 1, 1);
        }
    }
    char norm[160] = ""; size_t nn = 0; int ptr = 0;
    for (size_t i = p->idx + 1; i < close && nn + 2 < sizeof(norm); ++i) {
        const char *t = p->ctx->tokens->items[i].text;
        if (!strcmp(t, "*")) { ptr = 1; continue; }
        if (!strcmp(t, "const") || !strcmp(t, "volatile") || !strcmp(t, "unsigned") || !strcmp(t, "signed")) continue;
        if (!strcmp(t, "struct") || !strcmp(t, "enum") || !strcmp(t, "union")) continue;
        for (const char *q = t; *q && nn + 1 < sizeof(norm); ++q) if (isalnum((unsigned char)*q) || *q == '_') norm[nn++] = (char)tolower((unsigned char)*q);
    }
    norm[nn] = 0;
    int bytes = -1;
    if (ptr) bytes = 8;
    else if (!strcmp(norm, "char") || !strcmp(norm, "int8") || !strcmp(norm, "int8_t") || !strcmp(norm, "uint8_t") || !strcmp(norm, "bool")) bytes = 1;
    else if (!strcmp(norm, "short") || !strcmp(norm, "shortint") || !strcmp(norm, "int16") || !strcmp(norm, "int16_t") || !strcmp(norm, "uint16_t")) bytes = 2;
    else if (!strcmp(norm, "int") || !strcmp(norm, "long") || !strcmp(norm, "longint") || !strcmp(norm, "int32") || !strcmp(norm, "int32_t") || !strcmp(norm, "uint32_t") || !strcmp(norm, "float")) bytes = 4;
    else if (!strcmp(norm, "longlong") || !strcmp(norm, "longlongint") || !strcmp(norm, "int64") || !strcmp(norm, "int64_t") || !strcmp(norm, "uint64_t") || !strcmp(norm, "sizet") || !strcmp(norm, "uintptr_t") || !strcmp(norm, "ptrdiff_t") || !strcmp(norm, "usize") || !strcmp(norm, "isize") || !strcmp(norm, "double")) bytes = 8;
    p->idx = close + 1;
    if (bytes > 0) return safe_val_int(bytes, bytes, 64, 1, 1);
    return safe_val_int(0, 0, 64, 1, 0);
}
