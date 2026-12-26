#include "safe_expr_internal.h"

#include "safe_internal.h"

int safe_function_prop_from_rule(const char *rule) {
    if (!rule) return -1;
    if (strstr(rule, "MEMORY") || strstr(rule, "READONLY")) return 0;
    if (strstr(rule, "TYPE") || strstr(rule, "ALIGNMENT")) return 1;
    if (strstr(rule, "NUMERIC")) return 2;
    if (strstr(rule, "LIFETIME") || strstr(rule, "STACK_ESCAPE") ||
        strstr(rule, "TRANSFER") || strstr(rule, "THREAD") || strstr(rule, "CALLBACK")) return 3;
    return -1;
}

void safe_gap(SafeCtx *ctx, const char *rule, long line, const char *detail) {
    ctx->has_gap = 1;
    for (int i = 0; i < 4; ++i) if (ctx->prop_status[i] != TK_VIOLATED) ctx->prop_status[i] = TK_INCOMPLETE;
    tk_findings_add(ctx->findings, TK_INCOMPLETE, rule, ctx->file, line, ctx->function, detail);
    if (ctx->unknowns && ctx->unknowns->kind == TK_JSON_ARRAY) {
        TkBuf b; tk_buf_init(&b);
        tk_buf_printf(&b, "%ld %s: %s", line, rule, detail ? detail : "");
        tk_json_array_push(ctx->unknowns, tk_json_new_string_z(b.data ? b.data : ""));
        tk_buf_free(&b);
    }
}

void safe_violation(SafeCtx *ctx, int prop, const char *rule, long line, const char *detail) {
    if (prop < 0) prop = safe_function_prop_from_rule(rule);
    if (prop >= 0 && prop < 4) ctx->prop_status[prop] = TK_VIOLATED;
    tk_findings_add(ctx->findings, TK_VIOLATED, rule, ctx->file, line, ctx->function, detail);
}

static int safe_num_minmax(int width, int is_unsigned, long long *lo, long long *hi) {
    if (width <= 0 || width > 64) return 0;
    if (is_unsigned) {
        if (width == 64) return 0;
        *lo = 0; *hi = (long long)((1ULL << width) - 1ULL);
    } else {
        if (width == 64) { *lo = LLONG_MIN; *hi = LLONG_MAX; }
        else { *lo = -(1LL << (width - 1)); *hi = (1LL << (width - 1)) - 1; }
    }
    return 1;
}

SafeVal safe_bool_val(int known, int value) {
    SafeVal v = safe_val_int(known ? value : 0, known ? value : 1, 1, 1, known);
    if (!known) v.nonzero = 0;
    return v;
}

SafeVal safe_convert_num(SafeCtx *ctx, SafeVal v, int width, int is_unsigned,
                         int explicit_cast, long line, const char *what) {
    if (v.kind == SAFE_V_UNKNOWN) {
        return safe_val_int(0, 0, width, is_unsigned, 0);
    }
    if (v.kind == SAFE_V_UNINIT) return v;
    if (v.kind != SAFE_V_INT) {
        safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "non-numeric value in numeric conversion");
        return safe_val_int(0, 0, width, is_unsigned, 0);
    }
    char canon[32];
    snprintf(canon, sizeof(canon), "%s%d", is_unsigned ? "uint" : "int", width == 1 ? 8 : width);
    if (width == 1) snprintf(canon, sizeof(canon), "bool");
    (void)canon;
    long long min = 0, max = 0;
    int bounded = safe_num_minmax(width, is_unsigned, &min, &max);
    if (!v.range_known) {
        v.width = width; v.is_unsigned = is_unsigned;
        return v;
    }
    if (!bounded || (v.lo >= min && v.hi <= max)) {
        v.width = width; v.is_unsigned = is_unsigned;
        return v;
    }
    if (is_unsigned && width < 64) {
        unsigned long long mod = 1ULL << width;
        if (v.lo == v.hi) {
            unsigned long long r = (unsigned long long)v.lo & (mod - 1);
            v.lo = v.hi = (long long)r;
            v.range_known = 1;
        } else {
            v.lo = 0; v.hi = (long long)(mod - 1);
        }
        v.width = width; v.is_unsigned = 1;
        return v;
    }
    TkBuf d; tk_buf_init(&d);
    tk_buf_printf(&d, "%s value range [%lld,%lld] does not fit %s%d%s", what ? what : "value",
                  v.lo, v.hi, is_unsigned ? "u" : "i", width == 1 ? 8 : width,
                  explicit_cast ? " (explicit conversion)" : " (implicit conversion)");
    safe_violation(ctx, 2, "TK.NUMERIC.TRUNCATION", line, d.data);
    tk_buf_free(&d);
    v.width = width; v.is_unsigned = is_unsigned; v.range_known = 0;
    return v;
}

int safe_parse_number(const char *s, long long *out, int *width, int *is_unsigned) {
    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%s", s);
    int u = 0, l = 0;
    size_t n = strlen(tmp);
    while (n && (tmp[n - 1] == 'u' || tmp[n - 1] == 'U')) { u = 1; tmp[--n] = 0; }
    while (n && (tmp[n - 1] == 'l' || tmp[n - 1] == 'L')) { l = 1; tmp[--n] = 0; }
    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(tmp, &end, 0);
    if (errno || !end || *end) return 0;
    if (val > (unsigned long long)LLONG_MAX) return 0;
    *out = (long long)val;
    *is_unsigned = u;
    if (u) *width = val > 0xffffffffULL ? 64 : 32;
    else *width = val > 0x7fffffffULL ? 64 : 32;
    if (l && *width < 32) *width = 32;
    return 1;
}

static void safe_get_bounds(int width, int is_unsigned, long long *lo, long long *hi) {
    if (safe_num_minmax(width, is_unsigned, lo, hi)) return;
    *lo = LLONG_MIN; *hi = LLONG_MAX;
}

SafeVal safe_binary_num(SafeCtx *ctx, const char *op, long line, SafeVal a, SafeVal b) {
    if (a.kind == SAFE_V_UNINIT || b.kind == SAFE_V_UNINIT) {
        SafeVal u = safe_val_uninit(); return u;
    }
    if (a.kind == SAFE_V_PTR || b.kind == SAFE_V_PTR) {
        if ((!strcmp(op, "+") || !strcmp(op, "-")) && a.kind == SAFE_V_PTR && b.kind == SAFE_V_INT) {
            if (!strcmp(op, "+") && a.view && b.range_known && b.lo == b.hi && b.lo >= 0) {
                long long elem = a.ptr_elem_bytes > 0 ? a.ptr_elem_bytes : 1;
                if (b.lo > a.view_len || a.view_offset > LLONG_MAX - b.lo * elem) {
                    safe_violation(ctx, 0, "TK.MEMORY.BOUNDS", line, "pointer addition beyond view");
                    return safe_val_unknown();
                }
                SafeVal moved = a;
                moved.view_offset = a.view_offset + b.lo * elem;
                moved.view_len = a.view_len - b.lo;
                moved.nonzero = 1;
                return moved;
            }
            if (!strcmp(op, "-") && a.view && b.range_known && b.lo == b.hi && b.lo >= 0) {
                long long elem = a.ptr_elem_bytes > 0 ? a.ptr_elem_bytes : 1;
                if (b.lo > (a.view_offset - a.view_base) / elem) {
                    safe_violation(ctx, 0, "TK.MEMORY.BOUNDS", line, "pointer subtraction before view base");
                    return safe_val_unknown();
                }
                SafeVal moved = a;
                moved.view_offset = a.view_offset - b.lo * elem;
                moved.view_len = a.view_len + b.lo;
                moved.nonzero = 1;
                return moved;
            }
            safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "pointer arithmetic unsupported");
        } else if ((!strcmp(op, "==") || !strcmp(op, "!=")) && a.kind == SAFE_V_PTR && b.kind == SAFE_V_PTR &&
                   ((a.ptr_state == SAFE_P_NULL) || (b.ptr_state == SAFE_P_NULL))) {
            const SafeVal *p = a.ptr_state == SAFE_P_NULL ? &b : &a;
            int known = 0, eq = 0;
            if (p->ptr_state == SAFE_P_NULL) { known = 1; eq = 1; }
            else if (p->ptr_state == SAFE_P_RESOURCE && !p->maybe_null) { known = 1; eq = 0; }
            if (known) return safe_bool_val(1, !strcmp(op, "==") ? eq : !eq);
            return safe_bool_val(0, 0);
        } else if ((!strcmp(op, "==") || !strcmp(op, "!=")) &&
                   ((a.kind == SAFE_V_PTR && b.kind == SAFE_V_INT && b.range_known && b.lo == 0 && b.hi == 0) ||
                    (b.kind == SAFE_V_PTR && a.kind == SAFE_V_INT && a.range_known && a.lo == 0 && a.hi == 0))) {
            const SafeVal *p = a.kind == SAFE_V_PTR ? &a : &b;
            int known = 0, eq = 0;
            if (p->ptr_state == SAFE_P_NULL) { known = 1; eq = 1; }
            else if (p->ptr_state == SAFE_P_RESOURCE && !p->maybe_null) { known = 1; eq = 0; }
            else if (p->ptr_state == SAFE_P_UNINIT) { known = 0; }
            if (known) return safe_bool_val(1, !strcmp(op, "==") ? eq : !eq);
            return safe_bool_val(0, 0);
        } else {
            safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "pointer comparison unsupported");
        }
        return safe_bool_val(0, 0);
    }
    if (a.kind == SAFE_V_UNKNOWN || b.kind == SAFE_V_UNKNOWN) {
        if (!strcmp(op, "==") || !strcmp(op, "!=") || !strcmp(op, "<") || !strcmp(op, "<=") ||
            !strcmp(op, ">") || !strcmp(op, ">=") || !strcmp(op, "&&") || !strcmp(op, "||"))
            return safe_bool_val(0, 0);
        int w = a.width > b.width ? a.width : b.width;
        int u = a.is_unsigned || b.is_unsigned;
        return safe_val_int(0, 0, w ? w : 32, u, 0);
    }
    if (a.kind != SAFE_V_INT || b.kind != SAFE_V_INT) {
        safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "non-integer operand in numeric expression");
        return safe_val_int(0, 0, 32, 0, 0);
    }
    int width = a.width > b.width ? a.width : b.width;
    int is_unsigned = 0;
    if (a.is_unsigned && a.width >= b.width) is_unsigned = 1;
    if (b.is_unsigned && b.width >= a.width) is_unsigned = 1;
    if (a.width == b.width && (a.is_unsigned || b.is_unsigned)) is_unsigned = 1;
    int known = a.range_known && b.range_known;
    long long min = 0, max = 0;
    safe_get_bounds(width, is_unsigned, &min, &max);
    if (!strcmp(op, "==") || !strcmp(op, "!=") || !strcmp(op, "<") || !strcmp(op, "<=") ||
        !strcmp(op, ">") || !strcmp(op, ">=")) {
        int cmp_known = known;
        int eq = 0, lt = 0, gt = 0;
        if (known) {
            if (a.lo == a.hi && b.lo == b.hi) { eq = a.lo == b.lo; lt = a.lo < b.lo; gt = a.lo > b.lo; }
            else { cmp_known = 0; }
        }
        if (cmp_known) {
            int r = 0;
            if (!strcmp(op, "==")) r = eq; else if (!strcmp(op, "!=")) r = !eq;
            else if (!strcmp(op, "<")) r = lt; else if (!strcmp(op, "<=")) r = lt || eq;
            else if (!strcmp(op, ">")) r = gt; else r = gt || eq;
            return safe_bool_val(1, r);
        }
        return safe_bool_val(0, 0);
    }
    if (!strcmp(op, "&&") || !strcmp(op, "||")) {
        int at = safe_val_truth(&a), bt = safe_val_truth(&b);
        if (!strcmp(op, "&&")) {
            if (at == 0 || bt == 0) return safe_bool_val(1, 0);
            if (at == 1 && bt == 1) return safe_bool_val(1, 1);
        } else {
            if (at == 1 || bt == 1) return safe_bool_val(1, 1);
            if (at == 0 && bt == 0) return safe_bool_val(1, 0);
        }
        return safe_bool_val(0, 0);
    }
    if (!strcmp(op, "/") || !strcmp(op, "%")) {
        int zero_possible = 1;
        if (b.nonzero) zero_possible = 0;
        else if (b.range_known && (b.hi < 0 || b.lo > 0)) zero_possible = 0;
        if (zero_possible) {
            TkBuf d; tk_buf_init(&d);
            tk_buf_printf(&d, "division by a value that may be zero (divisor range [%lld,%lld], nonzero proof=%s)",
                          b.range_known ? b.lo : LLONG_MIN, b.range_known ? b.hi : LLONG_MAX,
                          b.nonzero ? "yes" : "no");
            safe_violation(ctx, 2, "TK.NUMERIC.DIV_ZERO", line, d.data);
            tk_buf_free(&d);
            return safe_val_int(0, 0, width, is_unsigned, 0);
        }
        if (known && a.lo == a.hi && b.lo == b.hi && b.lo != 0) {
            long long r = !strcmp(op, "/") ? a.lo / b.lo : a.lo % b.lo;
            return safe_convert_num(ctx, safe_val_int(r, r, 64, 0, 1), width, is_unsigned, 0, line,
                                    "division result");
        }
        return safe_val_int(0, 0, width, is_unsigned, 0);
    }
    if (!strcmp(op, "<<") || !strcmp(op, ">>")) {
        if (!b.range_known || b.lo < 0 || b.hi >= width) {
            TkBuf d; tk_buf_init(&d);
            tk_buf_printf(&d, "shift count range [%s%lld,%s%lld] is outside 0..%d for %s%d",
                          b.range_known ? "" : ">=?", b.range_known ? b.lo : 0,
                          b.range_known ? "" : "<=?", b.range_known ? b.hi : LLONG_MAX,
                          width - 1, a.is_unsigned ? "u" : "i", width);
            safe_violation(ctx, 2, "TK.NUMERIC.SHIFT", line, d.data);
            tk_buf_free(&d);
            return safe_val_int(0, 0, width, is_unsigned, 0);
        }
        if (known && a.lo == a.hi && b.lo == b.hi) {
            long long r;
            if (!strcmp(op, "<<")) r = (long long)((unsigned long long)a.lo << b.lo);
            else r = a.lo >> b.lo;
            return safe_convert_num(ctx, safe_val_int(r, r, 64, 0, 1), width, is_unsigned, 0, line,
                                    "shift result");
        }
        return safe_val_int(0, 0, width, is_unsigned, 0);
    }
    if (!strcmp(op, "&") || !strcmp(op, "|") || !strcmp(op, "^")) {
        if (known && a.lo == a.hi && b.lo == b.hi) {
            long long r = !strcmp(op, "&") ? (a.lo & b.lo) : !strcmp(op, "|") ? (a.lo | b.lo) : (a.lo ^ b.lo);
            return safe_val_int(r, r, width, is_unsigned, 1);
        }
        return safe_val_int(0, 0, width, is_unsigned, 0);
    }
    if (!known || (strcmp(op, "!=") && strcmp(op, "=="))) {
        if (!known) {
            int rm = 1;
            (void)rm;
            return safe_val_int(0, 0, width, is_unsigned, 0);
        }
    }
    long long rlo = 0, rhi = 0;
    int overflow = 0;
    if (!strcmp(op, "+")) {
        rlo = a.lo + b.lo; rhi = a.hi + b.hi;
        if ((b.hi > 0 && a.hi > LLONG_MAX - b.hi) || (b.lo < 0 && a.lo < LLONG_MIN - b.lo)) overflow = 1;
    } else if (!strcmp(op, "-")) {
        rlo = a.lo - b.hi; rhi = a.hi - b.lo;
        if ((b.hi > 0 && a.lo < LLONG_MIN + b.hi) || (b.lo < 0 && a.hi > LLONG_MAX + b.lo)) overflow = 1;
    } else if (!strcmp(op, "*")) {
        long long vals[4] = {a.lo * b.lo, a.lo * b.hi, a.hi * b.lo, a.hi * b.hi};
        rlo = vals[0]; rhi = vals[0];
        for (int i = 1; i < 4; ++i) { if (vals[i] < rlo) rlo = vals[i]; if (vals[i] > rhi) rhi = vals[i]; }
        overflow = 0;
    } else {
        safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unsupported arithmetic operator");
        return safe_val_int(0, 0, width, is_unsigned, 0);
    }
    if (!overflow && (rlo > max || rhi < min) && !(is_unsigned && width < 64)) overflow = 1;
    if (overflow) {
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "%s arithmetic result exceeds %s%d range [%lld,%lld]", op,
                      is_unsigned ? "u" : "i", width, min, max);
        safe_violation(ctx, 2, "TK.NUMERIC.OVERFLOW", line, d.data);
        tk_buf_free(&d);
        return safe_val_int(0, 0, width, is_unsigned, 0);
    }
    if (is_unsigned && width < 64 && (rlo < 0 || rhi > max || rlo > max)) {
        if (rlo == rhi) {
            unsigned long long mod = 1ULL << width;
            long long r = (long long)((unsigned long long)rlo & (mod - 1));
            return safe_val_int(r, r, width, 1, 1);
        }
        return safe_val_int(0, max, width, 1, 1);
    }
    if (rlo > max || rhi < min) return safe_val_int(0, 0, width, is_unsigned, 0);
    return safe_val_int(rlo, rhi, width, is_unsigned, 1);
}

int safe_eval_expr(SafeCtx *ctx, SafeState *state, size_t *idx, size_t end, SafeVal *out) {
    ExprP p = {ctx, state, *idx, end};
    SafeVal v = safe_eval_expr_prec(&p, 0);
    if (p.idx < p.end && !strcmp(ctx->tokens->items[p.idx].text, "?")) safe_ternary_tail(ctx, state, &p, &v);
    *idx = p.idx;
    if (out) *out = v;
    return 1;
}

int safe_access(SafeCtx *ctx, SafeState *state, const SafeVal *ptr, const SafeVal *index,
                int is_write, int line, const char *what) {
    if (!ptr || ptr->kind != SAFE_V_PTR) {
        if (ptr && ptr->kind == SAFE_V_UNINIT)
            safe_violation(ctx, 0, "TK.MEMORY.UNINITIALIZED", line, "pointer operand is uninitialized");
        else
            safe_gap(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "non-pointer value used for memory access");
        return 0;
    }
    if (ptr->ptr_state == SAFE_P_NULL) {
        TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "%s through a known null pointer", what ? what : "memory access");
        safe_violation(ctx, 0, "TK.MEMORY.NULL_DEREF", line, d.data); tk_buf_free(&d); return 0;
    }
    if (ptr->ptr_state == SAFE_P_UNINIT) {
        safe_violation(ctx, 0, "TK.MEMORY.UNINITIALIZED", line, "uninit pointer access"); return 0;
    }
    if (ptr->ptr_state == SAFE_P_STACK) {
        if (!ptr->view) return 0;
        if (!index || index->kind != SAFE_V_INT || !index->range_known) {
            safe_gap(ctx, "TK.MEMORY.BOUNDS_UNKNOWN", line, "stack bounds unknown"); return 0;
        }
        long long eb = ptr->ptr_elem_bytes > 0 ? ptr->ptr_elem_bytes : 1;
        long long back = (ptr->view_offset >= ptr->view_base && (ptr->view_offset - ptr->view_base) % eb == 0) ? (ptr->view_offset - ptr->view_base) / eb : 0;
        if (index->lo < -back || index->hi >= ptr->view_len) {
            TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "access index range [%lld,%lld] outside [0,%lld) for local array", index->lo, index->hi, ptr->view_len);
            safe_violation(ctx, 0, "TK.MEMORY.BOUNDS", line, d.data); tk_buf_free(&d); return 0;
        }
        return 1;
    }
    if (ptr->ptr_state == SAFE_P_UNKNOWN && ptr->param_origin) {
        if (safe_param_released(ctx, ptr->stack_name)) {
            safe_violation(ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line,
                           "access through a released pointer parameter");
            return 0;
        }
        long long eb = ptr->ptr_elem_bytes > 0 ? ptr->ptr_elem_bytes : 1;
        long long base = ptr->view ? ptr->view_offset : 0;
        if (index && index->kind == SAFE_V_INT && index->range_known && index->lo >= -1000000 &&
            index->hi <= 1000000 && eb <= 1000000 && base >= 0 && base <= 1000000000) {
            long long lo = base + index->lo * eb;
            long long hi = base + (index->hi + 1) * eb;
            if (is_write) safe_note_param_write(ctx, ptr, lo, hi, line);
            else safe_note_param_read(ctx, ptr, lo, hi, line);
            return 1;
        }
        safe_gap(ctx, "TK.MEMORY.BOUNDS_UNKNOWN", line, "pointer parameter access extent is not statically bounded");
        return 0;
    }
    if (ptr->ptr_state != SAFE_P_RESOURCE) {
        safe_gap(ctx, "TK.ANALYSIS.UNKNOWN_POINTER", line, "unknown pointer"); return 0;
    }
    int ri = safe_res_find(state, ptr->res_id);
    if (ri < 0) { safe_gap(ctx, "TK.ANALYSIS.UNKNOWN_POINTER", line, "unknown resource"); return 0; }
    SafeRes *res = &state->resources[ri];
    {
        long long eb = ptr->ptr_elem_bytes > 0 ? ptr->ptr_elem_bytes : 1;
        long long base = ptr->view ? ptr->view_offset : 0;
        long long span_lo = LLONG_MIN, span_hi = LLONG_MIN;
        if (index && index->kind == SAFE_V_INT && index->range_known && index->lo >= -1000000 &&
            index->hi <= 1000000 && eb <= 1000000 && base >= 0 && base <= 1000000000) {
            span_lo = base + index->lo * eb;
            span_hi = base + (index->hi + 1) * eb;
        }
        if (is_write) {
            if (span_hi > span_lo) safe_res_note_write(res, span_lo, span_hi);
            else res->may_write = 1;
        } else {
            if (span_hi > span_lo) safe_res_note_read(res, span_lo, span_hi);
            else res->may_read = 1;
        }
    }
    if (!res->alive) {
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "%s through released resource generation %d (acquired at %s:%ld)",
                      what ? what : "memory access", res->id, res->source_file, res->line);
        safe_violation(ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line, d.data); tk_buf_free(&d); return 0;
    }
    if (res->thread_pending) {
        safe_violation(ctx, 3, "TK.THREAD.OWNER_CONFLICT", line,
                       "thread ownership not joined"); return 0;
    }
    if (res->pending_transfer) {
        safe_violation(ctx, 3, "TK.TRANSFER.UNKNOWN_OUTCOME", line,
                       "access while a conditional transfer outcome is unresolved"); return 0;
    }
    if (ptr->view && ptr->view_readonly && is_write) {
        safe_violation(ctx, 0, "TK.MEMORY.READONLY_WRITE", line, "readonly view write"); return 0;
    }
    if (ptr->ptr_type[0] && res->type_name[0] && strcmp(ptr->ptr_type, res->type_name) &&
        strcmp(ptr->ptr_type, "void") && strcmp(res->type_name, "void")) {
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "access type %s mismatch %s gen %d", ptr->ptr_type, res->type_name, res->id);
        safe_violation(ctx, 1, "TK.TYPE.ACCESS", line, d.data); tk_buf_free(&d);
    }
    if (ptr->ptr_elem_align > ptr->ptr_base_align && ptr->ptr_base_align > 0) {
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "access needs %d align, base %d", ptr->ptr_elem_align, ptr->ptr_base_align);
        safe_violation(ctx, 1, "TK.TYPE.ALIGNMENT", line, d.data); tk_buf_free(&d);
    }
    if (res->symbolic_access && res->symbolic_input) {
        const char *own = res->owner_var ? res->owner_var : "";
        const char *dot = strchr(own, '.');
        char pname[96] = "?"; char fname[96] = "?";
        if (own[0] == '@' && own[1] == 'p' && dot) {
            size_t n = (size_t)(dot - (own + 2));
            if (n >= sizeof(pname)) n = sizeof(pname) - 1;
            memcpy(pname, own + 2, n); pname[n] = 0;
            snprintf(fname, sizeof(fname), "%s", dot + 1);
        }
        if (!ctx->pointer_preconditions) ctx->pointer_preconditions = tk_json_new_array(0);
        if (ctx->pointer_preconditions) {
            TkJson *pp = tk_json_new_object(9);
            tk_json_object_set_z(pp, "kind", is_write ? "field_buffer_write" : "field_buffer_read");
            tk_json_object_set_z(pp, "param", pname);
            tk_json_object_set_z(pp, "field", fname);
            tk_json_object_set_bool(pp, "index_known",
                                    index && index->kind == SAFE_V_INT && index->range_known);
            tk_json_object_set_int(pp, "index_lo", index && index->kind == SAFE_V_INT && index->range_known ? index->lo : 0);
            tk_json_object_set_int(pp, "index_hi", index && index->kind == SAFE_V_INT && index->range_known ? index->hi : 0);
            tk_json_object_set_int(pp, "elem_bytes", ptr->ptr_elem_bytes > 0 ? ptr->ptr_elem_bytes : 1);
            tk_json_object_set_int(pp, "line", line);
            tk_json_array_push(ctx->pointer_preconditions, pp);
        }
        return 1;
    }
    long long cap = ptr->view ? ptr->view_len : res->capacity;
    if (cap < 0) {
        safe_gap(ctx, "TK.MEMORY.BOUNDS_UNKNOWN", line, "resource capacity unknown"); return 0;
    }
    if (!ptr->view && res->raw_bytes) {
        int eb = ptr->ptr_elem_bytes > 0 ? ptr->ptr_elem_bytes : 1;
        if (eb > 1) cap /= eb;
    }
    long long base_off = ptr->view ? ptr->view_offset : 0;
    if (!index || index->kind != SAFE_V_INT || !index->range_known) {
        safe_gap(ctx, "TK.MEMORY.BOUNDS_UNKNOWN", line, "bounds range unknown"); return 0;
    }
    long long back2 = ptr->view ? safe_view_back_elems(ptr) : 0;
    if (index->lo < -back2 || index->hi >= cap || (index->hi >= 0 && base_off > LLONG_MAX - index->hi)) {
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "resource bounds [%lld,%lld] outside [0,%lld) gen %d acquired at %s:%ld",
                      index->lo, index->hi, cap, res->id, res->source_file, res->line);
        safe_violation(ctx, 0, "TK.MEMORY.BOUNDS", line, d.data); tk_buf_free(&d);
        return 0;
    }
    return 1;
}

static void se_mark_resource_escaped(SafeState *state, int id, int depth) {
    if (!state || depth > 8) return;
    int ri = safe_res_find(state, id);
    if (ri < 0) return;
    state->resources[ri].escaped = 1;
    char pfx[40];
    snprintf(pfx, sizeof(pfx), "@r%d.", state->resources[ri].id);
    size_t n = strlen(pfx);
    for (size_t j = 0; j < state->res_count; ++j) {
        if (j == (size_t)ri || !state->resources[j].alive) continue;
        const char *owner = state->resources[j].owner_var;
        if (owner && !strncmp(owner, pfx, n)) se_mark_resource_escaped(state, state->resources[j].id, depth + 1);
    }
}

void safe_mark_pointer_escape(SafeCtx *ctx, SafeState *state, const SafeVal *v) {
    (void)ctx;
    if (!state || !v) return;
    if (v->kind == SAFE_V_PTR && v->ptr_state == SAFE_P_RESOURCE)
        se_mark_resource_escaped(state, v->res_id, 0);
}

void safe_note_param_read(SafeCtx *ctx, const SafeVal *ptr, long long lo, long long hi, long line) {
    if (!ctx || !ptr || !ptr->param_origin) return;
    if (!ctx->pointer_preconditions) ctx->pointer_preconditions = tk_json_new_array(0);
    if (!ctx->pointer_preconditions) return;
    TkJson *p = tk_json_new_object(6);
    tk_json_object_set_z(p, "kind", "read");
    tk_json_object_set_z(p, "param", ptr->stack_name ? ptr->stack_name : "");
    tk_json_object_set_int(p, "read_lo", lo);
    tk_json_object_set_int(p, "read_hi", hi);
    tk_json_object_set_int(p, "line", line);
    tk_json_array_push(ctx->pointer_preconditions, p);
}

void safe_note_param_write(SafeCtx *ctx, const SafeVal *ptr, long long lo, long long hi, long line) {
    if (!ctx || !ptr || !ptr->param_origin) return;
    if (!ctx->pointer_preconditions) ctx->pointer_preconditions = tk_json_new_array(0);
    if (!ctx->pointer_preconditions) return;
    TkJson *p = tk_json_new_object(6);
    tk_json_object_set_z(p, "kind", "write");
    tk_json_object_set_z(p, "param", ptr->stack_name ? ptr->stack_name : "");
    tk_json_object_set_int(p, "write_lo", lo);
    tk_json_object_set_int(p, "write_hi", hi);
    tk_json_object_set_int(p, "line", line);
    tk_json_array_push(ctx->pointer_preconditions, p);
}

int safe_param_released(const SafeCtx *ctx, const char *name) {
    if (!ctx || !name || !ctx->pointer_preconditions) return 0;
    const TkJson *arr = ctx->pointer_preconditions;
    for (size_t i = 0; arr->kind == TK_JSON_ARRAY && i < arr->as.array.len; ++i) {
        const TkJson *p = arr->as.array.items[i];
        if (!strcmp(tk_json_get_str(p, "kind", ""), "release") &&
            !strcmp(tk_json_get_str(p, "param", ""), name)) return 1;
    }
    return 0;
}
