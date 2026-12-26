#include "safe_walk_internal.h"

int safe_parse_decl_c(SafeCtx *ctx, SafeState *state, size_t *idx, size_t end, int *flow) {
    size_t i = *idx;
    if (i >= end) return 0;
    const SafeTokens *t = ctx->tokens;
    if (t->items[i].kind != SAFE_ST_IDENT || !(safe_is_type_start(t->items[i].text) || safe_struct_find(ctx, t->items[i].text))) return 0;
    if (!strcmp(t->items[i].text, "static")) ++i;
    if (i >= end || t->items[i].kind != SAFE_ST_IDENT || !(safe_is_type_start(t->items[i].text) || safe_struct_find(ctx, t->items[i].text))) return 0;
    TkBuf typebuf; tk_buf_init(&typebuf);
    int saw_type = 0;
    while (i < end) {
        const SafeTok *tok = &t->items[i];
        if (tok->kind == SAFE_ST_IDENT && (safe_is_type_start(tok->text) || safe_struct_find(ctx, tok->text))) {
            if (saw_type && !strcmp(tok->text, "const")) break;
            if (typebuf.len) tk_buf_putc(&typebuf, ' ');
            tk_buf_puts(&typebuf, tok->text);
            saw_type = 1; ++i;
            if (!strcmp(tok->text, "struct")) {
                if (i < end && t->items[i].kind == SAFE_ST_IDENT) { tk_buf_putc(&typebuf, ' '); tk_buf_puts(&typebuf, t->items[i].text); ++i; }
            }
            continue;
        }
        if (tok->kind == SAFE_ST_PUNCT && tok->text[0] == '*') {
            for (const char *q = tok->text; *q; ++q) if (*q == '*') tk_buf_putc(&typebuf, '*');
            if (tok->text[strspn(tok->text, "*")]) { tk_buf_free(&typebuf); return 0; }
            ++i; continue;
        }
        break;
    }
    if (!saw_type || i >= end || t->items[i].kind != SAFE_ST_IDENT) { tk_buf_free(&typebuf); return 0; }
    const char *vname = t->items[i].text;
    long vline = t->items[i].line;
    size_t name_idx = i++;
    if (i < end && !strcmp(t->items[i].text, "(")) { tk_buf_free(&typebuf); return 0; }
    int array_len = 0;
    if (i < end && !strcmp(t->items[i].text, "[")) {
        size_t close = safe_match_delim(t, i, end);
        long long n = 0; int valid = close != SIZE_MAX && close == i + 2 && t->items[i + 1].kind == SAFE_ST_NUM;
        if (valid) for (const char *q = t->items[i + 1].text; *q; ++q) { if (!isdigit((unsigned char)*q) || n > 1000000) { valid = 0; break; } n = n * 10 + (*q - '0'); }
        if (!valid || n <= 0 || n > 1000000) {
            safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", t->items[i].line, "local array requires a positive literal bound and simple form");
            tk_buf_free(&typebuf); *idx = safe_skip_statement(t, *idx, end); return 1;
        }
        array_len = (int)n; i = close + 1;
    }
    SafeVal init = safe_val_uninit();
    size_t init_start = 0, init_end = 0;
    int has_init = 0, zero_init = 0, array_init_ok = 0;
    long long init_vals[64]; int init_count = 0;
    if (i < end && !strcmp(t->items[i].text, "=")) {
        ++i;
        if (i < end && !strcmp(t->items[i].text, "{")) {
            size_t close = safe_match_delim(t, i, end);
            if (close == SIZE_MAX) { safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", t->items[i].line, "unterminated aggregate initializer"); tk_buf_free(&typebuf); *idx = end; return 1; }
            zero_init = 1; has_init = 1;
            for (size_t z = i + 1; z < close; ++z)
                if (strcmp(t->items[z].text, "0") && strcmp(t->items[z].text, ",")) zero_init = 0;
            if (array_len > 0) {
                int ok = 1; size_t z = i + 1;
                while (z < close) {
                    if (t->items[z].kind == SAFE_ST_PUNCT && !strcmp(t->items[z].text, ",")) { ++z; continue; }
                    int neg = 0;
                    if (t->items[z].kind == SAFE_ST_PUNCT && !strcmp(t->items[z].text, "-")) { neg = 1; ++z; }
                    if (z >= close || t->items[z].kind != SAFE_ST_NUM || init_count >= 64) { ok = 0; break; }
                    const char *num = t->items[z].text; long long v = 0;
                    if (!*num) { ok = 0; break; }
                    for (const char *q = num; *q; ++q) {
                        if (!isdigit((unsigned char)*q) || v > 1000000000000000LL) { ok = 0; break; }
                        v = v * 10 + (*q - '0');
                    }
                    if (!ok) break;
                    init_vals[init_count++] = neg ? -v : v; ++z;
                    if (z < close && !(t->items[z].kind == SAFE_ST_PUNCT && !strcmp(t->items[z].text, ","))) { ok = 0; break; }
                }
                array_init_ok = ok && init_count <= array_len;
                if (!array_init_ok) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", t->items[i].line, "array initializer must be a constant list up to literal length");
            } else if (!zero_init && safe_struct_is_aggregate(ctx,typebuf.data)) {
                init_start = i+1; init_end = close;
            } else if (!zero_init) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", t->items[i].line, "unsupported braced initializer");
            i = close + 1;
        } else {
        size_t expr_start = i;
        int par = 0, sq = 0;
        while (i < end) {
            const char *s = t->items[i].text; int p = t->items[i].kind == SAFE_ST_PUNCT;
            if (p && !strcmp(s, "(")) ++par; else if (p && !strcmp(s, ")")) --par;
            else if (p && !strcmp(s, "[")) ++sq; else if (p && !strcmp(s, "]")) --sq;
            else if (p && (!strcmp(s, ",") || !strcmp(s, ";")) && !par && !sq) break;
            ++i;
        }
        size_t tmp = expr_start;
        if (typebuf.data && strchr(typebuf.data, '*')) {
            SafeVal ph = safe_val_unknown(); ph.kind = SAFE_V_PTR; ph.ptr_state = SAFE_P_UNKNOWN; ph.maybe_null = 1; ph.res_id = -1;
            safe_state_add_var(state, vname, typebuf.data, ph);
        }
        safe_eval_expr(ctx, state, &tmp, i, &init);
        has_init = 1;
        if (tmp < i) {
            /* A call argument parser may stop exactly at the delimiter; anything else is a gap. */
            if (tmp < end && !strcmp(t->items[tmp].text, ",")) {
                safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", t->items[name_idx].line, "multiple declarators are outside the bounded subset");
            }
        }
        }
    }
char canon[64] = ""; int is_ptr = 0, width = 0, is_unsigned = 0;
safe_type_from_text(typebuf.data ? typebuf.data : "", ctx->lang, canon, sizeof(canon), &is_ptr, &width, &is_unsigned);
if (!is_ptr && typebuf.data && strchr(typebuf.data, '*')) { is_ptr = 1; width = 64; is_unsigned = 1; }
    if (array_len > 0) {
        size_t semi = safe_stmt_end(t, i, end);
        long long minv = 0, maxv = -1; int vals_ok = width > 0 && width <= 64;
        if (is_ptr) { for (int k = 0; vals_ok && k < init_count; ++k) if (init_vals[k] != 0) vals_ok = 0; }
        else {
            if (vals_ok && is_unsigned) { minv = 0; maxv = width >= 63 ? LLONG_MAX : ((1LL << width) - 1); }
            else if (vals_ok) { minv = width == 64 ? LLONG_MIN : -(1LL << (width - 1)); maxv = width == 64 ? LLONG_MAX : ((1LL << (width - 1)) - 1); }
            for (int k = 0; vals_ok && k < init_count; ++k) if (init_vals[k] < minv || init_vals[k] > maxv) vals_ok = 0;
        }
        int allow_uninit = !has_init && array_len <= 64 && width > 0;
        if (width <= 0 || (!array_init_ok && !allow_uninit) || !vals_ok) {
            safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", vline, "local array requires scalar elements, constant list initializer and representable values");
        } else {
            SafeVal av = safe_val_unknown(); av.kind = SAFE_V_PTR; av.ptr_state = SAFE_P_STACK; av.res_id = -1; av.nonzero = 1;
            av.view = 1; av.view_offset = 0; av.view_len = array_len; av.view_readonly = 0;
            av.ptr_elem_bytes = is_ptr ? 8 : width / 8; av.ptr_elem_align = av.ptr_elem_bytes; av.ptr_base_align = av.ptr_elem_bytes;
            av.stack_name = tk_strdup(vname); snprintf(av.ptr_type, sizeof(av.ptr_type), "%s", is_ptr ? "void" : canon);
            char arrtype[160]; snprintf(arrtype, sizeof(arrtype), "%s[%d]", typebuf.data ? typebuf.data : "", array_len);
            if (!safe_state_add_var(state, vname, arrtype, av))
                safe_gap_local(ctx, "TK.ANALYSIS.REPORT", vline, "cannot record local array variable");
            if (array_len <= 64) for (int k = 0; k < array_len; ++k) {
                char elemname[160]; snprintf(elemname, sizeof(elemname), "%s[%d]", vname, k);
                SafeVal ev;
                if (is_ptr) ev = !has_init ? safe_val_uninit() : safe_val_null();
                else ev = !has_init ? safe_val_uninit() : safe_val_int(k < init_count ? init_vals[k] : 0, k < init_count ? init_vals[k] : 0, width, is_unsigned, 1);
                if (!safe_state_add_var(state, elemname, typebuf.data ? typebuf.data : "", ev))
                    safe_gap_local(ctx, "TK.ANALYSIS.REPORT", vline, "cannot record local array element");
            }
        }
        tk_buf_free(&typebuf);
        if (semi >= end) { *idx = end; *flow = 0; return 1; }
        *idx = semi + 1; *flow = 0; return 1;
    }
    if (init_start || zero_init) {
        init = safe_val_int(0, 0, 32, 0, 1);
    } else if (!has_init) {
        init = safe_val_uninit();
        if (is_ptr) { init = safe_val_unknown(); init.kind = SAFE_V_PTR; init.ptr_state = SAFE_P_UNINIT; init.res_id = -1; }
    } else if (is_ptr) {
        if (init.kind == SAFE_V_INT && init.range_known && init.lo == 0 && init.hi == 0) init = safe_val_null();
        else if (init.kind == SAFE_V_PTR) safe_val_to_type(typebuf.data ? typebuf.data : "", ctx->lang, &init);
        else if (init.kind == SAFE_V_UNINIT) { init = safe_val_unknown(); init.kind = SAFE_V_PTR; init.ptr_state = SAFE_P_UNINIT; init.res_id = -1; }
        else {
            if (init.kind != SAFE_V_UNKNOWN) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", vline, "pointer initialized from a non-pointer value");
            init = safe_val_unknown(); init.kind = SAFE_V_PTR; init.ptr_state = SAFE_P_UNKNOWN; init.maybe_null = 1; init.res_id = -1;
            const char *tb = typebuf.data ? typebuf.data : ""; size_t bn = 0; while (tb[bn] && tb[bn] != '*' && bn + 1 < sizeof(init.ptr_type)) ++bn;
            while (bn > 0 && tb[bn - 1] == ' ') --bn;
            memcpy(init.ptr_type, tb, bn); init.ptr_type[bn] = 0;
            init.stack_name = tk_strdup(vname);
        }
    } else if (has_init) {
        init = safe_convert_num(ctx, init, width, is_unsigned, 0, vline, "local declaration");
    }
    if (init.kind == SAFE_V_PTR && init.ptr_state == SAFE_P_RESOURCE) {
        int ri = safe_res_find(state, init.res_id);
        if (ri >= 0 && (!state->resources[ri].owner_var || !*state->resources[ri].owner_var)) {
            free(state->resources[ri].owner_var);
            state->resources[ri].owner_var = tk_strdup(vname);
        }
    }
    if (!safe_state_add_var(state, vname, typebuf.data ? typebuf.data : "", init))
        safe_gap_local(ctx, "TK.ANALYSIS.REPORT", vline, "cannot record local variable");
    if (!is_ptr && safe_struct_is_aggregate(ctx, typebuf.data ? typebuf.data : "")) {
        if (!safe_struct_decl(ctx,state,vname,typebuf.data,zero_init || init_start,vline))
            safe_gap_local(ctx,"TK.ANALYSIS.REPORT",vline,"cannot record aggregate fields");
        else if (init_start) safe_struct_initializer(ctx,state,vname,typebuf.data,init_start,init_end);
    }
    tk_buf_free(&typebuf);
    // Move to ';'. Multiple declarators after the first are explicitly unsupported.
    size_t semi = safe_stmt_end(t, i, end);
    if (semi >= end) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", vline, "declaration has no terminating semicolon");
    *idx = semi < end ? semi + 1 : end;
    *flow = 0;
    return 1;
}

int safe_parse_decl_zig(SafeCtx *ctx, SafeState *state, size_t *idx, size_t end, int *flow) {
    size_t i = *idx;
    const SafeTokens *t = ctx->tokens;
    if (i >= end || t->items[i].kind != SAFE_ST_IDENT) return 0;
    if (strcmp(t->items[i].text, "const") && strcmp(t->items[i].text, "var")) return 0;
    ++i;
    if (i >= end || t->items[i].kind != SAFE_ST_IDENT) return 0;
    const char *vname = t->items[i].text; long vline = t->items[i].line; ++i;
    TkBuf typebuf; tk_buf_init(&typebuf);
    if (i < end && !strcmp(t->items[i].text, ":")) {
        ++i;
        while (i < end && strcmp(t->items[i].text, "=") && strcmp(t->items[i].text, ";")) {
            if (typebuf.len) tk_buf_putc(&typebuf, ' ');
            tk_buf_puts(&typebuf, t->items[i].text); ++i;
        }
    }
    SafeVal init = safe_val_uninit();
    int has_init = 0;
    if (i < end && !strcmp(t->items[i].text, "=")) {
        ++i;
        size_t expr_start = i;
        int par = 0, sq = 0;
        while (i < end) {
            const char *s = t->items[i].text; int p = t->items[i].kind == SAFE_ST_PUNCT;
            if (p && !strcmp(s, "(")) ++par; else if (p && !strcmp(s, ")")) --par;
            else if (p && !strcmp(s, "[")) ++sq; else if (p && !strcmp(s, "]")) --sq;
            else if (p && !strcmp(s, ";") && !par && !sq) break;
            ++i;
        }
        size_t tmp = expr_start;
        safe_eval_expr(ctx, state, &tmp, i, &init);
        has_init = 1;
    }
    int is_ptr = 0, width = 0, is_unsigned = 0; char canon[64] = "";
    if (typebuf.len) safe_type_from_text(typebuf.data ? typebuf.data : "", 1, canon, sizeof(canon), &is_ptr, &width, &is_unsigned);
    else if (has_init && init.kind == SAFE_V_PTR) is_ptr = 1;
    if (!has_init) {
        if (is_ptr) { init = safe_val_unknown(); init.kind = SAFE_V_PTR; init.ptr_state = SAFE_P_UNINIT; init.res_id = -1; }
        else init = safe_val_uninit();
    } else if (is_ptr) {
        if (init.kind == SAFE_V_INT && init.range_known && init.lo == 0 && init.hi == 0) init = safe_val_null();
        else if (init.kind == SAFE_V_PTR) safe_val_to_type(typebuf.data ? typebuf.data : "", 1, &init);
        else if (init.kind == SAFE_V_UNINIT) { init = safe_val_unknown(); init.kind = SAFE_V_PTR; init.ptr_state = SAFE_P_UNINIT; init.res_id = -1; }
        else safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", vline, "pointer initialized from a non-pointer value");
    } else if (typebuf.len && init.kind == SAFE_V_INT) {
        int pending = init.pending_res_id;
        init = safe_convert_num(ctx, init, width, is_unsigned, 0, vline, "local declaration");
        init = safe_val_int(init.lo, init.hi, width, is_unsigned, init.range_known);
        init.pending_res_id = pending;
    }
    if (init.kind == SAFE_V_PTR && init.ptr_state == SAFE_P_RESOURCE) {
        int ri = safe_res_find(state, init.res_id);
        if (ri >= 0 && (!state->resources[ri].owner_var || !*state->resources[ri].owner_var)) {
            free(state->resources[ri].owner_var); state->resources[ri].owner_var = tk_strdup(vname);
        }
    }
    if (!safe_state_add_var(state, vname, typebuf.data ? typebuf.data : "", init))
        safe_gap_local(ctx, "TK.ANALYSIS.REPORT", vline, "cannot record local variable");
    tk_buf_free(&typebuf);
    size_t semi = safe_stmt_end(t, i, end);
    if (semi >= end) safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", vline, "Zig declaration has no terminating semicolon");
    *idx = semi < end ? semi + 1 : end;
    *flow = 0;
    return 1;
}

int safe_assign_var(SafeCtx *ctx, SafeState *state, const char *name, SafeVal rhs, long line,
                           const char *what) {
    int vi = safe_var_find(state, name);
    if (vi < 0) { safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "assignment to an unknown variable"); return 0; }
    SafeVar *v = &state->vars[vi];
    char canon[64] = ""; int is_ptr = 0, width = 0, is_unsigned = 0;
    int known_type = safe_type_from_text(v->type_name, ctx->lang, canon, sizeof(canon), &is_ptr, &width, &is_unsigned);
    if (known_type && is_ptr) {
        if (rhs.kind == SAFE_V_INT && rhs.range_known && rhs.lo == 0 && rhs.hi == 0) rhs = safe_val_null();
        else if (rhs.kind == SAFE_V_PTR) safe_val_to_type(v->type_name, ctx->lang, &rhs);
        else if (rhs.kind == SAFE_V_UNINIT) { rhs = safe_val_unknown(); rhs.kind = SAFE_V_PTR; rhs.ptr_state = SAFE_P_UNINIT; rhs.res_id = -1; }
        else {
            if (rhs.kind == SAFE_V_UNKNOWN) { rhs = safe_val_unknown(); rhs.kind = SAFE_V_PTR; rhs.ptr_state = SAFE_P_UNKNOWN; rhs.maybe_null = 1; rhs.res_id = -1; }
            else safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "pointer assigned from a non-pointer value");
        }
        if (rhs.kind == SAFE_V_PTR && rhs.ptr_state == SAFE_P_RESOURCE) {
            int ri = safe_res_find(state, rhs.res_id);
            if (ri >= 0 && (!state->resources[ri].owner_var || !*state->resources[ri].owner_var)) {
                free(state->resources[ri].owner_var); state->resources[ri].owner_var = tk_strdup(name);
            }
        }
    } else if (known_type && rhs.kind == SAFE_V_INT) {
        int pending = rhs.pending_res_id;
        rhs = safe_convert_num(ctx, rhs, width, is_unsigned, 0, line, what ? what : "assignment");
        rhs = safe_val_int(rhs.lo, rhs.hi, width, is_unsigned, rhs.range_known);
        rhs.pending_res_id = pending;
    } else if (known_type && rhs.kind != SAFE_V_INT && rhs.kind != SAFE_V_UNINIT) {
        safe_gap_local(ctx, "TK.ANALYSIS.UNSUPPORTED", line, "numeric variable assigned a non-numeric value");
    }
    char *stack_dup = rhs.stack_name ? tk_strdup(rhs.stack_name) : NULL;
    if (rhs.stack_name && !stack_dup) { safe_gap_local(ctx, "TK.ANALYSIS.REPORT", line, "cannot copy pointer stack identity"); return 0; }
    free(v->val.stack_name);
    v->val = rhs;
    v->val.stack_name = stack_dup;
    v->param_input = 0;
    return 1;
}
