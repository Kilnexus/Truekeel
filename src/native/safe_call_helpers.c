#include "safe_expr_internal.h"

void safe_skip_expr(ExprP *p) {
    int depth = 0, brace = 0, bracket = 0;
    while (p->idx < p->end) {
        const char *t = p->ctx->tokens->items[p->idx].text;
        int punct = p->ctx->tokens->items[p->idx].kind == SAFE_ST_PUNCT;
        if (punct && !strcmp(t, "(")) ++depth;
        else if (punct && !strcmp(t, ")")) { if (depth == 0) break; --depth; }
        else if (punct && !strcmp(t, "[")) ++bracket;
        else if (punct && !strcmp(t, "]")) { if (bracket == 0) break; --bracket; }
        else if (punct && !strcmp(t, "{")) ++brace;
        else if (punct && !strcmp(t, "}")) { if (brace == 0) break; --brace; }
        if (punct && !depth && !brace && !bracket && (!strcmp(t, ",") || !strcmp(t, ";"))) break;
        ++p->idx;
    }
}

int safe_is_type_word(const char *s) {
    static const char *types[] = {"void","char","short","int","long","signed","unsigned","float","double",
        "bool","_Bool","const","volatile","struct","int8_t","uint8_t","int16_t","uint16_t","int32_t",
        "uint32_t","int64_t","uint64_t","size_t","ssize_t","TkBuf","TkQueue","TkCallback","i8","u8",
        "i16","u16","i32","u32","i64","u64","usize","isize","c_int","c_uint"};
    for (size_t i = 0; i < sizeof(types)/sizeof(types[0]); ++i) if (!strcmp(s, types[i])) return 1;
    return 0;
}

int safe_c_cast(ExprP *p, SafeVal *out) {
    size_t open = p->idx;
    if (open >= p->end || strcmp(p->ctx->tokens->items[open].text, "(")) return 0;
    size_t close = safe_match_delim(p->ctx->tokens, open, p->end);
    if (close == SIZE_MAX || close == open + 1) return 0;
    if (p->ctx->tokens->items[open + 1].kind != SAFE_ST_IDENT ||
        !safe_is_type_word(p->ctx->tokens->items[open + 1].text)) return 0;
    TkBuf ts; tk_buf_init(&ts);
    for (size_t i = open + 1; i < close; ++i) {
        if (p->ctx->tokens->items[i].kind != SAFE_ST_IDENT && strcmp(p->ctx->tokens->items[i].text, "*")) {
            tk_buf_free(&ts); return 0;
        }
        if (ts.len) tk_buf_putc(&ts, ' ');
        tk_buf_puts(&ts, p->ctx->tokens->items[i].text);
    }
    char canon[64] = "";
    int is_ptr = 0, width = 0, is_unsigned = 0;
    int ok = safe_type_from_text(ts.data ? ts.data : "", 0, canon, sizeof(canon), &is_ptr, &width, &is_unsigned);
    tk_buf_free(&ts);
    if (!ok) return 0;
    p->idx = close + 1;
    if (p->idx >= p->end) { p->idx = open; return 0; }
    SafeVal v = safe_eval_expr_prec(p, 14);
    if (is_ptr) {
        if (v.kind == SAFE_V_PTR) {
            snprintf(v.ptr_type, sizeof(v.ptr_type), "%s", canon);
            int w2 = 0, u2 = 0; char c2[64] = "";
            if (safe_type_from_text(canon, 0, c2, sizeof(c2), &is_ptr, &w2, &u2) && !is_ptr) {
                v.ptr_elem_bytes = w2 / 8 > 0 ? w2 / 8 : 0;
                v.ptr_elem_align = v.ptr_elem_bytes;
                if (!strcmp(canon, "float")) { v.ptr_elem_bytes = 4; v.ptr_elem_align = 4; }
                else if (!strcmp(canon, "double")) { v.ptr_elem_bytes = 8; v.ptr_elem_align = 8; }
            }
        } else if (v.kind == SAFE_V_INT && v.range_known && v.lo == 0 && v.hi == 0) {
            v = safe_val_null();
        } else {
            safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", p->ctx->tokens->items[open].line,
                     "pointer cast from a non-pointer value is unsupported");
        }
    } else if (v.kind == SAFE_V_INT || v.kind == SAFE_V_UNINIT) {
        v = safe_convert_num(p->ctx, v, width, is_unsigned, 1, p->ctx->tokens->items[open].line, "explicit cast");
    } else {
        safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", p->ctx->tokens->items[open].line,
                 "unsupported cast between pointer and numeric types");
        v = safe_val_unknown();
    }
    *out = v;
    return 1;
}

void safe_record_call_edge(SafeCtx *ctx, const char *name, long line, int has_contract) {
    if (!ctx->call_edges || ctx->call_edges->kind != TK_JSON_ARRAY) return;
    TkJson *cands = tk_json_new_array(0);
    int count = 0;
    const char *ptarget = "", *plang = "", *pfile = "";
    long pline = -1;
    for (size_t i = 0; ctx->providers && ctx->providers->kind == TK_JSON_ARRAY && i < ctx->providers->as.array.len; ++i) {
        const TkJson *pr = ctx->providers->as.array.items[i];
        if (strcmp(tk_json_get_str(pr, "symbol", ""), name)) continue;
        if (!safe_provider_visible(ctx, pr)) continue;
        ++count;
        ptarget = tk_json_get_str(pr, "target", "");
        plang = tk_json_get_str(pr, "language", "");
        pfile = tk_json_get_str(pr, "file", "");
        pline = tk_json_get_int(pr, "line", -1);
        TkJson *cand = tk_json_new_object(4);
        tk_json_object_set_z(cand, "target", ptarget);
        tk_json_object_set_z(cand, "language", plang);
        tk_json_object_set_z(cand, "file", pfile);
        tk_json_object_set_int(cand, "line", pline);
        tk_json_array_push(cands, cand);
    }
    TkJson *edge = tk_json_new_object(13);
    tk_json_object_set_z(edge, "caller_function", ctx->function ? ctx->function : "");
    tk_json_object_set_z(edge, "caller_file", ctx->file ? ctx->file : "");
    tk_json_object_set_int(edge, "caller_line", line);
    tk_json_object_set_z(edge, "caller_target", ctx->target ? ctx->target : "");
    tk_json_object_set_z(edge, "caller_language", ctx->lang ? "Zig" : "C");
    tk_json_object_set_z(edge, "callee", name);
    tk_json_object_set_bool(edge, "contract_backed", has_contract ? 1 : 0);
    tk_json_object_set(edge, "candidates", cands);
    if (count == 0) {
        tk_json_object_set_z(edge, "resolution", has_contract ? "EXTERNAL_CONTRACT_ONLY" : "UNRESOLVED");
        tk_json_object_set_z(edge, "implementation_status", has_contract ? "NOT_VERIFIED_EXTERNAL" : "MISSING");
    } else if (count == 1) {
        tk_json_object_set_z(edge, "resolution", "UNIQUE_PROVIDER");
        tk_json_object_set_z(edge, "implementation_status", "NOT_VERIFIED_BY_LOCAL_CALLSUM");
        tk_json_object_set_z(edge, "provider_target", ptarget);
        tk_json_object_set_z(edge, "provider_language", plang);
        tk_json_object_set_z(edge, "provider_file", pfile);
        tk_json_object_set_int(edge, "provider_line", pline);
        tk_json_object_set_bool(edge, "cross_language", ctx->lang != (strcmp(plang, "Zig") == 0));
    } else {
        tk_json_object_set_z(edge, "resolution", "AMBIGUOUS_PROVIDER");
        tk_json_object_set_z(edge, "implementation_status", "AMBIGUOUS_NO_PROVIDER_PROOF");
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "call to %s has %d provider candidates; unique resolution is not proven", name, count);
        safe_gap(ctx, "TK.ANALYSIS.AMBIGUOUS_CALL", line, d.data);
        tk_buf_free(&d);
    }
    tk_json_array_push(ctx->call_edges, edge);
}
