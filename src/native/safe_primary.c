#include "safe_expr_internal.h"

SafeVal safe_eval_primary(ExprP *p) {
    if (p->idx >= p->end) return safe_val_unknown();
    const SafeTok *t = &p->ctx->tokens->items[p->idx];
    if (t->kind == SAFE_ST_NUM) {
        p->idx++;
        long long n = 0; int w = 32, u = 0;
        if (!safe_parse_number(t->text, &n, &w, &u)) return safe_val_unknown();
        return safe_val_int(n, n, w, u, 1);
    }
    if (t->kind == SAFE_ST_STRING) {
        p->idx++;
        SafeVal v = safe_val_unknown();
        v.kind = SAFE_V_PTR; v.ptr_state = SAFE_P_LITERAL; v.width = 64; v.nonzero = 1;
        v.ptr_elem_bytes = 1; v.ptr_elem_align = 1; v.ptr_base_align = 1;
        snprintf(v.ptr_type, sizeof(v.ptr_type), "const char");
        return v;
    }
    if (t->kind == SAFE_ST_CHAR) {
        const char *s = t->text; size_t n = strlen(s); long line = t->line; p->idx++;
        if (n >= 3 && s[0] == '\'' && s[n - 1] == '\'') {
            int val = (unsigned char)s[1];
            if (s[1] == '\\' && n >= 4) {
                if (s[2] == 'n') val = '\n'; else if (s[2] == 't') val = '\t';
                else if (s[2] == 'r') val = '\r'; else if (s[2] == '0') val = 0;
                else if (s[2] == '\\') val = '\\'; else if (s[2] == '\'') val = '\'';
            }
            return safe_val_int(val, val, 32, 0, 1);
        }
        safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "character literal cannot be decoded");
        return safe_val_unknown();
    }
    if (!strcmp(t->text, "(")) {
        if (p->idx + 1 < p->end && p->ctx->tokens->items[p->idx + 1].kind == SAFE_ST_IDENT &&
            safe_is_type_word(p->ctx->tokens->items[p->idx + 1].text)) {
            SafeVal v;
            if (safe_c_cast(p, &v)) return v;
        }
        p->idx++;
        SafeVal v = safe_eval_expr_prec(p, 0);
        if (p->idx < p->end && !strcmp(p->ctx->tokens->items[p->idx].text, ")")) p->idx++;
        else safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", t->line, "missing closing parenthesis");
        return v;
    }
    if (!strcmp(t->text, "true")) { p->idx++; return safe_bool_val(1, 1); }
    if (!strcmp(t->text, "false")) { p->idx++; return safe_bool_val(1, 0); }
    if (t->kind == SAFE_ST_IDENT && !strcmp(t->text, "null")) { p->idx++; return safe_val_null(); }
    if (t->kind == SAFE_ST_IDENT && !strcmp(t->text, "undefined")) { p->idx++; return safe_val_uninit(); }
    if (t->kind == SAFE_ST_IDENT) {
        char name[128];
        snprintf(name, sizeof(name), "%s", t->text);
        long line = t->line;
        p->idx++;
        if (!strcmp(name, "sizeof")) return safe_eval_sizeof_primary(p, line);
        if (!strcmp(name, "@as") && p->idx < p->end && !strcmp(p->ctx->tokens->items[p->idx].text, "(")) {
            size_t close = safe_match_delim(p->ctx->tokens, p->idx, p->end);
            if (close == SIZE_MAX) { safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unterminated @as"); return safe_val_unknown(); }
            p->idx++;
            TkBuf ts; tk_buf_init(&ts);
            while (p->idx < close && strcmp(p->ctx->tokens->items[p->idx].text, ",")) {
                if (ts.len) tk_buf_putc(&ts, ' ');
                tk_buf_puts(&ts, p->ctx->tokens->items[p->idx].text);
                p->idx++;
            }
            if (p->idx < close) p->idx++;
            SafeVal v = safe_eval_expr_prec(p, 0);
            if (p->idx < close) p->idx = close;
            p->idx = close + 1;
            char canon[64] = ""; int is_ptr = 0, w = 0, u = 0;
            if (safe_type_from_text(ts.data ? ts.data : "", p->ctx->lang, canon, sizeof(canon), &is_ptr, &w, &u)) {
                if (is_ptr) {
                    if (v.kind == SAFE_V_PTR) {
                        snprintf(v.ptr_type, sizeof(v.ptr_type), "%s", canon);
                        int w2 = 0, u2 = 0; char c2[64] = ""; int p2 = 0;
                        if (safe_type_from_text(canon, p->ctx->lang, c2, sizeof(c2), &p2, &w2, &u2) && !p2) {
                            v.ptr_elem_bytes = w2 / 8; v.ptr_elem_align = v.ptr_elem_bytes;
                        }
                    } else if (v.kind == SAFE_V_INT && v.range_known && v.lo == 0 && v.hi == 0) v = safe_val_null();
                    else safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unsupported @as pointer conversion");
                } else if (v.kind == SAFE_V_INT || v.kind == SAFE_V_UNINIT) {
                    v = safe_convert_num(p->ctx, v, w, u, 1, line, "@as conversion");
                } else safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unsupported @as conversion");
            } else safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unsupported @as type");
            tk_buf_free(&ts);
            return v;
        }
        if (p->idx < p->end && !strcmp(p->ctx->tokens->items[p->idx].text, "(")) {
            return safe_eval_call(p, name, line);
        }
        int vi = safe_var_find(p->state, name);
        if (vi < 0) {
            TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "identifier %s has no local symbolic value", name);
            safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, d.data); tk_buf_free(&d);
            return safe_val_unknown();
        }
        return p->state->vars[vi].val;
    }
    p->idx++;
    return safe_val_unknown();
}

static SafeVal safe_eval_unary(ExprP *p) {
    if (p->idx >= p->end) return safe_val_unknown();
    const SafeTok *t = &p->ctx->tokens->items[p->idx];
    if (!strcmp(t->text, "(")) {
        SafeVal v;
        if (safe_c_cast(p, &v)) return v;
    }
    SafeVal updated;
    if (safe_eval_update_ext(p, &updated)) return updated;
    if (!strcmp(t->text, "-") || !strcmp(t->text, "!") || !strcmp(t->text, "~") ||
        !strcmp(t->text, "&") || !strcmp(t->text, "*")) {
        char op[4]; snprintf(op, sizeof(op), "%s", t->text); long line = t->line; p->idx++;
        SafeVal v = safe_eval_unary(p);
        if (!strcmp(op, "!")) {
            int truth = safe_val_truth(&v);
            return safe_bool_val(truth >= 0, truth <= 0);
        }
        if (!strcmp(op, "&")) {
            if (p->idx >= 1 && p->ctx->tokens->items[p->idx - 1].kind == SAFE_ST_IDENT) {
                const char *vn = p->ctx->tokens->items[p->idx - 1].text;
                SafeVal r = safe_val_unknown();
                r.kind = SAFE_V_PTR; r.ptr_state = SAFE_P_STACK; r.res_id = -1;
                r.stack_name = tk_strdup(vn);
                return r;
            }
            safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "address-of operand is not a simple local variable");
            return safe_val_unknown();
        }
        if (!strcmp(op, "*")) {
            SafeVal z = safe_val_int(0, 0, 32, 1, 1);
            safe_access(p->ctx, p->state, &v, &z, 0, line, "unary dereference");
            return safe_val_unknown();
        }
        if (v.kind != SAFE_V_INT) return v;
        if (!strcmp(op, "-")) {
            if (v.range_known && v.lo == v.hi) return safe_convert_num(p->ctx, safe_val_int(-v.lo, -v.lo, 64, 0, 1), v.width, v.is_unsigned, 0, line, "negation");
            return safe_val_int(0, 0, v.width, v.is_unsigned, 0);
        }
        if (!strcmp(op, "~")) {
            if (v.range_known && v.lo == v.hi) return safe_val_int(~v.lo, ~v.lo, v.width, v.is_unsigned, 1);
            return safe_val_int(0, 0, v.width, v.is_unsigned, 0);
        }
        return v;
    }
    /* postfix indexing */
    SafeVal v = safe_eval_primary(p);
    while (p->idx < p->end && !strcmp(p->ctx->tokens->items[p->idx].text, "[")) {
        long line = p->ctx->tokens->items[p->idx].line;
        int width = 0, unsg = 0, isp = 0; char canon[64] = "";
        if (v.kind == SAFE_V_PTR && v.ptr_type[0]) safe_type_from_text(v.ptr_type, 0, canon, sizeof(canon), &isp, &width, &unsg);
        size_t open = p->idx;
        p->idx++;
        SafeVal index = safe_eval_expr_prec(p, 0);
        if (p->idx < p->end && !strcmp(p->ctx->tokens->items[p->idx].text, "]")) p->idx++;
        else { safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unterminated index expression"); break; }
        (void)open;
        safe_access(p->ctx, p->state, &v, &index, 0, line, "indexed read");
        SafeVal elem = safe_val_unknown();
        if (safe_array_index_read(p->ctx, p->state, &v, &index, line, &elem)) v = elem;
        else v = width > 0 ? safe_val_int(0, 0, width, unsg, 0) : safe_val_unknown();
    }
    return safe_eval_members_ext(p, v);
}

static int safe_prec(const char *op) {
    if (!strcmp(op, "||")) return 1;
    if (!strcmp(op, "&&")) return 2;
    if (!strcmp(op, "|")) return 3;
    if (!strcmp(op, "^")) return 4;
    if (!strcmp(op, "&")) return 5;
    if (!strcmp(op, "==") || !strcmp(op, "!=")) return 6;
    if (!strcmp(op, "<") || !strcmp(op, "<=") || !strcmp(op, ">") || !strcmp(op, ">=")) return 7;
    if (!strcmp(op, "<<") || !strcmp(op, ">>")) return 8;
    if (!strcmp(op, "+") || !strcmp(op, "-")) return 9;
    if (!strcmp(op, "*") || !strcmp(op, "/") || !strcmp(op, "%")) return 10;
    return -1;
}

SafeVal safe_eval_expr_prec(ExprP *p, int min_prec) {
    if (++p->ctx->steps > p->ctx->budget) {
        if (!p->ctx->has_gap) safe_gap(p->ctx, "TK.ANALYSIS.BUDGET", p->ctx->tokens->items[p->idx < p->end ? p->idx : p->end - 1].line,
                                        "analysis budget exhausted in expression evaluation");
        return safe_val_unknown();
    }
    SafeVal lhs = safe_eval_unary(p);
    while (p->idx < p->end) {
        const SafeTok *t = &p->ctx->tokens->items[p->idx];
        if (t->kind != SAFE_ST_PUNCT) break;
        int prec = safe_prec(t->text);
        if (prec < min_prec) break;
        char op[4]; snprintf(op, sizeof(op), "%s", t->text); long line = t->line; p->idx++;
        SafeVal rhs;
        if (!strcmp(op, "&&") || !strcmp(op, "||")) {
            int lt = safe_val_truth(&lhs);
            if ((!strcmp(op, "&&") && lt == 0) || (!strcmp(op, "||") && lt == 1)) {
                /* Skip the entire unevaluated operand, including nested calls.
                   Running a copied parser would still mutate the shared state. */
                while (p->idx < p->end) {
                    const SafeTok *x = &p->ctx->tokens->items[p->idx];
                    if (x->kind == SAFE_ST_PUNCT) {
                        if (!strcmp(x->text, "(") || !strcmp(x->text, "[")) {
                            size_t end = safe_match_delim(p->ctx->tokens,p->idx,p->end);
                            if (end == SIZE_MAX) {
                                safe_gap(p->ctx,"TK.ANALYSIS.PARSE",line,"unbalanced skipped operand");
                                p->idx = p->end; break;
                            }
                            p->idx = end + 1; continue;
                        }
                        if (!strcmp(x->text,",") || !strcmp(x->text,")") ||
                            !strcmp(x->text,"]") || !strcmp(x->text,"?") ||
                            !strcmp(x->text,":") || safe_prec(x->text) == 1 ||
                            (prec == 2 && !strcmp(x->text,"&&"))) break;
                    }
                    ++p->idx;
                }
                lhs = safe_bool_val(1, !strcmp(op, "||"));
                continue;
            }
            rhs = safe_eval_expr_prec(p, prec + 1);
            lhs = safe_binary_num(p->ctx, op, line, lhs, rhs);
            continue;
        }
        rhs = safe_eval_expr_prec(p, prec + 1);
        lhs = safe_binary_num(p->ctx, op, line, lhs, rhs);
    }
    return lhs;
}
