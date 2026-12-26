#include "abi_internal.h"

static int abi_target_in_closure(const TkJson *targets, const char *from, const char *to,
                                 int *seen, size_t depth) {
    if (!from || !to || depth > 64) return 0;
    if (!strcmp(from, to)) return 1;
    if (!targets || targets->kind != TK_JSON_OBJECT) return 0;
    const TkJson *t = tk_json_get(targets, from);
    if (!t) return 0;
    const TkJson *links = tk_json_get(t, "links");
    for (size_t i = 0; links && links->kind == TK_JSON_ARRAY && i < links->as.array.len; ++i) {
        if (links->as.array.items[i]->kind != TK_JSON_STRING) continue;
        const char *link = links->as.array.items[i]->as.string.data;
        (void)seen;
        if (abi_target_in_closure(targets, link, to, seen, depth + 1)) return 1;
    }
    return 0;
}

static int abi_pair_exists(const TkJson *pairs, const TkJson *pair) {
    for (size_t i = 0; i < pairs->as.array.len; ++i) {
        const TkJson *p = pairs->as.array.items[i];
        const char *keys[] = {"direction", "symbol", "c_file", "c_line", "z_file", "z_line"};
        int same = 1;
        for (size_t k = 0; k < 6; ++k) {
            const TkJson *a = tk_json_get(p, keys[k]);
            const TkJson *b = tk_json_get(pair, keys[k]);
            if (!a || !b) { same = 0; break; }
            if (a->kind == TK_JSON_STRING && b->kind == TK_JSON_STRING) {
                if (strcmp(a->as.string.data, b->as.string.data)) same = 0;
            } else if (a->kind == TK_JSON_INT && b->kind == TK_JSON_INT) {
                if (a->as.integer != b->as.integer) same = 0;
            } else same = 0;
        }
        if (same) return 1;
    }
    return 0;
}

static TkJson *abi_make_pair(const TkJson *config, const char *symbol, const char *direction,
                             const char *ct, const char *cf, long long cl, const char *ctype,
                             int cv, int cdef, const char *zt, const char *zf, long long zl,
                             const char *zsig, int zflags) {
    (void)config;
    TkJson *p = tk_json_new_object(15);
    if (!p) return NULL;
    tk_json_object_set_z(p, "symbol", symbol);
    tk_json_object_set_z(p, "direction", direction);
    tk_json_object_set_z(p, "c_target", ct); tk_json_object_set_z(p, "c_file", cf);
    tk_json_object_set_int(p, "c_line", cl); tk_json_object_set_z(p, "c_type", ctype);
    tk_json_object_set_bool(p, "c_variadic", cv); tk_json_object_set_bool(p, "c_definition", cdef);
    tk_json_object_set_z(p, "z_target", zt); tk_json_object_set_z(p, "z_file", zf);
    tk_json_object_set_int(p, "z_line", zl); tk_json_object_set_z(p, "z_signature", zsig);
    tk_json_object_set_int(p, "z_flags", zflags);
    tk_json_object_set_z(p, "status", "INCOMPLETE");
    tk_json_object_set_z(p, "detail", "");
    return p;
}

static void abi_pair_check(const TkJson *pair, const TkJson *layouts, TkJson *pairs,
                           TkFindings *findings) {
    TkJson *copy = tk_json_deep_copy(pair);
    TkBuf detail; tk_buf_init(&detail);
    int status = TK_INCOMPLETE;
    const char *rule = "TK.ABI.GAP";
    if (!strcmp(tk_json_get_str(pair, "direction", ""), "C-calls-Zig")) {
        AbiSig c, z;
        int co = abi_parse_c_sig(tk_json_get_str(pair, "c_type", ""),
                                 tk_json_get_bool(pair, "c_variadic", 0), &c);
        int zo = abi_parse_zig_sig(tk_json_get_str(pair, "z_signature", ""), &z);
        if (!co) { status = TK_INCOMPLETE; rule = "TK.ABI.GAP"; tk_buf_puts(&detail, c.error); }
        else if (!zo) { status = TK_INCOMPLETE; rule = "TK.ABI.GAP"; tk_buf_puts(&detail, z.error); }
        else {
            int r = abi_compare_signature(&c, &z, layouts, &detail);
            if (r == 0) { status = TK_PASSED; rule = NULL; }
            else if (r == 1) { status = TK_VIOLATED; rule = "TK.ABI.MISMATCH"; }
            else {
                status = TK_INCOMPLETE;
                rule = (strstr(detail.data ? detail.data : "", "variadic") ||
                        strstr(detail.data ? detail.data : "", "calling convention")) ?
                       "TK.ABI.UNSUPPORTED" : "TK.ABI.GAP";
            }
        }
        abi_sig_free(&c); abi_sig_free(&z);
    } else {
        AbiSig c, z;
        int co = abi_parse_c_sig(tk_json_get_str(pair, "c_type", ""),
                                 tk_json_get_bool(pair, "c_variadic", 0), &c);
        int zo = abi_parse_zig_sig(tk_json_get_str(pair, "z_signature", ""), &z);
        if (!co) { status = TK_INCOMPLETE; rule = "TK.ABI.GAP"; tk_buf_puts(&detail, c.error); }
        else if (!zo) { status = TK_INCOMPLETE; rule = "TK.ABI.GAP"; tk_buf_puts(&detail, z.error); }
        else {
            int r = abi_compare_signature(&c, &z, layouts, &detail);
            if (r == 0) { status = TK_PASSED; rule = NULL; }
            else if (r == 1) { status = TK_VIOLATED; rule = "TK.ABI.MISMATCH"; }
            else {
                status = TK_INCOMPLETE;
                rule = (strstr(detail.data ? detail.data : "", "variadic") ||
                        strstr(detail.data ? detail.data : "", "calling convention")) ?
                       "TK.ABI.UNSUPPORTED" : "TK.ABI.GAP";
            }
        }
        abi_sig_free(&c); abi_sig_free(&z);
    }
    tk_json_object_set_z(copy, "status", tk_status_name(status));
    tk_json_object_set_z(copy, "detail", detail.data ? detail.data : "");
    tk_json_array_push(pairs, copy);
    if (rule) {
        TkBuf d; tk_buf_init(&d);
        const char *sym = tk_json_get_str(pair, "symbol", "");
        tk_buf_printf(&d, "%s: %s", sym, detail.data ? detail.data : "ABI comparison incomplete");
        tk_findings_add(findings, status, rule, tk_json_get_str(pair, "c_file", "truekeel.json"),
                        tk_json_get_int(pair, "c_line", -1), NULL, d.data);
        tk_buf_free(&d);
    }
    tk_buf_free(&detail);
}

TkJson *abi_collect_pairs(const char *root, const TkJson *config, const TkJson *ws,
                                 const TkJson *layouts, TkFindings *findings) {
    (void)root;
    TkJson *pairs = tk_json_new_array(0);
    const TkJson *units = tk_json_get(ws, "units");
    const TkJson *targets = tk_json_get(config, "targets");
    if (!pairs || !units || units->kind != TK_JSON_OBJECT) return pairs;
    // C declarations calling linked Zig exports.
    for (size_t ui = 0; ui < units->as.object.len; ++ui) {
        const TkJson *cu = units->as.object.members[ui].value;
        if (strcmp(tk_json_get_str(cu, "language", ""), "C")) continue;
        const char *ctarget = tk_json_get_str(cu, "target", "");
        const TkJson *decls = tk_json_get(cu, "declarations");
        for (size_t di = 0; decls && decls->kind == TK_JSON_ARRAY && di < decls->as.array.len; ++di) {
            const TkJson *decl = decls->as.array.items[di];
            if (strcmp(tk_json_get_str(decl, "kind", ""), "FunctionDecl")) continue;
            if (tk_json_get_bool(decl, "definition", 0)) continue;
            const char *symbol = tk_json_get_str(decl, "name", "");
            const TkJson *matches[8]; size_t match_count = 0;
            for (size_t zi = 0; zi < units->as.object.len; ++zi) {
                const TkJson *zu = units->as.object.members[zi].value;
                if (strcmp(tk_json_get_str(zu, "language", ""), "Zig")) continue;
                const char *ztarget = tk_json_get_str(zu, "target", "");
                if (!abi_target_in_closure(targets, ctarget, ztarget, NULL, 0)) continue;
                const TkJson *nodes = tk_json_get(zu, "nodes");
                for (size_t ni = 0; nodes && nodes->kind == TK_JSON_ARRAY && ni < nodes->as.array.len; ++ni) {
                    const TkJson *node = nodes->as.array.items[ni];
                    if (strcmp(tk_json_get_str(node, "kind", ""), "function") ||
                        strcmp(tk_json_get_str(node, "name", ""), symbol)) continue;
                    if (!(tk_json_get_int(node, "flags", 0) & 2)) continue;
                    int dup = 0;
                    for (size_t m = 0; m < match_count; ++m) {
                        const TkJson *o = matches[m];
                        if (!strcmp(tk_json_get_str(o, "file", ""), tk_json_get_str(node, "file", "")) &&
                            tk_json_get_int(o, "line", -1) == tk_json_get_int(node, "line", -2) &&
                            !strcmp(ztarget, tk_json_get_str(o, "__target", ""))) dup = 1;
                    }
                    if (!dup && match_count < 8) {
                        TkJson *n = tk_json_deep_copy(node);
                        tk_json_object_set_z(n, "__target", ztarget);
                        matches[match_count++] = n;
                    }
                }
            }
            if (match_count > 1) {
                TkBuf d; tk_buf_init(&d);
                tk_buf_printf(&d, "symbol %s has multiple Zig providers; unique match required", symbol);
                tk_proj_finding(findings, TK_INCOMPLETE, "TK.ABI.AMBIGUOUS", "truekeel.json", d.data);
                tk_buf_free(&d);
            } else if (match_count == 1) {
                const TkJson *zn = matches[0];
                TkJson *pair = abi_make_pair(config, symbol, "C-calls-Zig", ctarget,
                    tk_json_get_str(decl, "file", ""), tk_json_get_int(decl, "line", -1),
                    tk_json_get_str(decl, "type", ""), tk_json_get_bool(decl, "variadic", 0),
                    0, tk_json_get_str(zn, "__target", ""), tk_json_get_str(zn, "file", ""),
                    tk_json_get_int(zn, "line", -1), tk_json_get_str(zn, "signature", ""),
                    (int)tk_json_get_int(zn, "flags", 0));
                if (pair && !abi_pair_exists(pairs, pair)) {
                    tk_json_array_push(pairs, pair);
                } else tk_json_free(pair);
            }
            for (size_t m = 0; m < match_count; ++m) tk_json_free((TkJson *)matches[m]);
        }
    }
    // Zig externs calling C definitions.
    for (size_t zi = 0; zi < units->as.object.len; ++zi) {
        const TkJson *zu = units->as.object.members[zi].value;
        if (strcmp(tk_json_get_str(zu, "language", ""), "Zig")) continue;
        const char *ztarget = tk_json_get_str(zu, "target", "");
        const TkJson *nodes = tk_json_get(zu, "nodes");
        for (size_t ni = 0; nodes && nodes->kind == TK_JSON_ARRAY && ni < nodes->as.array.len; ++ni) {
            const TkJson *zn = nodes->as.array.items[ni];
            if (strcmp(tk_json_get_str(zn, "kind", ""), "function") ||
                !(tk_json_get_int(zn, "flags", 0) & 4)) continue;
            const char *symbol = tk_json_get_str(zn, "name", "");
            const TkJson *matches[8]; size_t match_count = 0;
            for (size_t ui = 0; ui < units->as.object.len; ++ui) {
                const TkJson *cu = units->as.object.members[ui].value;
                if (strcmp(tk_json_get_str(cu, "language", ""), "C")) continue;
                const char *ctarget = tk_json_get_str(cu, "target", "");
                if (!abi_target_in_closure(targets, ztarget, ctarget, NULL, 0)) continue;
                const TkJson *decls = tk_json_get(cu, "declarations");
                for (size_t di = 0; decls && decls->kind == TK_JSON_ARRAY && di < decls->as.array.len; ++di) {
                    const TkJson *decl = decls->as.array.items[di];
                    if (strcmp(tk_json_get_str(decl, "kind", ""), "FunctionDecl") ||
                        strcmp(tk_json_get_str(decl, "name", ""), symbol) ||
                        !tk_json_get_bool(decl, "definition", 0)) continue;
                    int dup = 0;
                    for (size_t m = 0; m < match_count; ++m) {
                        const TkJson *o = matches[m];
                        if (!strcmp(tk_json_get_str(o, "file", ""), tk_json_get_str(decl, "file", "")) &&
                            tk_json_get_int(o, "line", -1) == tk_json_get_int(decl, "line", -2) &&
                            !strcmp(ctarget, tk_json_get_str(o, "__target", ""))) dup = 1;
                    }
                    if (!dup && match_count < 8) {
                        TkJson *d = tk_json_deep_copy(decl);
                        tk_json_object_set_z(d, "__target", ctarget);
                        matches[match_count++] = d;
                    }
                }
            }
            if (match_count > 1) {
                TkBuf d; tk_buf_init(&d);
                tk_buf_printf(&d, "symbol %s has multiple C providers; unique match required", symbol);
                tk_proj_finding(findings, TK_INCOMPLETE, "TK.ABI.AMBIGUOUS", "truekeel.json", d.data);
                tk_buf_free(&d);
            } else if (match_count == 1) {
                const TkJson *cd = matches[0];
                TkJson *pair = abi_make_pair(config, symbol, "Zig-calls-C",
                    tk_json_get_str(cd, "__target", ""), tk_json_get_str(cd, "file", ""),
                    tk_json_get_int(cd, "line", -1), tk_json_get_str(cd, "type", ""),
                    tk_json_get_bool(cd, "variadic", 0), 1, ztarget,
                    tk_json_get_str(zn, "file", ""), tk_json_get_int(zn, "line", -1),
                    tk_json_get_str(zn, "signature", ""), (int)tk_json_get_int(zn, "flags", 0));
                if (pair && !abi_pair_exists(pairs, pair)) tk_json_array_push(pairs, pair);
                else tk_json_free(pair);
            }
            for (size_t m = 0; m < match_count; ++m) tk_json_free((TkJson *)matches[m]);
        }
    }
    // Compare every pair now that measured layouts are available.
    TkJson *checked = tk_json_new_array(pairs->as.array.len);
    for (size_t i = 0; i < pairs->as.array.len; ++i)
        abi_pair_check(pairs->as.array.items[i], layouts, checked, findings);
    tk_json_free(pairs);
    return checked;
}
