#include "safe_internal.h"
#include "safe_walk_internal.h"

/* Prepass is only useful for small functions whose summary can actually be
   consumed by the bounded local caller model. Restricting loops, aggregates
   with unsupported shapes, unknown calls and compound updates avoids
   re-analyzing the entire program graph for summaries that are never usable.
   Pointer parameters are allowed: the summary carries the whole-parameter
   effect proof (read/write/escape/release) for every exit. */
static int safe_prepass_candidate(const SafeTokens *t, const SafeFunc *fn) {
    size_t n = fn->body_end > fn->body_start ? fn->body_end - fn->body_start : 0;
    if (n == 0 || n > 200) return 0;
    for (size_t i = fn->body_start + 1; i < fn->body_end; ++i) {
        const SafeTok *x = &t->items[i];
        if (x->kind == SAFE_ST_IDENT) {
            if (!strcmp(x->text, "while") || !strcmp(x->text, "for") || !strcmp(x->text, "switch") ||
                !strcmp(x->text, "goto") || !strcmp(x->text, "defer")) return 0;
        } else if (x->kind == SAFE_ST_STRING || x->kind == SAFE_ST_CHAR) {
            return 0;
        } else if (!strcmp(x->text, "|=") || !strcmp(x->text, "&=")) return 0;
    }
    return 1;
}

static void sp_type_put(TkBuf *tb, const char *s) {
    if (!s || !*s) return;
    if (tb->len) tk_buf_putc(tb, ' ');
    tk_buf_puts(tb, s);
}

static TkJson *sp_signature(const SafeTokens *t, const SafeFunc *fn, int lang) {
    TkJson *sig = tk_json_new_object(5);
    TkJson *params = tk_json_new_array(0);
    int variadic = 0, count = 0;
    size_t start = fn->lparen + 1, end = fn->rparen;
    int empty_void = end == start + 1 && t->items[start].kind == SAFE_ST_IDENT &&
                     !strcmp(t->items[start].text, "void");
    if (end > start && !empty_void) {
        size_t part = start;
        int par = 0, sq = 0, br = 0;
        for (size_t i = start; i <= end; ++i) {
            int at_end = i == end;
            const char *s = at_end ? "," : t->items[i].text;
            int punct = !at_end && t->items[i].kind == SAFE_ST_PUNCT;
            if (punct && !strcmp(s, "(")) ++par;
            else if (punct && !strcmp(s, ")")) --par;
            else if (punct && !strcmp(s, "[")) ++sq;
            else if (punct && !strcmp(s, "]")) --sq;
            else if (punct && !strcmp(s, "{")) ++br;
            else if (punct && !strcmp(s, "}")) --br;
            if (!(at_end || (punct && !strcmp(s, ","))) || par || sq || br) continue;
            if (i == part) { part = i + 1; continue; }
            if (i == part + 3 && !strcmp(t->items[part].text, ".") &&
                !strcmp(t->items[part + 1].text, ".") && !strcmp(t->items[part + 2].text, ".")) {
                variadic = 1;
                part = i + 1;
                continue;
            }
            size_t name_i = SIZE_MAX, type_end = i;
            int array_param = 0;
            if (lang == 1) {
                for (size_t k = part; k < i; ++k)
                    if (!strcmp(t->items[k].text, ":")) {
                        if (k > part && t->items[k + 1].kind == SAFE_ST_IDENT) name_i = k + 1;
                        break;
                    }
                /* Zig is `name: type`; the name is before ':' and the type after. */
                size_t colon = SIZE_MAX;
                for (size_t k = part; k < i; ++k) if (!strcmp(t->items[k].text, ":")) { colon = k; break; }
                if (colon != SIZE_MAX) {
                    name_i = colon > part ? part : SIZE_MAX;
                    type_end = i;
                }
            } else {
                if (i - part >= 2 && t->items[i - 1].kind == SAFE_ST_PUNCT &&
                    !strcmp(t->items[i - 1].text, "]")) {
                    size_t open = SIZE_MAX;
                    int depth = 0;
                    for (size_t k = i; k > part; --k) {
                        const char *tk = t->items[k - 1].text;
                        if (!strcmp(tk, "]")) ++depth;
                        else if (!strcmp(tk, "[")) { if (--depth == 0) { open = k - 1; break; } }
                    }
                    if (open != SIZE_MAX) { array_param = 1; type_end = open; }
                }
                for (size_t k = type_end; k > part; --k) {
                    if (t->items[k - 1].kind == SAFE_ST_IDENT &&
                        !safe_is_type_start(t->items[k - 1].text)) { name_i = k - 1; break; }
                }
            }
            TkBuf tb; tk_buf_init(&tb);
            if (lang == 1) {
                size_t colon = SIZE_MAX;
                for (size_t k = part; k < i; ++k) if (!strcmp(t->items[k].text, ":")) { colon = k; break; }
                if (colon != SIZE_MAX) {
                    if (name_i != SIZE_MAX && name_i > part) {
                        for (size_t k = part; k < colon; ++k) sp_type_put(&tb, t->items[k].text);
                    }
                    size_t ts = colon + 1;
                    tb.len = 0; if (tb.data) tb.data[0] = 0;
                    for (size_t k = ts; k < i; ++k) sp_type_put(&tb, t->items[k].text);
                } else {
                    for (size_t k = part; k < i; ++k) sp_type_put(&tb, t->items[k].text);
                }
            } else {
                size_t stop = (name_i != SIZE_MAX && name_i < type_end) ? name_i : type_end;
                for (size_t k = part; k < stop; ++k) sp_type_put(&tb, t->items[k].text);
                if (array_param) sp_type_put(&tb, "[]");
            }
            const char *type = tb.data ? tb.data : "";
            int is_ptr = strchr(type, '*') != NULL || array_param;
            char canon[80] = ""; int tp = 0, width = 0, is_unsigned = 0;
            int ok = safe_type_from_text(type, lang, canon, sizeof(canon), &tp, &width, &is_unsigned);
            TkJson *p = tk_json_new_object(7);
            tk_json_object_set_int(p, "index", count++);
            tk_json_object_set_z(p, "name", name_i != SIZE_MAX && name_i < i ? t->items[name_i].text : "");
            tk_json_object_set_z(p, "type", type);
            tk_json_object_set_bool(p, "is_pointer", is_ptr);
            tk_json_object_set_int(p, "width", ok ? width : 0);
            tk_json_object_set_bool(p, "unsigned", ok ? is_unsigned : 0);
            tk_json_object_set_z(p, "canon", ok ? canon : "");
            tk_json_array_push(params, p);
            tk_buf_free(&tb);
            part = i + 1;
        }
    }
    tk_json_object_set_int(sig, "param_count", count);
    tk_json_object_set_bool(sig, "variadic", variadic);
    tk_json_object_set(sig, "params", params);
    /* Return type: tokens between the previous declaration boundary and the
       function name. Pointer-returning summaries are not consumed as scalar
       summaries, so the flag is part of signature matching. */
    size_t name_i = SIZE_MAX;
    for (size_t k = fn->lparen; k > 0; --k)
        if (t->items[k - 1].kind == SAFE_ST_IDENT && !strcmp(t->items[k - 1].text, fn->name)) {
            name_i = k - 1; break;
        }
    TkBuf rb; tk_buf_init(&rb);
    if (lang) {
        for (size_t k = fn->rparen + 1; k < fn->body_start; ++k) sp_type_put(&rb, t->items[k].text);
    } else if (name_i != SIZE_MAX) {
        size_t rs = name_i;
        while (rs > 0) {
            const char *prev = t->items[rs - 1].text;
            if (!strcmp(prev, ";") || !strcmp(prev, "}") || !strcmp(prev, "{")) break;
            --rs;
        }
        for (size_t k = rs; k < name_i; ++k) sp_type_put(&rb, t->items[k].text);
    }
    const char *rtype = rb.data ? rb.data : "";
    tk_json_object_set_z(sig, "return_type", rtype);
    tk_json_object_set_bool(sig, "return_pointer", strchr(rtype, '*') != NULL);
    tk_buf_free(&rb);
    return sig;
}

static TkJson *sp_round(const TkJson *previous, const char *root, const TkJson *source_list, const TkJson *providers,
                                const SafeEffectTable *effects, const TkJson *rec_summaries, long long budget) {
    TkJson *out = tk_json_new_array(0);
    for (size_t si = 0; source_list && source_list->kind == TK_JSON_ARRAY && si < source_list->as.array.len; ++si) {
        const TkJson *s = source_list->as.array.items[si];
        const char *abs = tk_json_get_str(s, "abs", ""), *rel = tk_json_get_str(s, "rel", ""), *target = tk_json_get_str(s, "target", "");
        int lang = (int)tk_json_get_int(s, "lang", 0);
        TkBuf raws; char re[256] = "";
        const char *expanded = tk_json_get_str(s,"expanded",NULL);
        if (!safe_source_content(abs,expanded,&raws,re,sizeof(re))) continue;
        SafeTokens rawtoks; memset(&rawtoks, 0, sizeof(rawtoks));
        SafeFunc *rawfs = NULL; size_t rawfn = 0;
        if (safe_tokenize(raws.data ? raws.data : "", raws.len, &rawtoks))
            safe_extract_functions(&rawtoks, lang, &rawfs, &rawfn);
        TkBuf pp; tk_buf_init(&pp);
        if (expanded) pp = raws;
        else { safe_preprocess(root, rel, raws.data ? raws.data : "", raws.len, &pp); tk_buf_free(&raws); }
        SafeTokens toks;
        if (safe_tokenize(pp.data ? pp.data : "", pp.len, &toks)) {
            toks.layouts = tk_json_get(s,"layouts");
            SafeFunc *fs = NULL; size_t fn = 0; safe_extract_functions(&toks, lang, &fs, &fn);
            for (size_t fi = 0; fi < fn; ++fi) {
                if (!safe_prepass_candidate(&toks, &fs[fi])) continue;
                TkJson *exits = NULL;
                fs[fi].file = tk_strdup(rel);
                int st = safe_summary_analyze(root, target, &toks, &fs[fi], effects, providers,
                                               rec_summaries, previous, budget, &exits);
                TkJson *e = tk_json_new_object(7);
                tk_json_object_set_z(e, "symbol", fs[fi].name); tk_json_object_set_z(e, "target", target);
                tk_json_object_set_z(e, "status", tk_status_name(st));
                tk_json_object_set(e, "exits", exits ? exits : tk_json_new_array(0));
                tk_json_object_set_z(e, "file", rel);
                long src_line = fs[fi].line;
                for (size_t ri = 0; ri < rawfn; ++ri)
                    if (!strcmp(rawfs[ri].name, fs[fi].name)) { src_line = rawfs[ri].line; break; }
                tk_json_object_set_int(e, "line", src_line);
                tk_json_object_set_z(e, "language", lang ? "Zig" : "C");
                tk_json_object_set(e, "signature", sp_signature(&toks, &fs[fi], lang));
                if (!lang && st == TK_PASSED) safe_field_plan(&toks, &fs[fi], e, previous, providers);
                tk_json_array_push(out, e);
            }
            safe_functions_free(fs, fn);
            safe_tokens_free(&toks);
        }
        tk_buf_free(&pp);
        if (rawfs) safe_functions_free(rawfs, rawfn);
        if (rawtoks.items) safe_tokens_free(&rawtoks);
    }
    return out;
}

/* Only the preceding, immutable generation can justify a nested effect.
   One leaf and one forwarding layer. Recursive SCCs use their own solver. */
TkJson *safe_build_fn_summaries(const char *root, const TkJson *sources, const TkJson *providers,
                                const SafeEffectTable *effects, const TkJson *rec, long long budget) {
    TkJson *leaves = sp_round(NULL, root, sources, providers, effects, rec, budget);
    for (size_t i = 0; i < leaves->as.array.len; ++i) {
        if (!tk_json_get(leaves->as.array.items[i], "field_effect")) continue;
        TkJson *out = sp_round(leaves, root, sources, providers, effects, rec, budget);
        tk_json_free(leaves);
        return out;
    }
    return leaves;
}
