#include "safe_internal.h"

typedef struct SafeMacro { char *name, *value; } SafeMacro;
typedef struct SafeMacSet { SafeMacro items[128]; size_t len; } SafeMacSet;
static TkBuf *g_pp_decl;

static void pp_trim(char *s) {
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\r' || s[n - 1] == '\n' || s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0;
    size_t i = 0; while (s[i] == ' ' || s[i] == '\t') ++i;
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

static int pp_ident(int c) { return isalnum((unsigned char)c) || c == '_'; }

static void pp_put_macro(SafeMacSet *set, const char *name, const char *value) {
    for (size_t i = 0; i < set->len; ++i)
        if (!strcmp(set->items[i].name, name)) { free(set->items[i].value); set->items[i].value = tk_strdup(value); return; }
    if (set->len >= sizeof(set->items) / sizeof(set->items[0])) return;
    set->items[set->len].name = tk_strdup(name);
    set->items[set->len].value = tk_strdup(value);
    set->len++;
}

static int pp_find(const SafeMacSet *set, const char *name) {
    for (size_t i = 0; i < set->len; ++i) if (!strcmp(set->items[i].name, name)) return (int)i;
    return -1;
}


static void pp_collect_text(const char *root, const char *rel, const char *data, SafeMacSet *set, int depth) {
    const char *p = data;
    while (*p) {
        const char *eol = strchr(p, '\n'); size_t n = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024]; if (n >= sizeof(line)) n = sizeof(line) - 1;
        memcpy(line, p, n); line[n] = 0; char *s = line; while (*s == ' ' || *s == '\t') ++s;
        if (*s == '#') {
            ++s; while (*s == ' ' || *s == '\t') ++s;
            if (!strncmp(s, "include", 7)) {
                s += 7; while (*s == ' ' || *s == '\t') ++s;
                if (*s == '"') {
                    char *end = strchr(s + 1, '"');
                    if (end && depth < 8) {
                        *end = 0; const char *inc = s + 1; char *cand[4] = {NULL, NULL, NULL, NULL};
                        char *dir = NULL; size_t slash = strlen(rel); while (slash && rel[slash - 1] != '\\' && rel[slash - 1] != '/') --slash;
                        if (slash) { char tmp[512]; size_t dn = slash > sizeof(tmp) - 1 ? sizeof(tmp) - 1 : slash; memcpy(tmp, rel, dn); tmp[dn] = 0; dir = tk_path_join(root, tmp); }
                        cand[0] = tk_path_join(root, inc); if (dir) cand[1] = tk_path_join(dir, inc); cand[2] = tk_path_join(tk_path_join(root, "include"), inc);
                        { const char *sl = strchr(inc, '/'); if (sl) { char vp[512]; size_t fn = (size_t)(sl - inc); snprintf(vp, sizeof(vp), "vendor/%.*s/include/%s", (int)fn, inc, inc); cand[3] = tk_path_join(root, vp); } }
                        int found = 0;
                        for (int ci = 0; ci < 4; ++ci) {
                            if (cand[ci] && tk_path_is_file(cand[ci])) {
                                TkBuf hb; char he[128] = "";
                                if (tk_read_file(cand[ci], &hb, 2U * 1024U * 1024U, he, sizeof(he))) {
                                    char *hd = tk_calloc(hb.len + 1, 1);
                                    if (hd) { memcpy(hd, hb.data ? hb.data : "", hb.len); pp_collect_text(root, inc, hd, set, depth + 1); free(hd); }
                                    tk_buf_free(&hb);
                                }
                                found = 1; break;
                            }
                        }
                        if (!found) {
                            /* A configured copy generator is the actual producer of a generated include before it exists on disk. */
                            char *cfgp = tk_path_join(root, "truekeel.json"); char cerr[256] = "";
                            TkJson *cfg = cfgp ? tk_proj_read_json(cfgp, cerr, sizeof(cerr)) : NULL; free(cfgp);
                            const TkJson *gens = cfg ? tk_json_get(cfg, "generators") : NULL;
                            for (size_t gi = 0; gens && gens->kind == TK_JSON_ARRAY && gi < gens->as.array.len; ++gi) {
                                const TkJson *g = gens->as.array.items[gi];
                                const char *outp = tk_json_get_str(g, "output", ""), *from = tk_json_get_str(g, "from", "");
                                if (!strcmp(tk_json_get_str(g, "kind", ""), "copy") && !strcmp(outp, inc) && *from) {
                                    char *fp = tk_path_join(root, from);
                                    if (fp && tk_path_is_file(fp)) { TkBuf tb; char fe[256] = "";
                                        if (tk_read_file(fp, &tb, 2U * 1024U * 1024U, fe, sizeof(fe))) {
                                            char *td = tk_calloc(tb.len + 1, 1);
                                            if (td) { memcpy(td, tb.data ? tb.data : "", tb.len); pp_collect_text(root, inc, td, set, depth + 1); free(td); }
                                            tk_buf_free(&tb);
                                        }
                                    }
                                    free(fp); break;
                                }
                            }
                            if (cfg) tk_json_free(cfg);
                        }
                        for (int ci = 0; ci < 4; ++ci) free(cand[ci]); free(dir);
                    }
                }
            } else if (!strncmp(s, "define", 6) && (s[6] == ' ' || s[6] == '\t')) {
                s += 6; while (*s == ' ' || *s == '\t') ++s;
                char *name = s; while (pp_ident((unsigned char)*s)) ++s;
                if (s > name && *s != '(') {
                    char nm[128]; size_t nl = (size_t)(s - name); if (nl >= sizeof(nm)) nl = sizeof(nm) - 1;
                    memcpy(nm, name, nl); nm[nl] = 0; pp_trim(s);
                    if (*s) pp_put_macro(set, nm, s);
                }
            }
        }
        if (depth > 0 && g_pp_decl && *s != '#') { tk_buf_puts(g_pp_decl, line); tk_buf_putc(g_pp_decl, '\n'); }
        if (!eol) break; p = eol + 1;
    }
}

static void pp_expand_into(const SafeMacSet *set, const char *text, size_t len, TkBuf *out, int depth) {
    size_t i = 0;
    while (i < len) {
        char c = text[i];
        if (c == '"' || c == '\'') {
            char q = c; tk_buf_putc(out, text[i++]);
            while (i < len) { char d = text[i++]; tk_buf_putc(out, d); if (d == '\\' && i < len) { tk_buf_putc(out, text[i++]); continue; } if (d == q) break; }
            continue;
        }
        if (c == '/' && i + 1 < len && text[i + 1] == '/') {
            while (i < len && text[i] != '\n') tk_buf_putc(out, text[i++]);
            continue;
        }
        if (c == '/' && i + 1 < len && text[i + 1] == '*') {
            tk_buf_puts(out, "/*"); i += 2;
            while (i < len) { if (i + 1 < len && text[i] == '*' && text[i + 1] == '/') { tk_buf_puts(out, "*/"); i += 2; break; } tk_buf_putc(out, text[i++]); }
            continue;
        }
        if (isalpha((unsigned char)c) || c == '_') {
            size_t st = i++; while (i < len && pp_ident((unsigned char)text[i])) ++i;
            size_t n = i - st; char id[128]; if (n >= sizeof(id)) n = sizeof(id) - 1; memcpy(id, text + st, n); id[n] = 0;
            int mi = pp_find(set, id);
            if (mi < 0 && i < len && text[i] == '.' && i + 1 < len && (isalpha((unsigned char)text[i + 1]) || text[i + 1] == '_')) {
                size_t j = i + 1; while (j < len && pp_ident((unsigned char)text[j])) ++j;
                char dotted[260]; size_t dn = strlen(id); if (dn < 128 && dn + 1 + (j - i - 1) < sizeof(dotted)) {
                    memcpy(dotted, id, dn); dotted[dn] = '.'; memcpy(dotted + dn + 1, text + i + 1, j - i - 1);
                    dotted[dn + 1 + (j - i - 1)] = 0;
                    if ((mi = pp_find(set, dotted)) >= 0) i = j;
                }
            }
            if (mi >= 0 && depth < 8) pp_expand_into(set, set->items[mi].value, strlen(set->items[mi].value), out, depth + 1);
            else tk_buf_puts(out, id);
            continue;
        }
        tk_buf_putc(out, text[i++]);
    }
}

static void pp_collect_zig_constants(const char *root, SafeMacSet *set) {
    char *cp = tk_path_join(root, "truekeel.json"); char err[256] = "";
    TkJson *cfg = cp ? tk_proj_read_json(cp, err, sizeof(err)) : NULL; free(cp);
    const TkJson *targets = cfg ? tk_json_get(cfg, "targets") : NULL;
    for (size_t ti = 0; targets && targets->kind == TK_JSON_OBJECT && ti < targets->as.object.len; ++ti) {
        const TkJson *mods = tk_json_get(targets->as.object.members[ti].value, "modules");
        for (size_t mi = 0; mods && mods->kind == TK_JSON_OBJECT && mi < mods->as.object.len; ++mi) {
            const char *alias = mods->as.object.members[mi].key;
            const TkJson *mv = mods->as.object.members[mi].value;
            if (!mv || mv->kind != TK_JSON_STRING || !mv->as.string.data[0]) continue;
            const char *rel = mv->as.string.data;
            char *mp = tk_path_join(root, rel); TkBuf b;
            if (mp && tk_read_file(mp, &b, 2U * 1024U * 1024U, err, sizeof(err))) {
                const char *p = b.data ? b.data : "";
                while ((p = strstr(p, "pub const "))) {
                    p += 10; while (*p == ' ' || *p == '\t') ++p;
                    const char *ns = p; while (pp_ident((unsigned char)*p)) ++p;
                    if (p == ns) continue;
                    const char *eq = strchr(p, '='); if (!eq) break;
                    const char *semi = strchr(eq, ';'); if (!semi) break;
                    char val[128]; size_t vn = (size_t)(semi - (eq + 1)); if (vn >= sizeof(val)) vn = sizeof(val) - 1;
                    memcpy(val, eq + 1, vn); val[vn] = 0; pp_trim(val);
                    int numeric = val[0] != 0; for (size_t k = 0; val[k]; ++k) if (!isdigit((unsigned char)val[k]) && val[k] != '-') numeric = 0;
                    if (numeric) { char key[260]; snprintf(key, sizeof(key), "%.*s.%.*s", (int)strlen(alias), alias, (int)(p - ns), ns); pp_put_macro(set, key, val); }
                    p = semi + 1;
                }
                tk_buf_free(&b);
            }
            free(mp);
        }
    }
    if (cfg) tk_json_free(cfg);
}

int safe_preprocess(const char *root, const char *rel, const char *text, size_t len, TkBuf *out) {
    SafeMacSet set; memset(&set, 0, sizeof(set));
    /* C null pointer constant used by standard headers; real compilation/workspace
       checking still requires the declaration to exist in included headers. */
    pp_put_macro(&set, "NULL", "0");
    /* A manifest-free scan only consumes the explicitly inventoried files.
       Do not probe include search paths or generated files in that mode. */
    char *manifest = tk_path_join(root, "truekeel.json");
    if (manifest && tk_path_is_file(manifest)) {
        pp_collect_zig_constants(root, &set);
        g_pp_decl = out;
        pp_collect_text(root, rel, text, &set, 0);
    }
    free(manifest);
    g_pp_decl = NULL;
    const char *p = text, *end = text + len;
    while (p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        size_t n = eol ? (size_t)(eol - p) : (size_t)(end - p);
        const char *s = p; while (s < p + n && (*s == ' ' || *s == '\t')) ++s;
        if (s < p + n && *s == '#') { for (size_t k = 0; k < n; ++k) tk_buf_putc(out, ' '); }
        else pp_expand_into(&set, p, n, out, 0);
        if (eol) { tk_buf_putc(out, '\n'); p = eol + 1; } else break;
    }
    for (size_t i = 0; i < set.len; ++i) { free(set.items[i].name); free(set.items[i].value); }
    return 1;
}
