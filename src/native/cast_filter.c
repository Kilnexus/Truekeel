#include "tk_internal.h"

static int cf_inside(const char *file, const char *root) {
    size_t n = strlen(root); size_t i = 0;
    for (; i < n && file[i]; ++i) {
        unsigned char a = (unsigned char)file[i], b = (unsigned char)root[i];
        if (a == '\\' || a == '/') a = '/';
        if (b == '\\' || b == '/') b = '/';
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
        if (a != b) return 0;
    }
    if (i < n) return 0;
    return file[i] == 0 || file[i] == '\\' || file[i] == '/';
}

static int cf_decode(const char *s, size_t n, char *out, size_t cap) {
    size_t w = 0;
    for (size_t i = 0; i < n && w + 1 < cap; ++i) {
        char c = s[i];
        if (c == '\\' && i + 1 < n) {
            char e = s[++i];
            if (e == 'n') c = '\n'; else if (e == 't') c = '\t'; else if (e == 'r') c = '\r';
            else if (e == 'u' && i + 4 < n) {
                unsigned v = 0; int ok = 1;
                for (int k = 1; k <= 4; ++k) { char h = s[i + k]; int d = h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1; if (d < 0) { ok = 0; break; } v = v * 16 + (unsigned)d; }
                if (ok) { i += 4; c = v < 128 ? (char)v : '?'; } else c = '\\';
            } else c = e;
        }
        out[w++] = c;
    }
    out[w] = 0; return (int)w;
}

/* Clang dumps the complete system-header AST as JSON; for Windows headers this
   can exceed hundreds of megabytes per unit. Linear-filter only top-level
   declarations associated with the project root before allocating the DOM. */
char *tk_c_ast_filter_project(const char *text, size_t len, const char *root_full) {
    char *raw = tk_malloc(len + 1); if (!raw) return NULL;
    memcpy(raw, text ? text : "", len); raw[len] = 0;
    const char *key = strstr(raw, "\"inner\"");
    if (!key) return raw;
    const char *p = strchr(key + 7, '['); if (!p) return raw;
    const char *limit = raw + len, *end_array = NULL;
    /* Root AST ends with the matching top-level bracket; scan top-level members directly. */
    ++p; TkBuf out; tk_buf_init(&out);
    tk_buf_puts(&out, "{\"kind\":\"TranslationUnitDecl\",\"inner\":[");
    char last[1600] = ""; int last_in = 0, wrote = 0;
    while (p < limit) {
        while (p < limit && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',')) ++p;
        if (p >= limit || *p == ']') { end_array = p; break; }
        if (*p != '{') break;
        const char *start = p; int depth = 0, instr = 0, esc = 0;
        while (p < limit) {
            char c = *p++;
            if (instr) { if (esc) esc = 0; else if (c == '\\') esc = 1; else if (c == '"') instr = 0; continue; }
            if (c == '"') { instr = 1; continue; }
            if (c == '{') ++depth; else if (c == '}' && --depth == 0) break;
        }
        if (depth != 0) break;
        const char *obj_end = p;
        int relevant = 0; char this_file[1600]; snprintf(this_file, sizeof(this_file), "%s", last);
        const char *q = start;
        /* Only inspect declaration header metadata (loc/range); nested system
           declarations can themselves contain references to project files. */
        const char *meta_end = obj_end;
        for (const char *s = start; s + 9 <= obj_end; ++s)
            if (!memcmp(s, "\"inner\"", 7)) { const char *c = s + 7; while (c < obj_end && *c != ':') ++c; if (c < obj_end) { meta_end = c + 1; break; } }
        while (q + 8 < meta_end) {
            const char *f = NULL;
            for (const char *s = q; s + 6 <= meta_end; ++s) if (!memcmp(s, "\"file\"", 6)) { f = s; break; }
            if (!f) break;
            const char *c = f + 6; while (c < obj_end && (*c == ' ' || *c == '\t' || *c == '\n' || *c == '\r')) ++c;
            if (c >= meta_end || *c != ':') { q = f + 6; continue; }
            ++c; while (c < obj_end && (*c == ' ' || *c == '\t' || *c == '\n' || *c == '\r')) ++c;
            if (c >= meta_end || *c != '"') { q = f + 6; continue; }
            const char *vs = ++c; while (c < meta_end) { if (*c == '\\') { c += 2; continue; } if (*c == '"') break; ++c; }
            if (c >= meta_end) break;
            /* A file directly under "includedFrom" identifies an enclosing header, not this decl. */
            int is_included_from = 0;
            const char *b = f - 1; while (b >= start && (*b == ' ' || *b == '\t' || *b == '\n' || *b == '\r')) --b;
            if (b >= start && *b == '{') {
                --b; while (b >= start && (*b == ' ' || *b == '\t' || *b == '\n' || *b == '\r')) --b;
                if (b >= start && *b == ':') {
                    --b; while (b >= start && (*b == ' ' || *b == '\t' || *b == '\n' || *b == '\r')) --b;
                    if (b >= start && *b == '"') {
                        const char *qe = b--; while (b >= start && *b != '"') --b;
                        if (b >= start && (size_t)(qe - b - 1) == 12 && !memcmp(b + 1, "includedFrom", 12)) is_included_from = 1;
                    }
                }
            }
            if (!is_included_from) {
                cf_decode(vs, (size_t)(c - vs), this_file, sizeof(this_file));
                last_in = cf_inside(this_file, root_full) ? 1 : 0;
                snprintf(last, sizeof(last), "%s", this_file);
            }
            q = c + 1;
        }
        relevant = last_in;
        if (relevant) {
            if (wrote) tk_buf_putc(&out, ',');
            tk_buf_append(&out, start, (size_t)(obj_end - start));
            wrote = 1;
        }
        if (end_array) break;
    }
    tk_buf_puts(&out, "]}");
    if (!wrote || !out.data) { tk_buf_free(&out); return raw; }
    free(raw);
    return out.data;
}
