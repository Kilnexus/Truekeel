#include "safe_internal.h"

static int safe_push_tok(SafeTokens *out, int kind, const char *s, size_t n, long line) {
    SafeTok *next = (SafeTok *)tk_realloc(out->items, (out->len + 1) * sizeof(SafeTok));
    if (!next) return 0;
    out->items = next;
    char *text = (char *)tk_malloc(n + 1);
    if (!text) return 0;
    memcpy(text, s, n);
    text[n] = 0;
    out->items[out->len].kind = kind;
    out->items[out->len].text = text;
    out->items[out->len].line = line;
    ++out->len;
    return 1;
}

int safe_tokenize(const char *text, size_t len, SafeTokens *out) {
    memset(out, 0, sizeof(*out));
    long line = 1;
    size_t i = 0;
    while (i < len) {
        char c = text[i];
        if (c == '\n') { ++line; ++i; continue; }
        if (isspace((unsigned char)c)) { ++i; continue; }
        if (c == '/' && i + 1 < len && text[i + 1] == '/') {
            while (i < len && text[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && i + 1 < len && text[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(text[i] == '*' && text[i + 1] == '/')) {
                if (text[i] == '\n') ++line;
                ++i;
            }
            i = i + 1 < len ? i + 2 : len;
            continue;
        }
        if (c == '#' ) {
            while (i < len && text[i] != '\n') ++i;
            continue;
        }
        if (c == '"' || c == '\'') {
            char quote = c;
            long start_line = line;
            size_t start = i++;
            while (i < len) {
                if (text[i] == '\\' && i + 1 < len) { ++i; i += 1; continue; }
                if (text[i] == '\n') ++line;
                if (text[i] == quote) { ++i; break; }
                ++i;
            }
            if (!safe_push_tok(out, quote == '"' ? SAFE_ST_STRING : SAFE_ST_CHAR,
                               text + start, i - start, start_line)) return 0;
            continue;
        }
        if (isalpha((unsigned char)c) || c == '_' || c == '@') {
            size_t start = i++;
            while (i < len && (isalnum((unsigned char)text[i]) || text[i] == '_' || text[i] == '@')) ++i;
            if (!safe_push_tok(out, SAFE_ST_IDENT, text + start, i - start, line)) return 0;
            continue;
        }
        if (isdigit((unsigned char)c)) {
            size_t start = i++;
            while (i < len && (isalnum((unsigned char)text[i]) || text[i] == '.' || text[i] == '_')) ++i;
            if (!safe_push_tok(out, SAFE_ST_NUM, text + start, i - start, line)) return 0;
            continue;
        }
        static const char *ops[] = {"<<=", ">>=", "...", "==", "!=", "<=", ">=", "&&", "||",
            "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "->", "++", "--",
            "=>", "+%", "-%", "*%", "??", "**", "::"};
        int found = 0;
        for (size_t oi = 0; oi < sizeof(ops)/sizeof(ops[0]); ++oi) {
            size_t n = strlen(ops[oi]);
            if (i + n <= len && !strncmp(text + i, ops[oi], n)) {
                if (!safe_push_tok(out, SAFE_ST_PUNCT, text + i, n, line)) return 0;
                i += n; found = 1; break;
            }
        }
        if (found) continue;
        if (!safe_push_tok(out, SAFE_ST_PUNCT, text + i, 1, line)) return 0;
        ++i;
    }
    return 1;
}

void safe_tokens_free(SafeTokens *tokens) {
    if (!tokens) return;
    for (size_t i = 0; i < tokens->len; ++i) free(tokens->items[i].text);
    free(tokens->items);
    free(tokens->rel);
    memset(tokens, 0, sizeof(*tokens));
}

int safe_tok_is(const SafeTok *tokens, size_t len, size_t i, const char *text) {
    return i < len && tokens[i].kind == SAFE_ST_IDENT && !strcmp(tokens[i].text, text);
}

size_t safe_match_delim(const SafeTokens *t, size_t open, size_t end) {
    if (!t || open >= t->len || open >= end) return SIZE_MAX;
    const char *o = t->items[open].text;
    const char *cl = !strcmp(o, "(") ? ")" : !strcmp(o, "{") ? "}" : !strcmp(o, "[") ? "]" : NULL;
    if (!cl) return SIZE_MAX;
    int depth = 0;
    for (size_t i = open; i < end && i < t->len; ++i) {
        if (t->items[i].kind != SAFE_ST_PUNCT) continue;
        if (!strcmp(t->items[i].text, o)) ++depth;
        else if (!strcmp(t->items[i].text, cl) && --depth == 0) return i;
    }
    return SIZE_MAX;
}

static int safe_keyword(const char *s) {
    static const char *kw[] = {"if", "for", "while", "switch", "do", "return", "sizeof", "else",
        "typedef", "goto", "case", "break", "continue"};
    for (size_t i = 0; i < sizeof(kw)/sizeof(kw[0]); ++i) if (!strcmp(s, kw[i])) return 1;
    return 0;
}

static int safe_extract_c(const SafeTokens *t, SafeFunc **out, size_t *count) {
    int depth = 0;
    for (size_t i = 0; i + 1 < t->len; ++i) {
        const SafeTok *tok = &t->items[i];
        if (tok->kind == SAFE_ST_PUNCT && !strcmp(tok->text, "{")) { ++depth; continue; }
        if (tok->kind == SAFE_ST_PUNCT && !strcmp(tok->text, "}")) { if (depth) --depth; continue; }
        if (depth != 0 || tok->kind != SAFE_ST_IDENT || safe_keyword(tok->text)) continue;
        if (t->items[i + 1].kind != SAFE_ST_PUNCT || strcmp(t->items[i + 1].text, "(")) continue;
        size_t close = safe_match_delim(t, i + 1, t->len);
        if (close == SIZE_MAX) continue;
        size_t j = close + 1;
        while (j < t->len && t->items[j].kind == SAFE_ST_IDENT) ++j;
        if (j >= t->len || t->items[j].kind != SAFE_ST_PUNCT || strcmp(t->items[j].text, "{")) continue;
        size_t body_end = safe_match_delim(t, j, t->len);
        if (body_end == SIZE_MAX) break;
        SafeFunc *next = (SafeFunc *)tk_realloc(*out, (*count + 1) * sizeof(SafeFunc));
        if (!next) break;
        *out = next;
        SafeFunc *f = &(*out)[(*count)++];
        memset(f, 0, sizeof(*f));
        f->name = tk_strdup(tok->text);
        f->line = tok->line;
        f->body_start = j;
        f->body_end = body_end;
        f->lparen = i + 1;
        f->rparen = close;
        f->lang = 0;
        i = body_end;
    }
    return 1;
}

static int safe_extract_zig(const SafeTokens *t, SafeFunc **out, size_t *count) {
    for (size_t i = 0; i + 2 < t->len; ++i) {
        if (!safe_tok_is(t->items, t->len, i, "fn")) continue;
        if (t->items[i + 1].kind != SAFE_ST_IDENT) continue;
        if (t->items[i + 2].kind != SAFE_ST_PUNCT || strcmp(t->items[i + 2].text, "(")) continue;
        size_t close = safe_match_delim(t, i + 2, t->len);
        if (close == SIZE_MAX) continue;
        size_t j = close + 1;
        int square = 0;
        while (j < t->len) {
            if (t->items[j].kind == SAFE_ST_PUNCT && !strcmp(t->items[j].text, "[")) ++square;
            if (t->items[j].kind == SAFE_ST_PUNCT && !strcmp(t->items[j].text, "]")) --square;
            if (!square && t->items[j].kind == SAFE_ST_PUNCT &&
                (!strcmp(t->items[j].text, "{") || !strcmp(t->items[j].text, ";"))) break;
            ++j;
        }
        if (j >= t->len || strcmp(t->items[j].text, ";") == 0) continue;
        size_t body_end = safe_match_delim(t, j, t->len);
        if (body_end == SIZE_MAX) break;
        SafeFunc *next = (SafeFunc *)tk_realloc(*out, (*count + 1) * sizeof(SafeFunc));
        if (!next) break;
        *out = next;
        SafeFunc *f = &(*out)[(*count)++];
        memset(f, 0, sizeof(*f));
        f->name = tk_strdup(t->items[i + 1].text);
        f->line = t->items[i + 1].line;
        f->body_start = j;
        f->body_end = body_end;
        f->lparen = i + 2;
        f->rparen = close;
        f->lang = 1;
        i = body_end;
    }
    return *count > 0;
}

int safe_extract_functions(const SafeTokens *tokens, int lang, SafeFunc **out, size_t *count) {
    *out = NULL; *count = 0;
    int ok = lang ? safe_extract_zig(tokens, out, count) : safe_extract_c(tokens, out, count);
    return ok;
}

void safe_functions_free(SafeFunc *funcs, size_t count) {
    for (size_t i = 0; i < count; ++i) { free(funcs[i].name); free(funcs[i].file); }
    free(funcs);
}

int safe_type_from_text(const char *type, int lang, char *canon, size_t canon_cap,
                        int *is_ptr, int *width, int *is_unsigned) {
    *is_ptr = 0; *width = 0; *is_unsigned = 0;
    if (!type) return 0;
    char compact[256] = "";
    size_t n = 0;
    for (const char *p = type; *p && n + 1 < sizeof(compact); ++p)
        if (!isspace((unsigned char)*p)) compact[n++] = *p;
    compact[n] = 0;
    char *star = strchr(compact, '*');
    if (star) *is_ptr = 1;
    char base[160] = "";
    size_t b = 0;
    for (const char *p = compact; *p && *p != '*' && b + 1 < sizeof(base); ++p) base[b++] = *p;
    base[b] = 0;
    if (!strncmp(base, "const", 5)) memmove(base, base + 5, strlen(base + 5) + 1);
    if (!strncmp(base, "volatile", 8)) memmove(base, base + 8, strlen(base + 8) + 1);
    if (!strncmp(base, "struct", 6)) memmove(base, base + 6, strlen(base + 6) + 1);
    struct { const char *in; const char *out; int w; int u; } map[] = {
        {"void","void",0,0}, {"bool","bool",1,1}, {"_Bool","bool",1,1},
        {"char","int8",8,0}, {"signedchar","int8",8,0}, {"unsignedchar","uint8",8,1},
        {"int8_t","int8",8,0}, {"uint8_t","uint8",8,1}, {"i8","int8",8,0}, {"u8","uint8",8,1},
        {"int8","int8",8,0}, {"uint8","uint8",8,1},
        {"short","int16",16,0}, {"shortint","int16",16,0}, {"unsignedshort","uint16",16,1},
        {"unsignedshortint","uint16",16,1}, {"int16_t","int16",16,0}, {"uint16_t","uint16",16,1},
        {"i16","int16",16,0}, {"u16","uint16",16,1}, {"int16","int16",16,0}, {"uint16","uint16",16,1},
        {"int","int32",32,0}, {"signed","int32",32,0}, {"signedint","int32",32,0},
        {"unsigned","uint32",32,1}, {"unsignedint","uint32",32,1}, {"int32_t","int32",32,0},
        {"uint32_t","uint32",32,1}, {"i32","int32",32,0}, {"u32","uint32",32,1},
        {"int32","int32",32,0}, {"uint32","uint32",32,1},
        {"long","int32",32,0}, {"longint","int32",32,0}, {"unsignedlong","uint32",32,1},
        {"unsignedlongint","uint32",32,1}, {"c_int","int32",32,0}, {"c_uint","uint32",32,1},
        {"longlong","int64",64,0}, {"longlongint","int64",64,0}, {"unsignedlonglong","uint64",64,1},
        {"unsignedlonglongint","uint64",64,1}, {"int64_t","int64",64,0}, {"uint64_t","uint64",64,1},
        {"i64","int64",64,0}, {"u64","uint64",64,1}, {"isize","int64",64,0}, {"usize","uint64",64,1},
        {"int64","int64",64,0}, {"uint64","uint64",64,1},
        {"size_t","uint64",64,1}, {"ptrdiff_t","int64",64,0}, {"ssize_t","int64",64,0},
        {"TkBuf","int32",32,0}, {"float","float",32,0}, {"double","double",64,0}
    };
    const char *out = NULL;
    for (size_t i = 0; i < sizeof(map)/sizeof(map[0]); ++i)
        if (!strcmp(base, map[i].in)) { out = map[i].out; *width = map[i].w; *is_unsigned = map[i].u; break; }
    if (!out) {
        if (!*base) return 0;
        snprintf(canon, canon_cap, "%s", base);
        return *is_ptr || 1;
    }
    snprintf(canon, canon_cap, "%s", out);
    (void)lang;
    return 1;
}
