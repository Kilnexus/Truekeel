#include "rules_internal.h"

static void tk_rule_norm_type(const char *type, TkBuf *out) {
    tk_buf_init(out);
    if (!type) return;
    const char *p = type;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) ++p;
        const char *start = p;
        while (*p && !isspace((unsigned char)*p)) ++p;
        size_t len = (size_t)(p - start);
        if ((len == 5 && !strncmp(start, "const", 5)) ||
            (len == 8 && !strncmp(start, "volatile", 8))) continue;
        if (out->len && !tk_buf_putc(out, ' ')) return;
        if (!tk_buf_append(out, start, len)) return;
    }
}

static int tk_rule_c_scalar(const char *type, int *width, int *signedness, int *is_void) {
    TkBuf norm;
    tk_rule_norm_type(type, &norm);
    if (!norm.data) return 0;
    const char *t = norm.data;
    *is_void = 0;
    *width = 0;
    *signedness = 0;
    struct { const char *name; int width; int sg; int vd; } table[] = {
        {"void", 0, 0, 1},
        {"signed char", 8, 1, 0}, {"unsigned char", 8, 0, 0},
        {"int8_t", 8, 1, 0}, {"uint8_t", 8, 0, 0},
        {"short", 16, 1, 0}, {"short int", 16, 1, 0}, {"signed short", 16, 1, 0},
        {"unsigned short", 16, 0, 0}, {"unsigned short int", 16, 0, 0},
        {"int16_t", 16, 1, 0}, {"uint16_t", 16, 0, 0},
        {"int", 32, 1, 0}, {"signed int", 32, 1, 0}, {"signed", 32, 1, 0},
        {"unsigned", 32, 0, 0}, {"unsigned int", 32, 0, 0},
        {"long", 32, 1, 0}, {"long int", 32, 1, 0}, {"signed long", 32, 1, 0},
        {"unsigned long", 32, 0, 0}, {"unsigned long int", 32, 0, 0},
        {"int32_t", 32, 1, 0}, {"uint32_t", 32, 0, 0},
        {"long long", 64, 1, 0}, {"long long int", 64, 1, 0},
        {"unsigned long long", 64, 0, 0}, {"unsigned long long int", 64, 0, 0},
        {"int64_t", 64, 1, 0}, {"uint64_t", 64, 0, 0},
        {"size_t", 64, 0, 0}, {"ptrdiff_t", 64, 1, 0}, {"ssize_t", 64, 1, 0}
    };
    for (size_t i = 0; i < TK_ARRAY_LEN(table); ++i) {
        if (!strcmp(t, table[i].name)) {
            *width = table[i].width;
            *signedness = table[i].sg;
            *is_void = table[i].vd;
            tk_buf_free(&norm);
            return 1;
        }
    }
    tk_buf_free(&norm);
    return 0;
}

static int tk_rule_zig_scalar(const char *type, int *width, int *signedness, int *is_void) {
    if (!type) return 0;
    TkBuf norm;
    tk_buf_init(&norm);
    const char *p = type;
    while (*p && isspace((unsigned char)*p)) ++p;
    const char *end = type + strlen(type);
    while (end > p && isspace((unsigned char)end[-1])) --end;
    if (!tk_buf_append(&norm, p, (size_t)(end - p))) return 0;
    const char *t = norm.data;
    *is_void = 0;
    *width = 0;
    *signedness = 0;
    if (!strcmp(t, "void")) {
        *is_void = 1;
        tk_buf_free(&norm);
        return 1;
    }
    struct { const char *name; int width; int sg; } table[] = {
        {"i8", 8, 1}, {"u8", 8, 0}, {"i16", 16, 1}, {"u16", 16, 0},
        {"i32", 32, 1}, {"u32", 32, 0}, {"i64", 64, 1}, {"u64", 64, 0},
        {"c_short", 16, 1}, {"c_ushort", 16, 0}, {"c_int", 32, 1}, {"c_uint", 32, 0},
        {"c_long", 32, 1}, {"c_ulong", 32, 0}, {"c_longlong", 64, 1}, {"c_ulonglong", 64, 0},
        {"isize", 64, 1}, {"usize", 64, 0}
    };
    for (size_t i = 0; i < TK_ARRAY_LEN(table); ++i) {
        if (!strcmp(t, table[i].name)) {
            *width = table[i].width;
            *signedness = table[i].sg;
            tk_buf_free(&norm);
            return 1;
        }
    }
    tk_buf_free(&norm);
    return 0;
}

static void rs_trim(const char *s, char *out, size_t cap) {
    while (*s && isspace((unsigned char)*s)) ++s;
    size_t n = strlen(s); while (n && isspace((unsigned char)s[n - 1])) --n;
    if (n >= cap) n = cap - 1; memcpy(out, s, n); out[n] = 0;
}

static int rs_pointer_pair(const char *c_in, const char *z_in, int *matched) {
    char c[192], z[192]; rs_trim(c_in, c, sizeof(c)); rs_trim(z_in, z, sizeof(z));
    char *cstar = strrchr(c, '*'); if (!cstar) return 0;
    const char *zs = z;
    if (*zs == '?') ++zs;
    if (*zs != '*' && *zs != '[') return 0;
    if (*zs == '*' ) ++zs; /* pointer; otherwise keep [ for many-pointer/sentinel probe below */
    if (*zs == '[' && zs[1] == ']') return 0; /* slice is a fat pointer, not ABI pointer */
    *matched = 0; *cstar = 0;
    char cp[160]; rs_trim(c, cp, sizeof(cp));
    if (*zs == '[') {
        const char *rb = strchr(zs, ']'); if (!rb) return 0;
        zs = rb + 1;
        while (*zs && isspace((unsigned char)*zs)) ++zs;
    }
    if (!strncmp(zs, "const", 5) && (zs[5] == ' ' || zs[5] == '\t')) { zs += 5; while (*zs == ' ') ++zs; }
    char zp[128]; rs_trim(zs, zp, sizeof(zp));
    char *zend = zp + strlen(zp); char *zconst = strstr(zp, " const"); if (zconst) *zconst = 0;
    char *cconst = strstr(cp, "const");
    while (cconst) {
        if ((cconst == cp || cconst[-1] == ' ') && (cconst[5] == ' ' || cconst[5] == 0)) {
            char tmp[160]; size_t off = (size_t)(cconst - cp); size_t before = off; while (before && cp[before - 1] == ' ') --before;
            snprintf(tmp, sizeof(tmp), "%.*s%s", (int)before, cp, cconst + 5); rs_trim(tmp, cp, sizeof(cp));
        }
        cconst = strstr(cp, "const");
    }
    if (!strncmp(cp, "struct ", 7)) {
        const char *zstruct = zend; while (zstruct > zp && (isalnum((unsigned char)zstruct[-1]) || zstruct[-1] == '_')) --zstruct;
        if (!strcmp(cp + 7, zstruct)) *matched = 1;
        return 1;
    }
    int cw = 0, csg = 0, cv = 0, zw = 0, zsg = 0, zv = 0;
    if (!tk_rule_c_scalar(cp, &cw, &csg, &cv) || cv) return 0;
    if (!tk_rule_zig_scalar(zp, &zw, &zsg, &zv) || zv) return 0;
    if (cw == zw && csg == zsg) *matched = 1;
    return 1;
}

static const char *tk_rule_type_desc(const char *lang, const char *type, int width, int sg, int is_void, TkBuf *out) {
    if (is_void) tk_buf_printf(out, "%s void", lang);
    else tk_buf_printf(out, "%s %s is %d-bit %s", lang, type, width, sg ? "signed" : "unsigned");
    return out->data;
}

typedef struct CSig {
    char *result;
    char **params;
    size_t param_count;
    int variadic;
    int valid;
    char error[160];
} CSig;

static void tk_rule_csig_free(CSig *sig) {
    free(sig->result);
    for (size_t i = 0; i < sig->param_count; ++i) free(sig->params[i]);
    free(sig->params);
    memset(sig, 0, sizeof(*sig));
}

static char *tk_rule_slice_trim(const char *start, const char *end) {
    while (start < end && isspace((unsigned char)*start)) ++start;
    while (end > start && isspace((unsigned char)end[-1])) --end;
    return tk_strndup(start, (size_t)(end - start));
}

static int tk_rule_csig(const TkCDecl *decl, CSig *sig) {
    memset(sig, 0, sizeof(*sig));
    const char *type = decl->type;
    const char *paren = type ? strchr(type, '(') : NULL;
    if (!paren) {
        snprintf(sig->error, sizeof(sig->error), "unsupported C function type");
        return 0;
    }
    const char *last = strrchr(type, ')');
    if (!last || last < paren) {
        snprintf(sig->error, sizeof(sig->error), "unsupported C function type");
        return 0;
    }
    sig->result = tk_rule_slice_trim(type, paren);
    if (!sig->result) return 0;
    const char *inside = paren + 1;
    int depth = 0;
    const char *part = inside;
    for (const char *p = inside; p <= last; ++p) {
        if (p < last && (*p == '(' || *p == '[')) ++depth;
        else if (p < last && (*p == ')' || *p == ']')) --depth;
        if (p == last || (*p == ',' && depth == 0)) {
            char *piece = tk_rule_slice_trim(part, p);
            if (!piece) goto fail;
            if (!strcmp(piece, "...")) sig->variadic = 1;
            else if (strcmp(piece, "void")) {
                char **next = (char **)tk_realloc(sig->params, (sig->param_count + 1) * sizeof(char *));
                if (!next) {
                    free(piece);
                    goto fail;
                }
                sig->params = next;
                sig->params[sig->param_count++] = piece;
            } else free(piece);
            part = p + 1;
        }
    }
    sig->variadic = sig->variadic || decl->variadic;
    sig->valid = 1;
    return 1;
fail:
    tk_rule_csig_free(sig);
    return 0;
}

typedef struct ZSig {
    char *result;
    char **params;
    size_t param_count;
    int valid;
    char error[160];
} ZSig;

static void tk_rule_zsig_free(ZSig *sig) {
    free(sig->result);
    for (size_t i = 0; i < sig->param_count; ++i) free(sig->params[i]);
    free(sig->params);
    memset(sig, 0, sizeof(*sig));
}

static int tk_rule_zsig(const char *text, ZSig *sig) {
    memset(sig, 0, sizeof(*sig));
    if (!text) {
        snprintf(sig->error, sizeof(sig->error), "missing Zig signature");
        return 0;
    }
    const char *fn = strstr(text, "fn ");
    if (!fn) {
        snprintf(sig->error, sizeof(sig->error), "unrecognised Zig function signature");
        return 0;
    }
    const char *p = fn + 3;
    while (*p && isspace((unsigned char)*p)) ++p;
    const char *name_start = p;
    while (*p && (isalnum((unsigned char)*p) || *p == '_')) ++p;
    if (p == name_start) {
        snprintf(sig->error, sizeof(sig->error), "unrecognised Zig function signature");
        return 0;
    }
    while (*p && isspace((unsigned char)*p)) ++p;
    if (*p != '(') {
        snprintf(sig->error, sizeof(sig->error), "unrecognised Zig function signature");
        return 0;
    }
    const char *params_start = ++p;
    int depth = 1;
    const char *params_end = NULL;
    for (; *p; ++p) {
        if (*p == '(') ++depth;
        else if (*p == ')' && --depth == 0) {
            params_end = p;
            break;
        }
    }
    if (!params_end) {
        snprintf(sig->error, sizeof(sig->error), "unterminated Zig parameter list");
        return 0;
    }
    const char *part = params_start;
    depth = 0;
    for (const char *q = params_start; q <= params_end; ++q) {
        if (q < params_end && (*q == '(' || *q == '[')) ++depth;
        else if (q < params_end && (*q == ')' || *q == ']')) --depth;
        if (q == params_end || (*q == ',' && depth == 0)) {
            char *piece = tk_rule_slice_trim(part, q);
            if (!piece) goto fail;
            if (*piece) {
                char *colon = strchr(piece, ':');
                if (!colon) {
                    free(piece);
                    snprintf(sig->error, sizeof(sig->error), "unsupported Zig parameter");
                    goto fail;
                }
                char *ptype = tk_rule_slice_trim(colon + 1, piece + strlen(piece));
                free(piece);
                if (!ptype) goto fail;
                char **next = (char **)tk_realloc(sig->params, (sig->param_count + 1) * sizeof(char *));
                if (!next) {
                    free(ptype);
                    goto fail;
                }
                sig->params = next;
                sig->params[sig->param_count++] = ptype;
            }
            part = q + 1;
        }
    }
    const char *after = params_end + 1;
    const char *end = after + strlen(after);
    while (end > after && isspace((unsigned char)end[-1])) --end;
    sig->result = tk_rule_slice_trim(after, end);
    if (!sig->result) goto fail;
    char *cc = strstr(sig->result, "callconv");
    if (cc) *cc = '\0';
    char *semi = strchr(sig->result, ';');
    if (semi) *semi = '\0';
    char *mutable_end = sig->result + strlen(sig->result);
    while (mutable_end > sig->result && isspace((unsigned char)mutable_end[-1])) *--mutable_end = '\0';
    if (!*sig->result || strchr(sig->result, '(') || strchr(sig->result, '!')) {
        snprintf(sig->error, sizeof(sig->error), "unsupported Zig result type");
        goto fail;
    }
    sig->valid = 1;
    return 1;
fail:
    tk_rule_zsig_free(sig);
    return 0;
}

int tk_rule_compare_interface(const CRuleDecl *c_item, const ZigRuleNode *zdecl,
                                     const char *direction, TkFindings *findings,
                                     int *had_reason, int *had_unknown) {
    CSig cs;
    ZSig zs;
    TkBuf reasons, unknown;
    tk_buf_init(&reasons);
    tk_buf_init(&unknown);
    int c_ok = tk_rule_csig(c_item->decl, &cs);
    int z_ok = tk_rule_zsig(zdecl->node->signature, &zs);
    if (!c_ok) tk_buf_puts(&unknown, cs.error[0] ? cs.error : "unsupported C signature");
    if (!z_ok) tk_buf_puts(&unknown, zs.error[0] ? zs.error : "unsupported Zig signature");
    if (c_ok && cs.variadic) tk_buf_puts(&unknown, "C variadic declaration is outside the integer-only interface");
    if (c_ok && z_ok) {
        if (cs.param_count != zs.param_count) {
            tk_buf_printf(&reasons, "parameter count differs: C %zu, Zig %zu", cs.param_count, zs.param_count);
        } else {
            for (size_t i = 0; i < cs.param_count; ++i) {
                int cw = 0, csg = 0, cv = 0, zw = 0, zsg = 0, zv = 0;
                int cg = tk_rule_c_scalar(cs.params[i], &cw, &csg, &cv);
                int zg = tk_rule_zig_scalar(zs.params[i], &zw, &zsg, &zv);
                int pm = 0, poke = rs_pointer_pair(cs.params[i], zs.params[i], &pm);
                if (poke) {
                    if (pm) continue;
                    if (reasons.len) tk_buf_puts(&reasons, "; ");
                    tk_buf_printf(&reasons, "parameter %zu pointer target differs: C %s; Zig %s", i + 1, cs.params[i], zs.params[i]);
                    continue;
                }
                if (!cg || !zg || cv || zv) {
                    TkBuf d;
                    tk_buf_init(&d);
                    tk_buf_printf(&d, "%sparameter %zu: ", unknown.len ? "; " : "", i + 1);
                    if (!cg) tk_buf_printf(&d, "C %s is not a known fixed-width integer", cs.params[i]);
                    else if (cv) tk_buf_printf(&d, "C void is not an integer parameter");
                    else if (!zg) tk_buf_printf(&d, "Zig %s is not a known fixed-width integer", zs.params[i]);
                    else tk_buf_printf(&d, "Zig void is not an integer parameter");
                    tk_buf_puts(&unknown, d.data ? d.data : "unknown parameter type");
                    tk_buf_free(&d);
                } else if (cw != zw || csg != zsg) {
                    if (reasons.len) tk_buf_puts(&reasons, "; ");
                    TkBuf cd, zd;
                    tk_buf_init(&cd);
                    tk_buf_init(&zd);
                    tk_buf_printf(&reasons, "parameter %zu differs: %s; %s", i + 1,
                                  tk_rule_type_desc("C", cs.params[i], cw, csg, cv, &cd),
                                  tk_rule_type_desc("Zig", zs.params[i], zw, zsg, zv, &zd));
                    tk_buf_free(&cd);
                    tk_buf_free(&zd);
                }
            }
        }
        int cw = 0, csg = 0, cv = 0, zw = 0, zsg = 0, zv = 0;
        int cg = tk_rule_c_scalar(cs.result, &cw, &csg, &cv);
        int zg = tk_rule_zig_scalar(zs.result, &zw, &zsg, &zv);
        if (!cg || !zg) {
            if (unknown.len) tk_buf_puts(&unknown, "; ");
            if (!cg) tk_buf_printf(&unknown, "result: C %s is not a known fixed-width integer", cs.result);
            else tk_buf_printf(&unknown, "result: Zig %s is not a known fixed-width integer", zs.result);
        } else if (cv || zv || cw != zw || csg != zsg) {
            if (cv && zv) {
                /* both void: compatible */
            } else if (reasons.len) {
                tk_buf_puts(&reasons, "; result differs");
            } else {
                TkBuf cd, zd;
                tk_buf_init(&cd);
                tk_buf_init(&zd);
                tk_buf_printf(&reasons, "result differs: %s; %s",
                              tk_rule_type_desc("C", cs.result, cw, csg, cv, &cd),
                              tk_rule_type_desc("Zig", zs.result, zw, zsg, zv, &zd));
                tk_buf_free(&cd);
                tk_buf_free(&zd);
            }
        }
    }
    const char *cfile = c_item->decl->file ? c_item->decl->file : "";
    const char *zfile = zdecl->node->file ? zdecl->node->file : "";
    long cline = c_item->decl->line;
    long zline = zdecl->node->line;
    int had_issue = 0;
    char detail[2500];
    if (reasons.len) {
        had_issue = 1;
        *had_reason = 1;
        snprintf(detail, sizeof(detail), "%s %s (%s:%ld vs %s:%ld): %s", direction,
                 c_item->decl->name, cfile, cline, zfile, zline, reasons.data);
        tk_findings_add(findings, TK_VIOLATED, "TK.INTERFACE", cfile, cline,
                        c_item->unit->target, detail);
        tk_findings_add(findings, TK_VIOLATED, "TK.INTERFACE", zfile, zline,
                        zdecl->unit->target, detail);
    }
    if (unknown.len) {
        had_issue = 1;
        *had_unknown = 1;
        snprintf(detail, sizeof(detail), "%s %s (%s:%ld vs %s:%ld): missing type evidence: %s",
                 direction, c_item->decl->name, cfile, cline, zfile, zline, unknown.data);
        tk_findings_add(findings, TK_INCOMPLETE, "TK.INTERFACE", cfile, cline,
                        c_item->unit->target, detail);
        tk_findings_add(findings, TK_INCOMPLETE, "TK.INTERFACE", zfile, zline,
                        zdecl->unit->target, detail);
    }
    tk_buf_free(&reasons);
    tk_buf_free(&unknown);
    tk_rule_csig_free(&cs);
    tk_rule_zsig_free(&zs);
    return had_issue;
}
