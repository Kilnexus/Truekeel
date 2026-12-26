#include "abi_internal.h"

char *abi_trim_dup(const char *start, const char *end) {
    while (start < end && isspace((unsigned char)*start)) ++start;
    while (end > start && isspace((unsigned char)end[-1])) --end;
    char *out = (char *)tk_malloc((size_t)(end - start) + 1);
    if (!out) return NULL;
    memcpy(out, start, (size_t)(end - start));
    out[end - start] = 0;
    return out;
}

char *abi_trim(const char *text) {
    if (!text) return tk_strdup("");
    return abi_trim_dup(text, text + strlen(text));
}

void abi_sig_free(AbiSig *sig) {
    free(sig->result);
    for (size_t i = 0; i < sig->count; ++i) free(sig->params[i]);
    free(sig->params);
    memset(sig, 0, sizeof(*sig));
}

int abi_split_top(const char *inside, size_t len, char ***out, size_t *count) {
    *out = NULL;
    *count = 0;
    int round = 0, square = 0, angle = 0;
    size_t part = 0;
    for (size_t i = 0; i <= len; ++i) {
        char c = i < len ? inside[i] : ',';
        if (i < len) {
            if (c == '(') ++round;
            else if (c == ')') --round;
            else if (c == '[') ++square;
            else if (c == ']') --square;
            else if (c == '<') ++angle;
            else if (c == '>') --angle;
        }
        if ((i == len || c == ',') && round == 0 && square == 0 && angle == 0) {
            char *piece = abi_trim_dup(inside + part, inside + i);
            if (!piece) return 0;
            if (*piece) {
                char **next = (char **)tk_realloc(*out, (*count + 1) * sizeof(char *));
                if (!next) { free(piece); return 0; }
                *out = next;
                (*out)[(*count)++] = piece;
            } else {
                free(piece);
            }
            part = i + 1;
        }
    }
    return 1;
}

int abi_parse_c_sig(const char *type, int decl_variadic, AbiSig *sig) {
    memset(sig, 0, sizeof(*sig));
    if (!type) return 0;
    const char *open = strchr(type, '(');
    if (!open) {
        snprintf(sig->error, sizeof(sig->error), "unsupported C function type");
        return 0;
    }
    int depth = 0;
    const char *close = NULL;
    for (const char *p = open; *p; ++p) {
        if (*p == '(') ++depth;
        else if (*p == ')' && --depth == 0) { close = p; break; }
    }
    if (!close) {
        snprintf(sig->error, sizeof(sig->error), "unterminated C function type");
        return 0;
    }
    sig->result = abi_trim_dup(type, open);
    if (!sig->result) goto fail;
    char **parts = NULL;
    size_t count = 0;
    if (!abi_split_top(open + 1, (size_t)(close - open - 1), &parts, &count)) goto fail;
    for (size_t i = 0; i < count; ++i) {
        if (!strcmp(parts[i], "...")) {
            sig->variadic = 1;
            free(parts[i]);
        } else if (!strcmp(parts[i], "void") && count == 1) {
            free(parts[i]);
        } else {
            char **next = (char **)tk_realloc(sig->params, (sig->count + 1) * sizeof(char *));
            if (!next) { free(parts[i]); free(parts); goto fail; }
            sig->params = next;
            sig->params[sig->count++] = parts[i];
        }
    }
    free(parts);
    sig->variadic = sig->variadic || decl_variadic;
    return 1;
fail:
    abi_sig_free(sig);
    snprintf(sig->error, sizeof(sig->error), "unsupported C signature");
    return 0;
}

const char *abi_find_fn_keyword(const char *sig) {
    const char *p = sig;
    while ((p = strstr(p, "fn")) != NULL) {
        if ((p == sig || isspace((unsigned char)p[-1]) || p[-1] == '*') &&
            (p[2] == ' ' || p[2] == '(')) return p;
        ++p;
    }
    return NULL;
}

int abi_parse_zig_sig(const char *signature, AbiSig *sig) {
    memset(sig, 0, sizeof(*sig));
    if (!signature) return 0;
    const char *fn = abi_find_fn_keyword(signature);
    if (!fn) {
        snprintf(sig->error, sizeof(sig->error), "unrecognised Zig function signature");
        return 0;
    }
    const char *p = fn + 2;
    while (*p && isspace((unsigned char)*p)) ++p;
    const char *name = p;
    while (*p && (isalnum((unsigned char)*p) || *p == '_')) ++p;
    if (p == name) {
        snprintf(sig->error, sizeof(sig->error), "unrecognised Zig function signature");
        return 0;
    }
    while (*p && isspace((unsigned char)*p)) ++p;
    if (*p != '(') {
        snprintf(sig->error, sizeof(sig->error), "unrecognised Zig function signature");
        return 0;
    }
    const char *open = p;
    int depth = 0;
    const char *close = NULL;
    for (p = open; *p; ++p) {
        if (*p == '(') ++depth;
        else if (*p == ')' && --depth == 0) { close = p; break; }
    }
    if (!close) {
        snprintf(sig->error, sizeof(sig->error), "unterminated Zig parameter list");
        return 0;
    }
    char **parts = NULL;
    size_t count = 0;
    if (!abi_split_top(open + 1, (size_t)(close - open - 1), &parts, &count)) goto fail;
    for (size_t i = 0; i < count; ++i) {
        char *colon = strchr(parts[i], ':');
        if (!colon) { free(parts[i]); free(parts); goto fail; }
        char *type = abi_trim(colon + 1);
        free(parts[i]);
        if (!type) { free(parts); goto fail; }
        char **next = (char **)tk_realloc(sig->params, (sig->count + 1) * sizeof(char *));
        if (!next) { free(type); free(parts); goto fail; }
        sig->params = next;
        sig->params[sig->count++] = type;
    }
    free(parts);
    const char *after = close + 1;
    while (*after && isspace((unsigned char)*after)) ++after;
    if (!strncmp(after, "callconv", 8)) {
        const char *cc = strchr(after, '(');
        if (cc) {
            int ccd = 0;
            for (const char *q = cc; *q; ++q) {
                if (*q == '(') ++ccd;
                else if (*q == ')' && --ccd == 0) { after = q + 1; break; }
            }
        }
        while (*after && isspace((unsigned char)*after)) ++after;
    }
    const char *end = after + strlen(after);
    sig->result = abi_trim_dup(after, end);
    if (!sig->result) goto fail;
    return 1;
fail:
    abi_sig_free(sig);
    snprintf(sig->error, sizeof(sig->error), "unsupported Zig signature");
    return 0;
}
