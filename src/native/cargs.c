#include "cunit_internal.h"

char *tk_c_full_path(const char *path) {
    wchar_t *wide = NULL;
    if (!path || !tk_utf8_to_wide(path, &wide)) return NULL;
    DWORD needed = GetFullPathNameW(wide, 0, NULL, NULL);
    wchar_t *full = needed ? (wchar_t *)tk_malloc((size_t)needed * sizeof(wchar_t)) : NULL;
    if (full && !GetFullPathNameW(wide, needed, full, NULL)) {
        free(full);
        full = NULL;
    }
    free(wide);
    if (!full) return NULL;
    char *utf8 = tk_wide_to_utf8(full);
    free(full);
    return utf8;
}

size_t tk_c_trim_root_len(const char *path) {
    size_t len = strlen(path);
    while (len > 1 && (path[len - 1] == '\\' || path[len - 1] == '/')) --len;
    return len;
}

int tk_c_path_inside(const char *root_full, const char *full) {
    size_t rlen = tk_c_trim_root_len(root_full);
    if (!rlen) return 0;
    if (_strnicmp(full, root_full, rlen) != 0) return 0;
    char c = full[rlen];
    return c == '\0' || c == '\\' || c == '/';
}

char *tk_c_rel_posix(const char *root_full, const char *full) {
    size_t rlen = tk_c_trim_root_len(root_full);
    const char *start = full + rlen;
    while (*start == '\\' || *start == '/') ++start;
    char *rel = tk_strdup(start);
    if (!rel) return NULL;
    for (char *p = rel; *p; ++p) {
        if (*p == '\\') *p = '/';
    }
    return rel;
}

char *tk_c_abs_posix(const char *full) {
    char *copy = tk_strdup(full);
    if (!copy) return NULL;
    for (char *p = copy; *p; ++p) {
        if (*p == '\\') *p = '/';
    }
    return copy;
}

static int tk_resolve_inside(const char *root_full, const char *base_rel,
                             const char *input, char **out_full, char **out_rel) {
    if (!input || !*input) return 0;
    char *combined = NULL;
    if (strcmp(input, ".") == 0) {
        char *base = NULL;
        if (base_rel && *base_rel && strcmp(base_rel, ".") != 0) {
            if (!tk_path_is_clean_relative(base_rel)) return 0;
            base = tk_path_join(root_full, base_rel);
        } else {
            base = tk_strdup(root_full);
        }
        combined = base;
    } else if (input[0] != '/' && input[0] != '\\' &&
               !(input[1] == ':' && isalpha((unsigned char)input[0]))) {
        char *base = NULL;
        if (base_rel && *base_rel && strcmp(base_rel, ".") != 0) {
            if (!tk_path_is_clean_relative(base_rel)) return 0;
            base = tk_path_join(root_full, base_rel);
        } else {
            base = tk_strdup(root_full);
        }
        if (!base) return 0;
        combined = tk_path_join(base, input);
        free(base);
    } else if (input[1] == ':' || input[0] == '/' || input[0] == '\\') {
        combined = tk_strdup(input);
    } else {
        return 0;
    }
    if (!combined) return 0;
    char *full = tk_c_full_path(combined);
    free(combined);
    if (!full) return 0;
    if (!tk_c_path_inside(root_full, full)) {
        free(full);
        return 0;
    }
    char *rel = tk_c_rel_posix(root_full, full);
    if (!rel) {
        free(full);
        return 0;
    }
    *out_full = full;
    *out_rel = rel;
    return 1;
}

static int tk_valid_define(const char *arg) {
    if (!arg || (arg[0] != '-' || (arg[1] != 'D' && arg[1] != 'U'))) return 0;
    const char *name = arg + 2;
    if (!name || !(isalpha((unsigned char)*name) || *name == '_')) return 0;
    for (const char *p = name + 1; *p && *p != '='; ++p) {
        if (!(isalnum((unsigned char)*p) || *p == '_')) return 0;
    }
    return 1;
}

static int tk_is_zig_driver(const char *arg) {
    if (!arg) return 0;
    const char *base = strrchr(arg, '\\');
    const char *slash = strrchr(arg, '/');
    if (slash && (!base || slash > base)) base = slash;
    base = base ? base + 1 : arg;
    return !_stricmp(base, "zig") || !_stricmp(base, "zig.exe");
}

int tk_c_parse_flags(const char *root_full, const TkJson *row,
                          char **row_file_rel, char **row_dir_abs, char ***flags_out,
                          size_t *flags_len) {
    const char *file = tk_json_get_str(row, "file", NULL);
    const char *dir = tk_json_get_str(row, "directory", ".");
    const TkJson *arguments = tk_json_get(row, "arguments");
    if (!file || !arguments || arguments->kind != TK_JSON_ARRAY || arguments->as.array.len < 3) return 0;
    char *dir_abs = NULL, *dir_rel = NULL;
    if (!tk_resolve_inside(root_full, ".", dir, &dir_abs, &dir_rel) || !tk_path_is_dir(dir_abs)) {
        free(dir_abs);
        free(dir_rel);
        return 0;
    }
    free(dir_rel);
    if (!tk_is_zig_driver(arguments->as.array.items[0]->kind == TK_JSON_STRING ?
                         arguments->as.array.items[0]->as.string.data : "") ||
        arguments->as.array.items[1]->kind != TK_JSON_STRING ||
        strcmp(arguments->as.array.items[1]->as.string.data, "clang")) {
        free(dir_abs);
        return 0;
    }
    char **flags = NULL;
    size_t flag_count = 0;
    int std_count = 0;
    int source_count = 0;
    char *source_match = NULL;
    size_t count = arguments->as.array.len;
    for (size_t i = 2; i < count; ++i) {
        const TkJson *item = arguments->as.array.items[i];
        if (item->kind != TK_JSON_STRING) {
            goto fail;
        }
        const char *arg = item->as.string.data;
        if (!strcmp(arg, "-c")) continue;
        if (!strcmp(arg, "-o")) {
            if (i + 1 >= count) goto fail;
            ++i;
            continue;
        }
        if (!strcmp(arg, "-target") || !strcmp(arg, "--target")) {
            if (i + 1 >= count || arguments->as.array.items[i + 1]->kind != TK_JSON_STRING ||
                strcmp(arguments->as.array.items[i + 1]->as.string.data, "x86_64-windows-gnu")) goto fail;
            ++i;
            continue;
        }
        if (!strcmp(arg, "-I") || !strncmp(arg, "-I", 2)) {
            const char *value = arg[2] ? arg + 2 : (i + 1 < count ? NULL : NULL);
            if (!arg[2]) {
                if (i + 1 >= count || arguments->as.array.items[i + 1]->kind != TK_JSON_STRING) goto fail;
                value = arguments->as.array.items[++i]->as.string.data;
            }
            char *inc_abs = NULL, *inc_rel = NULL;
            if (!tk_resolve_inside(root_full, tk_json_get_str(row, "directory", "."), value,
                                   &inc_abs, &inc_rel) || !tk_path_is_dir(inc_abs)) {
                free(inc_abs);
                free(inc_rel);
                goto fail;
            }
            free(inc_rel);
            TkBuf flag_buf;
            tk_buf_init(&flag_buf);
            if (!tk_buf_puts(&flag_buf, "-I") || !tk_buf_puts(&flag_buf, inc_abs)) {
                tk_buf_free(&flag_buf);
                free(inc_abs);
                goto fail;
            }
            free(inc_abs);
            char *copy = tk_strdup(flag_buf.data);
            tk_buf_free(&flag_buf);
            if (!copy) goto fail;
            char **next = (char **)tk_realloc(flags, (flag_count + 1) * sizeof(char *));
            if (!next) {
                free(copy);
                goto fail;
            }
            flags = next;
            flags[flag_count++] = copy;
            continue;
        }
        if (!strcmp(arg, "-D") || !strcmp(arg, "-U")) {
            if (i + 1 >= count || arguments->as.array.items[i + 1]->kind != TK_JSON_STRING) goto fail;
            TkBuf joined;
            tk_buf_init(&joined);
            tk_buf_puts(&joined, arg);
            tk_buf_puts(&joined, arguments->as.array.items[++i]->as.string.data);
            int valid = tk_valid_define(joined.data);
            char *copy = valid ? tk_strdup(joined.data) : NULL;
            tk_buf_free(&joined);
            if (!copy) goto fail;
            char **next = (char **)tk_realloc(flags, (flag_count + 1) * sizeof(char *));
            if (!next) {
                free(copy);
                goto fail;
            }
            flags = next;
            flags[flag_count++] = copy;
            continue;
        }
        if (!strncmp(arg, "-D", 2) || !strncmp(arg, "-U", 2)) {
            if (!tk_valid_define(arg)) goto fail;
            char **next = (char **)tk_realloc(flags, (flag_count + 1) * sizeof(char *));
            char *copy = tk_strdup(arg);
            if (!next || !copy) {
                free(copy);
                if (next) flags = next;
                goto fail;
            }
            flags = next;
            flags[flag_count++] = copy;
            continue;
        }
        int standard = !strcmp(arg, "-std=c11") || !strcmp(arg, "-std=c17");
        if (standard || !strcmp(arg,"-pedantic-errors") || !strcmp(arg,"-Wall") || !strcmp(arg,"-Wextra")) {
            if (standard) ++std_count;
            char **next = (char **)tk_realloc(flags, (flag_count + 1) * sizeof(char *));
            char *copy = tk_strdup(arg);
            if (!next || !copy) {
                free(copy);
                if (next) flags = next;
                goto fail;
            }
            flags = next;
            flags[flag_count++] = copy;
            continue;
        }
        if (arg[0] == '-' || arg[0] == '@') goto fail;
        char *src_abs = NULL, *src_rel = NULL;
        if (!tk_resolve_inside(root_full, tk_json_get_str(row, "directory", "."), arg,
                               &src_abs, &src_rel)) goto fail;
        char *expected_abs = NULL, *expected_rel = NULL;
        if (!tk_resolve_inside(root_full, tk_json_get_str(row, "directory", "."), file,
                               &expected_abs, &expected_rel) ||
            strcmp(src_abs, expected_abs) != 0) {
            free(src_abs);
            free(src_rel);
            free(expected_abs);
            free(expected_rel);
            goto fail;
        }
        free(expected_abs);
        free(src_abs);
        free(source_match);
        source_match = src_rel;
        ++source_count;
    }
    if (std_count != 1 || source_count != 1) goto fail;
    *row_file_rel = source_match;
    *row_dir_abs = dir_abs;
    *flags_out = flags;
    *flags_len = flag_count;
    return 1;
fail:
    free(source_match);
    for (size_t i = 0; i < flag_count; ++i) free(flags[i]);
    free(flags);
    free(dir_abs);
    return 0;
}

char *tk_c_stderr_tail(const char *text, size_t max) {
    if (!text) return tk_strdup("");
    size_t len = strlen(text);
    const char *start = len > max ? text + len - max : text;
    return tk_strdup(start);
}

long tk_c_line_from_diag(const char *text) {
    if (!text) return -1;
    for (const char *p = text; *p; ++p) {
        if (*p == ':' && isdigit((unsigned char)p[1])) {
            char *end = NULL;
            long line = strtol(p + 1, &end, 10);
            if (end && *end == ':') return line;
        }
    }
    return -1;
}

int tk_c_confirmed_c_syntax(const char *stderr_text) {
    if (!stderr_text) return 0;
    TkBuf clean;
    tk_buf_init(&clean);
    for (const char *p = stderr_text; *p; ++p) {
        if (*p != '\r') tk_buf_putc(&clean, *p);
    }
    int errors = 0;
    int ok = 1;
    int generated = 0;
    char *save = NULL;
    char *copy = clean.data ? tk_strdup(clean.data) : NULL;
    tk_buf_free(&clean);
    if (!copy) return 0;
    for (char *line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        const char *marker = strstr(line, "error: ");
        if (marker) {
            ++errors;
            const char *msg = marker + 7;
            if (!(strstr(msg, "expected expression") == msg ||
                  strstr(msg, "expected identifier") == msg ||
                  strstr(msg, "expected declarator") == msg ||
                  strstr(msg, "expected '") == msg ||
                  strstr(msg, "expected (") == msg ||
                  strstr(msg, "extraneous closing") == msg)) {
                ok = 0;
            }
        }
    }
    size_t len = strlen(stderr_text);
    const char *tail = stderr_text + len;
    while (tail > stderr_text && (tail[-1] == '\n' || tail[-1] == '\r')) --tail;
    const char *suffix = "error generated.";
    const char *suffix2 = "errors generated.";
    size_t l1 = strlen(suffix), l2 = strlen(suffix2);
    generated = ((size_t)(tail - stderr_text) >= l1 &&
                 !strncmp(tail - l1, suffix, l1)) ||
                ((size_t)(tail - stderr_text) >= l2 &&
                 !strncmp(tail - l2, suffix2, l2));
    free(copy);
    return errors > 0 && ok && generated;
}
