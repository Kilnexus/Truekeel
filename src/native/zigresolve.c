#include "zigresolve.h"

char *tk_zig_normalize_rel(const char *base_dir, const char *spec) {
    if (!spec || !*spec) return NULL;
    if (spec[0] == '/' || spec[0] == '\\' || (isalpha((unsigned char)spec[0]) && spec[1] == ':')) return NULL;
    char *joined = NULL;
    if (base_dir && *base_dir) {
        size_t need = strlen(base_dir) + strlen(spec) + 2;
        joined = (char *)tk_malloc(need);
        if (!joined) return NULL;
        snprintf(joined, need, "%s/%s", base_dir, spec);
    } else {
        joined = tk_strdup(spec);
    }
    if (!joined) return NULL;
    char **parts = NULL;
    size_t count = 0;
    char *save = NULL;
    for (char *part = strtok_r(joined, "/\\", &save); part; part = strtok_r(NULL, "/\\", &save)) {
        if (!*part || !strcmp(part, ".")) continue;
        if (!strcmp(part, "..")) {
            if (!count) {
                free(parts);
                free(joined);
                return NULL;
            }
            --count;
            continue;
        }
        char **next = (char **)tk_realloc(parts, (count + 1) * sizeof(char *));
        if (!next) {
            free(parts);
            free(joined);
            return NULL;
        }
        parts = next;
        parts[count++] = part;
    }
    TkBuf out;
    tk_buf_init(&out);
    for (size_t i = 0; i < count; ++i) {
        if (i && !tk_buf_putc(&out, '/')) {
            tk_buf_free(&out);
            free(parts);
            free(joined);
            return NULL;
        }
        if (!tk_buf_puts(&out, parts[i])) {
            tk_buf_free(&out);
            free(parts);
            free(joined);
            return NULL;
        }
    }
    free(parts);
    free(joined);
    if (!out.data) {
        tk_buf_free(&out);
        return NULL;
    }
    return out.data;
}

static char *tk_zig_dirname_rel(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) return tk_strdup("");
    return tk_strndup(path, (size_t)(slash - path));
}

int tk_zig_module_name_ok(const char *name) {
    if (!name || !*name || !strcmp(name, "root") || !strcmp(name, "std") || !strcmp(name, "builtin")) return 0;
    if (!(isalpha((unsigned char)name[0]) || name[0] == '_')) return 0;
    for (const char *p = name + 1; *p; ++p) {
        if (!(isalnum((unsigned char)*p) || *p == '_')) return 0;
    }
    return 1;
}

static char *tk_zig_lookup_module(const TkJson *modules, const char *name) {
    if (!modules || modules->kind != TK_JSON_OBJECT) return NULL;
    const TkJson *value = tk_json_get(modules, name);
    if (!value || value->kind != TK_JSON_STRING) return NULL;
    return tk_zig_normalize_rel("", value->as.string.data);
}

int tk_zig_resolve_import(const char *root_abs, const char *importing_file,
                                 const char *module, const TkJson *modules,
                                 char **provider, char **gap_detail) {
    *provider = NULL;
    *gap_detail = NULL;
    if (!strcmp(module, "std") || !strcmp(module, "builtin")) {
        *provider = tk_strdup(!strcmp(module, "std") ? "zig:std" : "zig:builtin");
        return *provider != NULL;
    }
    char *rel = NULL;
    if (strlen(module) >= 4 && !strcmp(module + strlen(module) - 4, ".zig")) {
        char *dir = tk_zig_dirname_rel(importing_file);
        rel = tk_zig_normalize_rel(dir ? dir : "", module);
        free(dir);
        if (!rel) {
            *gap_detail = tk_strdup("relative Zig import escapes the project root");
            return 0;
        }
    } else {
        rel = tk_zig_lookup_module(modules, module);
        if (!rel) {
            TkBuf detail;
            tk_buf_init(&detail);
            tk_buf_printf(&detail, "missing Zig module mapping for '%s'", module);
            *gap_detail = tk_strdup(detail.data ? detail.data : "missing Zig module mapping");
            tk_buf_free(&detail);
            return 0;
        }
    }
    char *abs = tk_path_join(root_abs, rel);
    if (!abs || !tk_path_is_file(abs)) {
        TkBuf detail;
        tk_buf_init(&detail);
        tk_buf_printf(&detail, "Zig import file is missing: %s", rel ? rel : module);
        *gap_detail = tk_strdup(detail.data ? detail.data : "Zig import missing");
        tk_buf_free(&detail);
        free(abs);
        free(rel);
        return 0;
    }
    free(abs);
    *provider = rel;
    return 1;
}
