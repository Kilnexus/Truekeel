#include "safe_internal.h"
#include "cli_util.h"

void safe_provider_visibility(TkJson *provider, const TkJson *targets, const SafeSource *src,
                                const SafeTokens *tokens, const SafeFunc *fn) {
    int external = !src->lang;
    for (size_t k = fn->lparen; k > 0; --k) {
        const char *s = tokens->items[k - 1].text;
        if (!strcmp(s, ";") || !strcmp(s, "}") || !strcmp(s, "{")) break;
        if (!src->lang && !strcmp(s, "static")) external = 0;
        if (src->lang && !strcmp(s, "export")) external = 1;
    }
    tk_json_object_set_bool(provider, "external", external);
    if (!external || !targets || targets->kind != TK_JSON_OBJECT) return;
    TkJson *users = tk_json_new_array(0);
    for (size_t i = 0; i < targets->as.object.len; ++i) {
        const TkJson *links = tk_json_get(targets->as.object.members[i].value, "links");
        for (size_t j = 0; links && links->kind == TK_JSON_ARRAY && j < links->as.array.len; ++j) {
            const TkJson *link = links->as.array.items[j];
            if (link->kind == TK_JSON_STRING && !strcmp(link->as.string.data, src->target)) {
                tk_json_array_push(users, tk_json_new_string_z(targets->as.object.members[i].key));
                break;
            }
        }
    }
    tk_json_object_set(provider, "linked_by", users);
}

int safe_provider_visible(const SafeCtx *ctx, const TkJson *provider) {
    const char *caller = ctx->target ? ctx->target : "";
    if (!strcmp(tk_json_get_str(provider, "target", ""), caller))
        return tk_json_get_bool(provider, "external", 0) ||
               (ctx->file && !strcmp(ctx->file, tk_json_get_str(provider, "file", "")));
    const TkJson *users = tk_json_get(provider, "linked_by");
    for (size_t i = 0; users && users->kind == TK_JSON_ARRAY && i < users->as.array.len; ++i)
        if (!strcmp(users->as.array.items[i]->as.string.data, caller)) return 1;
    return 0;
}

void safe_load_compile_sources(const char *root, const char *target, const char *rel,
                               SafeSources *out, TkFindings *findings) {
    char *clean = tk_proj_clean_relative(rel);
    char *path = clean ? tk_path_join(root, clean) : tk_strdup(rel);
    free(clean);
    char err[512] = "";
    TkJson *rows = path ? tk_proj_read_json(path, err, sizeof(err)) : NULL;
    free(path);
    if (!rows || rows->kind != TK_JSON_ARRAY) {
        TkBuf d; tk_buf_init(&d); tk_buf_printf(&d, "cannot read compile db '%s' (%s): %s", rel, target, err);
        tk_proj_finding(findings, TK_INCOMPLETE, "TK.ANALYSIS.SOURCE", target, d.data);
        tk_buf_free(&d); tk_json_free(rows); return;
    }
    for (size_t i = 0; i < rows->as.array.len; ++i) {
        const TkJson *row = rows->as.array.items[i];
        const char *file = tk_json_get_str(row, "file", "");
        const char *dir = tk_json_get_str(row, "directory", ".");
        if (!*file) continue;
        char *joined = NULL;
        if (tk_path_is_clean_relative(dir) && strcmp(dir, ".")) {
            char *d = tk_path_join(root, dir); joined = d ? tk_path_join(d, file) : NULL; free(d);
        } else if (!strcmp(dir, ".")) joined = tk_path_join(root, file);
        else joined = tk_strdup(file);
        if (!joined) continue;
        char *relfile = tk_relative_label(root, joined, 1);
        int lang = 0;
        if (relfile && strlen(relfile) >= 4 && !strcmp(relfile + strlen(relfile) - 4, ".zig")) lang = 1;
        if (lang == 0 || lang == 1) {
            const char *add = relfile ? relfile : file;
            safe_source_add(root, target, add, lang, out, findings, 1);
        }
        free(joined); free(relfile);
    }
    tk_json_free(rows);
}

void safe_add_zig_source(const char *root, const char *target, const char *path,
                         SafeSources *out, TkFindings *findings) {
    if (path && *path) safe_source_add(root, target, path, 1, out, findings, 1);
}
