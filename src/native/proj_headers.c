#include "proj_internal.h"

static int pj_hdr_has(const TkJson *array, const char *value) {
    for (size_t i = 0; array && array->kind == TK_JSON_ARRAY && i < array->as.array.len; ++i) {
        if (array->as.array.items[i]->kind == TK_JSON_STRING &&
            !strcmp(array->as.array.items[i]->as.string.data, value)) return 1;
    }
    return 0;
}

static int pj_hdr_reaches(const TkJson *packages, size_t count, const char *from,
                          const char *to, int *seen) {
    if (!strcmp(from, to)) return 1;
    for (size_t i = 0; i < count; ++i) {
        if (seen[i]) continue;
        const TkJson *p = packages->as.array.items[i];
        if (strcmp(tk_json_get_str(p, "name", ""), from)) continue;
        seen[i] = 1;
        const TkJson *depends = tk_json_get(p, "depends");
        for (size_t d = 0; depends && depends->kind == TK_JSON_ARRAY && d < depends->as.array.len; ++d) {
            if (pj_hdr_reaches(packages, count, depends->as.array.items[d]->as.string.data,
                               to, seen)) return 1;
        }
    }
    return 0;
}

static const char *pj_hdr_owner(const TkJson *packages, size_t count, const char *file) {
    const char *owner = NULL;
    size_t best = 0;
    for (size_t i = 0; i < count; ++i) {
        const char *path = tk_json_get_str(packages->as.array.items[i], "path", "");
        TkBuf prefix;
        tk_buf_init(&prefix);
        tk_buf_printf(&prefix, "%s/include/", path);
        size_t len = prefix.len;
        if (!strncmp(file, prefix.data, len) && len > best) {
            best = len;
            owner = tk_json_get_str(packages->as.array.items[i], "name", "");
        }
        tk_buf_free(&prefix);
    }
    return owner;
}

static const char *pj_hdr_source_pkg(const TkJson *packages, size_t count, const char *file) {
    const char *owner = NULL;
    size_t best = 0;
    for (size_t i = 0; i < count; ++i) {
        const char *path = tk_json_get_str(packages->as.array.items[i], "path", "");
        size_t len = strlen(path);
        if (!strncmp(file, path, len) && (file[len] == '/' || file[len] == '\0') && len > best) {
            best = len;
            owner = tk_json_get_str(packages->as.array.items[i], "name", "");
        }
    }
    return owner;
}

static void pj_hdr_add(TkJson *findings, const char *target, const char *owner,
                       const char *file, const TkBuf *detail) {
    TkJson *item = tk_json_new_object(6);
    if (!item) return;
    tk_json_object_set_z(item, "status", "VIOLATED");
    tk_json_object_set_z(item, "rule", "TK.DEP.UNDECLARED");
    tk_json_object_set_z(item, "path", file);
    tk_json_object_set_z(item, "target", target ? target : "");
    tk_json_object_set_z(item, "dependency", owner ? owner : "");
    tk_json_object_set_z(item, "detail", detail->data ? detail->data : "undeclared direct dependency");
    tk_json_array_push(findings, item);
}

TkJson *tk_proj_header_diagnostics(const char *root_abs, const TkJson *config,
                                   const TkJson *eval, const TkJson *static_report) {
    (void)root_abs;
    TkJson *findings = tk_json_new_array(0);
    if (!findings) return NULL;
    const TkJson *packages = tk_json_get(eval, "packages");
    const TkJson *units = tk_json_get(static_report, "units");
    const TkJson *targets = tk_json_get(config, "targets");
    if (!packages || packages->kind != TK_JSON_ARRAY || !units ||
        units->kind != TK_JSON_OBJECT) return findings;
    size_t count = packages->as.array.len;
    for (size_t ui = 0; ui < units->as.object.len; ++ui) {
        const TkJson *unit = units->as.object.members[ui].value;
        if (strcmp(tk_json_get_str(unit, "language", ""), "C")) continue;
        const char *target_name = tk_json_get_str(unit, "target", "");
        const char *unit_file = tk_json_get_str(unit, "file", "");
        const TkJson *target = tk_json_get(targets, target_name);
        const TkJson *uses = target ? tk_json_get(target, "uses") : NULL;
        const char *source_pkg = pj_hdr_source_pkg(packages, count, unit_file);
        const TkJson *headers = tk_json_get(unit, "headers");
        for (size_t hi = 0; headers && headers->kind == TK_JSON_ARRAY && hi < headers->as.array.len; ++hi) {
            const TkJson *header = headers->as.array.items[hi];
            const char *file = tk_json_get_str(header, "file", "");
            const char *owner = pj_hdr_owner(packages, count, file);
            if (!owner) continue;
            int depth = (int)tk_json_get_int(header, "depth", 0);
            TkBuf detail;
            tk_buf_init(&detail);
            if (source_pkg) {
                int *seen = (int *)tk_calloc(count ? count : 1, sizeof(int));
                int reach = seen && (!strcmp(owner, source_pkg) ||
                                     pj_hdr_reaches(packages, count, source_pkg, owner, seen));
                free(seen);
                if (!reach) {
                    tk_buf_printf(&detail,
                                  "source of package %s includes %s from undeclared package %s",
                                  source_pkg, file, owner);
                    pj_hdr_add(findings, target_name, owner, unit_file, &detail);
                }
            } else if (depth == 1) {
                if (!pj_hdr_has(uses, owner)) {
                    tk_buf_printf(&detail,
                                  "target %s includes %s from package %s without a direct uses edge",
                                  target_name, file, owner);
                    pj_hdr_add(findings, target_name, owner, unit_file, &detail);
                }
            } else if (depth > 1) {
                int allowed = 0;
                for (size_t u = 0; uses && uses->kind == TK_JSON_ARRAY && u < uses->as.array.len; ++u) {
                    if (uses->as.array.items[u]->kind != TK_JSON_STRING) continue;
                    const char *direct = uses->as.array.items[u]->as.string.data;
                    int *seen = (int *)tk_calloc(count ? count : 1, sizeof(int));
                    if (seen && pj_hdr_reaches(packages, count, direct, owner, seen)) allowed = 1;
                    free(seen);
                    if (allowed) break;
                }
                if (!allowed) {
                    tk_buf_printf(&detail,
                                  "target %s reaches %s from non-transitive package %s",
                                  target_name, file, owner);
                    pj_hdr_add(findings, target_name, owner, unit_file, &detail);
                }
            }
            tk_buf_free(&detail);
        }
    }
    return findings;
}
