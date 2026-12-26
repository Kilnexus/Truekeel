#include "rules_internal.h"

static int tk_rule_target_index(const TkWorkspaceConfig *config, const char *name) {
    for (size_t i = 0; i < config->target_count; ++i) {
        if (!strcmp(config->targets[i].name, name)) return (int)i;
    }
    return -1;
}

static int tk_rule_deepest_provider(const TkWorkspaceConfig *config, const char *file) {
    int best = -1;
    size_t best_len = 0;
    for (size_t i = 0; i < config->provider_count; ++i) {
        const char *dir = config->providers[i].dir;
        size_t dlen = strlen(dir);
        while (dlen && dir[dlen - 1] == '/') --dlen;
        if (!dlen) continue;
        if (!_strnicmp(file, dir, dlen) && (file[dlen] == '/' || file[dlen] == '\0') &&
            dlen > best_len) {
            best = (int)i;
            best_len = dlen;
        }
    }
    return best;
}


void tk_rule_public_eval(const TkWorkspaceConfig *config, const CRuleDecl *cdecls,
                         size_t cdecl_count, const CRuleDecl *cdefs, size_t cdef_count,
                         const CRuleCall *calls, size_t call_count, TkFindings *findings,
                         int *out_private, int *out_unknown) {
    NameSet *entries = (NameSet *)tk_calloc(config->target_count ? config->target_count : 1, sizeof(NameSet));
    int *derivable = (int *)tk_calloc(config->target_count ? config->target_count : 1, sizeof(int));
    int public_private = 0, public_unknown = 0;
    if (entries && derivable) {
        for (size_t i = 0; i < config->provider_count; ++i) {
            int idx = tk_rule_target_index(config, config->providers[i].name);
            if (idx >= 0) derivable[idx] = 1;
        }
        for (size_t i = 0; i < cdecl_count; ++i) {
            const CRuleDecl *decl = &cdecls[i];
            if (!decl->decl->file) continue;
            int provider = tk_rule_deepest_provider(config, decl->decl->file);
            if (provider < 0) continue;
            int idx = tk_rule_target_index(config, config->providers[provider].name);
            if (idx >= 0 && derivable[idx]) tk_rule_name_add(&entries[idx], decl->decl->name);
        }
        for (size_t ci = 0; ci < call_count; ++ci) {
            const CRuleCall *call = &calls[ci];
            int local_binding = 0;
            for (size_t di = 0; di < cdef_count; ++di) {
                if (!strcmp(cdefs[di].decl->name, call->call->callee) &&
                    !strcmp(cdefs[di].unit->target, call->unit->target)) {
                    local_binding = 1;
                    break;
                }
            }
            if (local_binding) continue;
            size_t cap = config->target_count + 4;
            char **closure = (char **)tk_calloc(cap, sizeof(char *));
            if (!closure) continue;
            size_t closure_count = 0;
            tk_rule_closure(config, call->unit->target, closure, &closure_count, cap);
            for (size_t di = 0; di < cdef_count; ++di) {
                const CRuleDecl *def = &cdefs[di];
                if (strcmp(def->decl->name, call->call->callee) ||
                    !tk_rule_in_list(closure, closure_count, def->unit->target)) continue;
                int idx = tk_rule_target_index(config, def->unit->target);
                const char *detail = NULL;
                int status = TK_PASSED;
                if (idx < 0 || !derivable[idx]) {
                    status = TK_INCOMPLETE;
                    public_unknown = 1;
                    detail = "provider has no derivable public header interface";
                } else if (!tk_rule_name_has(&entries[idx], call->call->callee)) {
                    status = TK_VIOLATED;
                    public_private = 1;
                    static char private_detail[256];
                    snprintf(private_detail, sizeof(private_detail),
                             "call to private entry %s from target %s",
                             call->call->callee, call->unit->target);
                    detail = private_detail;
                } else {
                    continue;
                }
                tk_findings_add(findings, status, "TK.PUBLIC", call->call->file,
                                call->call->line, call->unit->target, detail);
                TkBuf def_detail;
                tk_buf_init(&def_detail);
                tk_buf_printf(&def_detail, "%s; called at %s:%ld", detail,
                              call->call->file ? call->call->file : "", call->call->line);
                tk_findings_add(findings, status, "TK.PUBLIC",
                                def->decl->file ? def->decl->file : "", def->decl->line,
                                def->unit->target, def_detail.data ? def_detail.data : detail);
                tk_buf_free(&def_detail);
            }
            tk_rule_closure_free(closure, closure_count);
        }
        for (size_t i = 0; i < config->target_count; ++i) tk_rule_name_free(&entries[i]);
    }
    free(entries);
    free(derivable);
    *out_private = public_private;
    *out_unknown = public_unknown;
}
