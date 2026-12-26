#include "rules_internal.h"

int tk_rule_closure(const TkWorkspaceConfig *config, const char *target,
                           char **out, size_t *count, size_t cap) {
    for (size_t i = 0; i < *count; ++i) {
        if (!strcmp(out[i], target)) return 1;
    }
    if (*count >= cap) return 1;
    out[(*count)++] = tk_strdup(target);
    if (!out[*count - 1]) return 0;
    const TkTargetRef *t = NULL;
    for (size_t i = 0; i < config->target_count; ++i) {
        if (!strcmp(config->targets[i].name, target)) {
            t = &config->targets[i];
            break;
        }
    }
    if (t) {
        for (size_t i = 0; i < t->link_count; ++i) {
            for (size_t j = 0; j < config->target_count; ++j) {
                if (!strcmp(config->targets[j].name, t->links[i])) {
                    tk_rule_closure(config, t->links[i], out, count, cap);
                    break;
                }
            }
        }
    }
    return 1;
}

void tk_rule_closure_free(char **items, size_t count) {
    for (size_t i = 0; i < count; ++i) free(items[i]);
    free(items);
}

int tk_rule_in_list(char **items, size_t count, const char *value) {
    for (size_t i = 0; i < count; ++i) {
        if (!strcmp(items[i], value)) return 1;
    }
    return 0;
}

int tk_rule_name_has(const NameSet *set, const char *name) {
    for (size_t i = 0; i < set->count; ++i) {
        if (!strcmp(set->items[i], name)) return 1;
    }
    return 0;
}

int tk_rule_name_add(NameSet *set, const char *name) {
    if (tk_rule_name_has(set, name)) return 1;
    char **next = (char **)tk_realloc(set->items, (set->count + 1) * sizeof(char *));
    if (!next) return 0;
    set->items = next;
    set->items[set->count] = tk_strdup(name);
    if (!set->items[set->count]) return 0;
    ++set->count;
    return 1;
}

void tk_rule_name_free(NameSet *set) {
    for (size_t i = 0; i < set->count; ++i) free(set->items[i]);
    free(set->items);
    set->items = NULL;
    set->count = 0;
}

static int tk_rule_direct_target(const TkWorkspaceConfig *config, const TkTargetRef *target,
                                 const char *name) {
    (void)config;
    if (!strcmp(target->name, name)) return 1;
    for (size_t i = 0; i < target->link_count; ++i) {
        if (!strcmp(target->links[i], name)) return 1;
    }
    return 0;
}

static int tk_rule_seen(const NameSet *seen, const char *key) {
    return tk_rule_name_has(seen, key);
}

static void tk_rule_add_seen(NameSet *seen, const char *key) {
    tk_rule_name_add(seen, key);
}

void tk_workspace_semantic_rules(const TkWorkspaceConfig *config,
                                 const TkCUnit *cunits, size_t cunit_count,
                                 const TkZigUnit *zunits, size_t zunit_count,
                                 TkFindings *findings, TkSemanticResult *result) {
    memset(result, 0, sizeof(*result));
    result->duplicate_status = TK_INCOMPLETE;
    result->public_status = TK_INCOMPLETE;
    result->interface_status = TK_INCOMPLETE;
    int complete = 1;
    for (size_t i = 0; i < cunit_count; ++i) if (cunits[i].status == TK_INCOMPLETE) complete = 0;
    for (size_t i = 0; i < zunit_count; ++i) if (zunits[i].status == TK_INCOMPLETE) complete = 0;

    size_t cdecl_cap = 0, cdef_cap = 0, call_cap = 0, znode_cap = 0;
    for (size_t i = 0; i < cunit_count; ++i) {
        cdecl_cap += cunits[i].decl_count;
        cdef_cap += cunits[i].decl_count;
        call_cap += cunits[i].call_count;
    }
    for (size_t i = 0; i < zunit_count; ++i) znode_cap += zunits[i].node_count;
    CRuleDecl *cdecls = (CRuleDecl *)tk_calloc(cdecl_cap ? cdecl_cap : 1, sizeof(CRuleDecl));
    CRuleDecl *cdefs = (CRuleDecl *)tk_calloc(cdef_cap ? cdef_cap : 1, sizeof(CRuleDecl));
    CRuleCall *calls = (CRuleCall *)tk_calloc(call_cap ? call_cap : 1, sizeof(CRuleCall));
    ZigRuleNode *exports = (ZigRuleNode *)tk_calloc(znode_cap ? znode_cap : 1, sizeof(ZigRuleNode));
    ZigRuleNode *externs = (ZigRuleNode *)tk_calloc(znode_cap ? znode_cap : 1, sizeof(ZigRuleNode));
    if (!cdecls || !cdefs || !calls || !exports || !externs) {
        free(cdecls);
        free(cdefs);
        free(calls);
        free(exports);
        free(externs);
        if (findings && complete == 0) return;
        return;
    }
    size_t cdecl_count = 0, cdef_count = 0, call_count = 0, export_count = 0, extern_count = 0;
    for (size_t i = 0; i < cunit_count; ++i) {
        const TkCUnit *unit = &cunits[i];
        for (size_t d = 0; d < unit->decl_count; ++d) {
            const TkCDecl *decl = &unit->decls[d];
            if (strcmp(decl->kind, "FunctionDecl")) continue;
            cdecls[cdecl_count++] = (CRuleDecl){unit, decl};
            if (decl->is_definition && !decl->is_static) cdefs[cdef_count++] = (CRuleDecl){unit, decl};
        }
        for (size_t c = 0; c < unit->call_count; ++c) {
            calls[call_count++] = (CRuleCall){unit, &unit->calls[c]};
        }
    }
    for (size_t i = 0; i < zunit_count; ++i) {
        const TkZigUnit *unit = &zunits[i];
        for (size_t n = 0; n < unit->node_count; ++n) {
            const TkZigNode *node = &unit->nodes[n];
            if (node->kind != 1) continue;
            if (node->flags & 2) exports[export_count++] = (ZigRuleNode){unit, node};
            if (node->flags & 4) externs[extern_count++] = (ZigRuleNode){unit, node};
        }
    }

    /* TK.DUPLICATE: each linked product closure has one defining responsibility per external symbol. */
    int duplicate_violation = 0;
    NameSet processed_symbols = {0};
    for (size_t p = 0; p < config->target_count; ++p) {
        const char *product = config->targets[p].name;
        size_t cap = config->target_count + 4;
        char **closure = (char **)tk_calloc(cap, sizeof(char *));
        if (!closure) continue;
        size_t closure_count = 0;
        tk_rule_closure(config, product, closure, &closure_count, cap);
        for (size_t di = 0; di < cdef_count; ++di) {
            const CRuleDecl *def = &cdefs[di];
            const char *name = def->decl->name;
            if (!tk_rule_in_list(closure, closure_count, def->unit->target) ||
                tk_rule_name_has(&processed_symbols, name) || !name || !*name) continue;
            typedef struct DupValue { const char *target; const char *file; long line; } DupValue;
            DupValue values[128];
            size_t value_count = 0;
            for (size_t x = 0; x < cdef_count; ++x) {
                const CRuleDecl *other = &cdefs[x];
                if (strcmp(other->decl->name, name) || !tk_rule_in_list(closure, closure_count, other->unit->target)) continue;
                DupValue value = {other->unit->target, other->decl->file ? other->decl->file : "", other->decl->line};
                int exists = 0;
                for (size_t k = 0; k < value_count; ++k) {
                    if (!strcmp(values[k].target ? values[k].target : "", value.target ? value.target : "") &&
                        !strcmp(values[k].file, value.file) && values[k].line == value.line) exists = 1;
                }
                if (!exists && value_count < TK_ARRAY_LEN(values)) values[value_count++] = value;
            }
            for (size_t x = 0; x < export_count; ++x) {
                const ZigRuleNode *other = &exports[x];
                if (strcmp(other->node->name, name) || !tk_rule_in_list(closure, closure_count, other->unit->target)) continue;
                DupValue value = {other->unit->target, other->node->file ? other->node->file : "", other->node->line};
                int exists = 0;
                for (size_t k = 0; k < value_count; ++k) {
                    if (!strcmp(values[k].target ? values[k].target : "", value.target ? value.target : "") &&
                        !strcmp(values[k].file, value.file) && values[k].line == value.line) exists = 1;
                }
                if (!exists && value_count < TK_ARRAY_LEN(values)) values[value_count++] = value;
            }
            if (value_count > 1) {
                duplicate_violation = 1;
                tk_rule_name_add(&processed_symbols, name);
                TkBuf desc;
                tk_buf_init(&desc);
                for (size_t k = 0; k < value_count; ++k) {
                    if (k) tk_buf_puts(&desc, ", ");
                    tk_buf_printf(&desc, "%s:%ld (%s)", values[k].file, values[k].line,
                                  values[k].target ? values[k].target : "");
                }
                for (size_t k = 0; k < value_count; ++k) {
                    TkBuf detail;
                    tk_buf_init(&detail);
                    tk_buf_printf(&detail, "duplicate definition of %s in %s", name,
                                  desc.data ? desc.data : "");
                    tk_findings_add(findings, TK_VIOLATED, "TK.DUPLICATE",
                                    values[k].file, values[k].line, values[k].target, detail.data);
                    tk_buf_free(&detail);
                }
                tk_buf_free(&desc);
            }
        }
        for (size_t zi = 0; zi < export_count; ++zi) {
            const ZigRuleNode *exp = &exports[zi];
            const char *name = exp->node->name;
            if (!tk_rule_in_list(closure, closure_count, exp->unit->target) ||
                tk_rule_name_has(&processed_symbols, name) || !name || !*name) continue;
            typedef struct DupValue { const char *target; const char *file; long line; } DupValue;
            DupValue values[128];
            size_t value_count = 0;
            for (size_t x = 0; x < cdef_count; ++x) {
                const CRuleDecl *other = &cdefs[x];
                if (strcmp(other->decl->name, name) || !tk_rule_in_list(closure, closure_count, other->unit->target)) continue;
                DupValue value = {other->unit->target, other->decl->file ? other->decl->file : "", other->decl->line};
                int exists = 0;
                for (size_t k = 0; k < value_count; ++k) {
                    if (!strcmp(values[k].target ? values[k].target : "", value.target ? value.target : "") &&
                        !strcmp(values[k].file, value.file) && values[k].line == value.line) exists = 1;
                }
                if (!exists && value_count < TK_ARRAY_LEN(values)) values[value_count++] = value;
            }
            for (size_t x = 0; x < export_count; ++x) {
                const ZigRuleNode *other = &exports[x];
                if (strcmp(other->node->name, name) || !tk_rule_in_list(closure, closure_count, other->unit->target)) continue;
                DupValue value = {other->unit->target, other->node->file ? other->node->file : "", other->node->line};
                int exists = 0;
                for (size_t k = 0; k < value_count; ++k) {
                    if (!strcmp(values[k].target ? values[k].target : "", value.target ? value.target : "") &&
                        !strcmp(values[k].file, value.file) && values[k].line == value.line) exists = 1;
                }
                if (!exists && value_count < TK_ARRAY_LEN(values)) values[value_count++] = value;
            }
            if (value_count > 1) {
                duplicate_violation = 1;
                tk_rule_name_add(&processed_symbols, name);
                TkBuf desc;
                tk_buf_init(&desc);
                for (size_t k = 0; k < value_count; ++k) {
                    if (k) tk_buf_puts(&desc, ", ");
                    tk_buf_printf(&desc, "%s:%ld (%s)", values[k].file, values[k].line,
                                  values[k].target ? values[k].target : "");
                }
                for (size_t k = 0; k < value_count; ++k) {
                    TkBuf detail;
                    tk_buf_init(&detail);
                    tk_buf_printf(&detail, "duplicate definition of %s in %s", name,
                                  desc.data ? desc.data : "");
                    tk_findings_add(findings, TK_VIOLATED, "TK.DUPLICATE",
                                    values[k].file, values[k].line, values[k].target, detail.data);
                    tk_buf_free(&detail);
                }
                tk_buf_free(&desc);
            }
        }
        tk_rule_closure_free(closure, closure_count);
    }
    tk_rule_name_free(&processed_symbols);
    result->duplicate_status = duplicate_violation ? TK_VIOLATED : TK_PASSED;
    if (!complete) result->duplicate_status = TK_INCOMPLETE;

    int public_private = 0, public_unknown = 0;
    tk_rule_public_eval(config, cdecls, cdecl_count, cdefs, cdef_count, calls, call_count,
                        findings, &public_private, &public_unknown);
    result->public_status = public_unknown ? TK_INCOMPLETE : (public_private ? TK_VIOLATED : TK_PASSED);
    if (!complete) result->public_status = TK_INCOMPLETE;

    /* TK.INTERFACE: minimal C/Zig fixed-width integer signature matching along direct dependencies. */
    int interface_reason = 0, interface_unknown = 0;
    NameSet seen_pairs = {0};
    for (size_t di = 0; di < cdecl_count; ++di) {
        const CRuleDecl *decl = &cdecls[di];
        if (decl->decl->is_definition) continue;
        const TkTargetRef *caller = NULL;
        for (size_t t = 0; t < config->target_count; ++t) {
            if (!strcmp(config->targets[t].name, decl->unit->target)) caller = &config->targets[t];
        }
        if (!caller) continue;
        for (size_t zi = 0; zi < export_count; ++zi) {
            const ZigRuleNode *exp = &exports[zi];
            if (strcmp(exp->node->name, decl->decl->name) ||
                !tk_rule_direct_target(config, caller, exp->unit->target)) continue;
            TkBuf key;
            tk_buf_init(&key);
            tk_buf_printf(&key, "C-calls-Zig|%s|%ld|%s|%ld",
                          decl->decl->file ? decl->decl->file : "", decl->decl->line,
                          exp->node->file ? exp->node->file : "", exp->node->line);
            if (!tk_rule_seen(&seen_pairs, key.data ? key.data : "")) {
                tk_rule_add_seen(&seen_pairs, key.data ? key.data : "");
                tk_rule_compare_interface(decl, exp, "C-calls-Zig", findings,
                                          &interface_reason, &interface_unknown);
            }
            tk_buf_free(&key);
        }
    }
    for (size_t zi = 0; zi < extern_count; ++zi) {
        const ZigRuleNode *ext = &externs[zi];
        const TkTargetRef *caller = NULL;
        for (size_t t = 0; t < config->target_count; ++t) {
            if (!strcmp(config->targets[t].name, ext->unit->target)) caller = &config->targets[t];
        }
        if (!caller) continue;
        for (size_t di = 0; di < cdef_count; ++di) {
            const CRuleDecl *def = &cdefs[di];
            if (strcmp(def->decl->name, ext->node->name) ||
                !tk_rule_direct_target(config, caller, def->unit->target)) continue;
            TkBuf key;
            tk_buf_init(&key);
            tk_buf_printf(&key, "Zig-calls-C|%s|%ld|%s|%ld",
                          def->decl->file ? def->decl->file : "", def->decl->line,
                          ext->node->file ? ext->node->file : "", ext->node->line);
            if (!tk_rule_seen(&seen_pairs, key.data ? key.data : "")) {
                tk_rule_add_seen(&seen_pairs, key.data ? key.data : "");
                tk_rule_compare_interface(def, ext, "Zig-calls-C", findings,
                                          &interface_reason, &interface_unknown);
            }
            tk_buf_free(&key);
        }
    }
    tk_rule_name_free(&seen_pairs);
    result->interface_status = interface_unknown ? TK_INCOMPLETE
        : (interface_reason ? TK_VIOLATED : TK_PASSED);
    if (!complete) result->interface_status = TK_INCOMPLETE;
    free(cdecls);
    free(cdefs);
    free(calls);
    free(exports);
    free(externs);
}
