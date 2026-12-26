#ifndef TRUEKEEL_NATIVE_RULES_INTERNAL_H
#define TRUEKEEL_NATIVE_RULES_INTERNAL_H

#include "workspace.h"

typedef struct CRuleDecl {
    const TkCUnit *unit;
    const TkCDecl *decl;
} CRuleDecl;

typedef struct ZigRuleNode {
    const TkZigUnit *unit;
    const TkZigNode *node;
} ZigRuleNode;

typedef struct CRuleCall {
    const TkCUnit *unit;
    const TkCCall *call;
} CRuleCall;

typedef struct NameSet {
    char **items;
    size_t count;
} NameSet;

int tk_rule_name_has(const NameSet *set, const char *name);
int tk_rule_name_add(NameSet *set, const char *name);
void tk_rule_name_free(NameSet *set);
int tk_rule_closure(const TkWorkspaceConfig *config, const char *target,
                    char **out, size_t *count, size_t cap);
void tk_rule_closure_free(char **items, size_t count);
int tk_rule_in_list(char **items, size_t count, const char *value);

int tk_rule_compare_interface(const CRuleDecl *c_item, const ZigRuleNode *zdecl,
                              const char *direction, TkFindings *findings,
                              int *had_reason, int *had_unknown);
void tk_rule_public_eval(const TkWorkspaceConfig *config, const CRuleDecl *cdecls,
                         size_t cdecl_count, const CRuleDecl *cdefs, size_t cdef_count,
                         const CRuleCall *calls, size_t call_count, TkFindings *findings,
                         int *public_private, int *public_unknown);

#endif
