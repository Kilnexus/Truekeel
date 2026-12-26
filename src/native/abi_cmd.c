#include "abi_internal.h"

static TkJson *abi_support_item(const char *feature, const char *status, const char *detail) {
    TkJson *item = tk_json_new_object(3);
    if (!item) return NULL;
    tk_json_object_set_z(item, "feature", feature);
    tk_json_object_set_z(item, "status", status);
    tk_json_object_set_z(item, "detail", detail);
    return item;
}

static TkJson *abi_support_matrix(void) {
    TkJson *a = tk_json_new_array(0);
    if (!a) return NULL;
    tk_json_array_push(a, abi_support_item("fixed_width_integer", "SUPPORTED", "measured from Clang and Zig frontends"));
    tk_json_array_push(a, abi_support_item("pointer_and_const", "SUPPORTED", "pointer level and pointee type compared; nullability is recorded as semantic"));
    tk_json_array_push(a, abi_support_item("named_struct_union_layout", "SUPPORTED_BY_MEASUREMENT", "size, alignment and named field offsets measured for the target"));
    tk_json_array_push(a, abi_support_item("fixed_array", "SUPPORTED", "length and element type compared"));
    tk_json_array_push(a, abi_support_item("function_pointer", "SUPPORTED_C_ABI", "calling convention must be C; other conventions block"));
    tk_json_array_push(a, abi_support_item("zig_slice_vs_c_pointer", "REJECTED", "a slice is a fat pointer and is not accepted as a C pointer"));
    tk_json_array_push(a, abi_support_item("variadic", "UNSUPPORTED", "C variadic interfaces are INCOMPLETE in this bounded package"));
    tk_json_array_push(a, abi_support_item("bitfield", "UNSUPPORTED", "bitfield layout stays INCOMPLETE"));
    tk_json_array_push(a, abi_support_item("other_calling_conventions", "UNSUPPORTED", "stdcall/fastcall and non-C Zig conventions stay INCOMPLETE"));
    tk_json_array_push(a, abi_support_item("enum_and_union", "SUPPORTED_BY_MEASUREMENT", "named enum/union sizes and offsets measured where available; unsupported forms stay INCOMPLETE"));
    return a;
}

int tk_proj_abi_main(int argc, char **argv) {
    const char *root = NULL, *zig_arg = NULL, *report_path = NULL;
    const char *explicit_contracts[32];
    size_t explicit_count = 0;
    const char *previous_path = NULL;
    for (int i = 0; i < argc; ++i) {
        if (!strcmp(argv[i], "--root") && i + 1 < argc) root = argv[++i];
        else if (!strcmp(argv[i], "--zig") && i + 1 < argc) zig_arg = argv[++i];
        else if (!strcmp(argv[i], "--report") && i + 1 < argc) report_path = argv[++i];
        else if (!strcmp(argv[i], "--json") && i + 1 < argc) report_path = argv[++i];
        else if (!strcmp(argv[i], "--previous") && i + 1 < argc) previous_path = argv[++i];
        else if (!strcmp(argv[i], "--contract") && i + 1 < argc && explicit_count < 32)
            explicit_contracts[explicit_count++] = argv[++i];
        else {
            fprintf(stderr, "INCOMPLETE [TK.CLI] abi options: --root DIR [--contract FILE]... [--previous FILE] [--report FILE] [--zig FILE]\n");
            return TK_INCOMPLETE;
        }
    }
    if (!root) {
        fprintf(stderr, "INCOMPLETE [TK.CLI] abi requires --root\n");
        return TK_INCOMPLETE;
    }
    char *root_abs = tk_proj_full_path(root);
    if (!root_abs) {
        fprintf(stderr, "INCOMPLETE [TK.ABI] cannot resolve project root\n");
        return TK_INCOMPLETE;
    }
    char err[512] = "";
    char *config_path = tk_path_join(root_abs, "truekeel.json");
    TkJson *config = config_path ? tk_proj_read_json(config_path, err, sizeof(err)) : NULL;
    free(config_path);
    if (!config) {
        fprintf(stderr, "INCOMPLETE [TK.ABI] cannot read truekeel.json: %s\n", err);
        free(root_abs);
        return TK_INCOMPLETE;
    }
    TkToolInfo tool;
    tk_tool_init(&tool);
    const char *zig_input = zig_arg && *zig_arg ? zig_arg : (getenv("TRUEKEEL_ZIG") && *getenv("TRUEKEEL_ZIG") ? getenv("TRUEKEEL_ZIG") : "zig");
    if (!tk_tool_discover(zig_input, &tool)) {
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "Zig 0.17.1 toolchain unavailable: %s", tool.error);
        fprintf(stderr, "INCOMPLETE [TK.ABI.TOOL] %s\n", d.data);
        tk_buf_free(&d);
        tk_json_free(config); tk_tool_free(&tool); free(root_abs);
        return TK_INCOMPLETE;
    }
    TkFindings findings;
    tk_findings_init(&findings);
    TkJson *ws = tk_workspace_check(root_abs, NULL, tool.zig_exe);
    TkJson *layouts = NULL;
    if (!ws) {
        tk_proj_finding(&findings, TK_INCOMPLETE, "TK.ABI.WORKSPACE", "truekeel.json",
                        "native workspace analysis did not produce facts for ABI comparison");
    } else {
        tk_proj_abi_layouts(root_abs, config, ws, tool.zig_exe, &layouts, &findings);
    }
    if (!layouts) layouts = tk_json_new_object(5);
    TkJson *pairs = ws ? abi_collect_pairs(root_abs, config, ws, layouts, &findings)
                       : tk_json_new_array(0);
    if (!pairs) pairs = tk_json_new_array(0);
    char **contract_paths = NULL;
    size_t contract_count = 0;
    if (explicit_count) {
        contract_paths = (char **)tk_calloc(explicit_count, sizeof(char *));
        if (contract_paths) for (size_t i = 0; i < explicit_count; ++i)
            contract_paths[contract_count++] = tk_strdup(explicit_contracts[i]);
    } else {
        const TkJson *ver = tk_json_get(config, "verification");
        const TkJson *contracts = ver ? tk_json_get(ver, "contracts") : NULL;
        for (size_t i = 0; contracts && contracts->kind == TK_JSON_ARRAY && i < contracts->as.array.len; ++i) {
            if (contracts->as.array.items[i]->kind != TK_JSON_STRING) continue;
            char *rel = tk_proj_clean_relative(contracts->as.array.items[i]->as.string.data);
            char *path = rel ? tk_path_join(root_abs, rel) : NULL;
            free(rel);
            if (path) {
                char **next = (char **)tk_realloc(contract_paths, (contract_count + 1) * sizeof(char *));
                if (next) { contract_paths = next; contract_paths[contract_count++] = path; }
                else free(path);
            }
        }
    }
    TkJson *previous = previous_path ? tk_proj_read_json(previous_path, err, sizeof(err)) : NULL;
    TkJson *contracts = NULL, *loaded = NULL;
    int contract_status = TK_PASSED, requested = 0;
    if (!tk_proj_abi_contracts(root_abs, config, pairs, "x86_64-windows-gnu",
                               contract_paths, contract_count, previous, &findings,
                               &contract_status, &contracts, &loaded, &requested)) {
        contracts = tk_json_new_object(3);
        tk_json_object_set_z(contracts, "status", "INCOMPLETE");
        tk_json_object_set(contracts, "bindings", tk_json_new_array(0));
        tk_json_object_set(contracts, "findings", tk_json_new_array(0));
        loaded = loaded ? loaded : tk_json_new_array(0);
    }
    if (requested && pairs->as.array.len == 0) {
        tk_proj_finding(&findings, TK_INCOMPLETE, "TK.ABI.EMPTY", "truekeel.json",
                        "contracts were supplied but no cross-language interface pair was found");
    }
    int has_zig_target = 0;
    const TkJson *targets = tk_json_get(config, "targets");
    for (size_t i = 0; targets && targets->kind == TK_JSON_OBJECT && i < targets->as.object.len; ++i) {
        const char *kind = tk_json_get_str(targets->as.object.members[i].value, "kind", "");
        if (!strncmp(kind, "zig", 3)) has_zig_target = 1;
    }
    int applicable = pairs->as.array.len > 0 || requested || has_zig_target;
    tk_findings_sort(&findings);
    int status = tk_findings_status(&findings, TK_PASSED);
    TkJson *report = tk_json_new_object(12);
    char rid[33] = "";
    tk_run_id(rid);
    tk_json_object_set_int(report, "schema", 1);
    tk_json_object_set_z(report, "run_id", rid);
    tk_json_object_set_z(report, "status", tk_status_name(status));
    tk_json_object_set_z(report, "target", "x86_64-windows-gnu");
    tk_json_object_set_z(report, "root", root_abs);
    tk_json_object_set_bool(report, "applicable", applicable);
    tk_json_object_set(report, "pairs", pairs);
    tk_json_object_set(report, "layouts", layouts);
    tk_json_object_set(report, "contracts", contracts);
    tk_json_object_set(report, "loaded_contracts", loaded);
    tk_json_object_set(report, "findings", tk_findings_to_json(&findings));
    tk_json_object_set(report, "support", abi_support_matrix());
    TkJson *layers = tk_json_new_object(4);
    int abi_findings = 0;
    for (size_t i = 0; i < findings.len; ++i)
        if (!strncmp(findings.items[i].rule, "TK.ABI", 6)) abi_findings = 1;
    tk_json_object_set_z(layers, "abi", abi_findings ? "CHECK_FINDINGS" : "PASSED");
    tk_json_object_set_z(layers, "contract", requested ? tk_json_get_str(contracts, "status", "INCOMPLETE") : "NOT_REQUESTED");
    tk_json_object_set_z(layers, "caller", "NOT_VERIFIED_BY_ABI");
    tk_json_object_set_z(layers, "implementation", requested ? "UNVERIFIED" : "NOT_REQUESTED");
    tk_json_object_set(report, "layers", layers);
    if (!report_path || !*report_path) report_path = ".tmp/report-abi.json";
    char werr[512] = "";
    if (!tk_proj_write_json(report_path, report, werr, sizeof(werr))) {
        fprintf(stderr, "INCOMPLETE [TK.REPORT.WRITE] %s\n", werr);
        status = TK_INCOMPLETE;
    }
    printf("ABI analysis  %s  pairs=%zu layouts=%zu contracts=%zu  %s\n",
           tk_status_name(status), pairs->as.array.len,
           tk_json_get(layouts, "compared") && tk_json_get(layouts, "compared")->kind == TK_JSON_ARRAY ?
           tk_json_get(layouts, "compared")->as.array.len : 0,
           tk_json_get(contracts, "bindings") && tk_json_get(contracts, "bindings")->kind == TK_JSON_ARRAY ?
           tk_json_get(contracts, "bindings")->as.array.len : 0, report_path);
    for (size_t i = 0; i < findings.len; ++i)
        printf("  %s [%s] %s  %s\n", tk_status_name(findings.items[i].status),
               findings.items[i].rule, findings.items[i].path, findings.items[i].detail);
    tk_json_free(report); tk_json_free(previous); tk_json_free(ws); tk_json_free(config);
    for (size_t i = 0; i < contract_count; ++i) free(contract_paths[i]);
    free(contract_paths);
    tk_findings_free(&findings);
    tk_tool_free(&tool);
    free(root_abs);
    return status;
}
