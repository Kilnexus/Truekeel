#include "safe_internal.h"

void safe_scope_finish(TkJson *summary_out, TkJson *functions, TkJson *providers, TkJson *rec_report) {
    TkJson *edges = tk_json_new_array(0);
    for (size_t fi = 0; fi < functions->as.array.len; ++fi) {
        const TkJson *ce = tk_json_get(functions->as.array.items[fi], "call_edges");
        if (ce && ce->kind == TK_JSON_ARRAY)
            for (size_t e = 0; e < ce->as.array.len; ++e)
                tk_json_array_push(edges, tk_json_deep_copy(ce->as.array.items[e]));
    }
    TkJson *callgraph = tk_json_new_object(2);
    tk_json_object_set(callgraph, "nodes", tk_json_deep_copy(providers));
    tk_json_object_set(callgraph, "edges", edges);
    tk_json_object_set(summary_out, "callgraph", callgraph);
    safe_append_protocol_support(summary_out);
    if (rec_report) tk_json_object_set(summary_out, "recursion", rec_report);
}
