#include "safe_internal.h"
#include "cli_util.h"

void safe_append_protocol_support(TkJson *summary_out) {
    TkJson *support = tk_json_new_array(0);
    const char *supported[] = {"acquire", "release", "close", "borrow", "transfer", "retain",
        "callback_register", "callback_save", "callback_queue", "callback_post", "callback_dispatch",
        "callback_cancel", "callback_enter", "callback_exit",
        "thread_send", "thread_join"};
    for (size_t s = 0; s < sizeof(supported)/sizeof(supported[0]); ++s)
        tk_json_array_push(support, tk_json_new_string_z(supported[s]));
    TkJson *protocol = tk_json_new_object(3);
    tk_json_object_set(protocol, "supported_effect_kinds", support);
    tk_json_object_set(protocol, "unsupported_examples", tk_new_json_string_array(
        (const char *[]) {"mapping/unmap", "may-fail close branch", "shared writable/COW mapping", "unknown external protocol"}, 4));
    tk_json_object_set_z(protocol, "rule", "any effect kind outside the supported list is TK.ANALYSIS.UNSUPPORTED_EFFECT INCOMPLETE, never a pass");
    tk_json_object_set(summary_out, "protocol_support", protocol);
}
