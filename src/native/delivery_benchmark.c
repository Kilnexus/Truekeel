#include "proj_internal.h"
#include "managed_exec.h"
#include "delivery_native_internal.h"

int dl_benchmark_main(const char *root_in, const char *work_in, int samples, const char *zig, const char *report, const char *policy) {
    if (samples < 1) samples = 1; if (samples > 20) samples = 20;
    char *root = tk_proj_full_path(root_in), *work = tk_proj_full_path(work_in);
    if (!root || !work) { free(root); free(work); return pj_emit_failure("TK.DELIVERY.BENCHMARK", "cannot resolve benchmark root/work"); }
    if (!tk_path_is_dir(work)) tk_path_ensure_dir(work);
    TkJson *arr = tk_json_new_array(0), *findings = tk_json_new_array(0); int overall = TK_PASSED;
    for (int i = 0; i < samples; ++i) {
        ULONGLONG t0 = GetTickCount64();
        int rc = tk_managed_execute(root, zig, 0, NULL, NULL, policy);
        ULONGLONG dt = GetTickCount64() - t0;
        TkJson *s = tk_json_new_object(5); tk_json_object_set_int(s, "index", i);
        tk_json_object_set_z(s, "condition", i == 0 ? "cold-observed" : "warm-observed");
        tk_json_object_set_int(s, "seconds_ms", (long long)dt); tk_json_object_set_z(s, "status", tk_status_name(rc));
        tk_json_array_push(arr, s);
        if (rc != TK_PASSED) {
            overall = overall == TK_INCOMPLETE || rc == TK_INCOMPLETE ? TK_INCOMPLETE : rc;
            TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", tk_status_name(rc));
            tk_json_object_set_z(f, "rule", "TK.DELIVERY.BENCHMARK"); tk_json_object_set_z(f, "path", "benchmark");
            tk_json_object_set_z(f, "detail", "benchmark sample build did not pass"); tk_json_array_push(findings, f);
        }
    }
    TkJson *out = tk_json_new_object(10);
    tk_json_object_set_z(out, "format", "truekeel.benchmark/1"); tk_json_object_set_z(out, "status", tk_status_name(overall));
    tk_json_object_set(out, "samples", arr); tk_json_object_set(out, "findings", findings);
    tk_json_object_set_int(out, "sample_count", samples);
    tk_json_object_set_z(out, "peak_memory", "not_sampled");
    tk_json_object_set_z(out, "process_tree", "not_sampled");
    tk_json_object_set_z(out, "limits", "no performance threshold configured: observation-only; no OS process-tree/memory probe yet; each sample performs a real managed build");
    char err[256] = "";
    if (report) { TkJson *wrapped = tk_json_new_object(3); tk_json_object_set(wrapped, "status", tk_json_new_string_z(tk_status_name(overall)));
        tk_json_object_set(wrapped, "benchmark", tk_json_deep_copy(out)); tk_json_object_set(wrapped, "findings", tk_json_deep_copy(findings));
        tk_proj_write_json(report, wrapped, err, sizeof(err)); tk_json_free(wrapped); }
    printf("Delivery benchmark  %s  samples=%d  peak_memory=not_sampled\n", tk_status_name(overall), samples);
    tk_json_free(out); free(root); free(work); return overall;
}
