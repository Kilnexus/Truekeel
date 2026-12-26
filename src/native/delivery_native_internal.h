#ifndef TRUEKEEL_NATIVE_DELIVERY_INTERNAL_H
#define TRUEKEEL_NATIVE_DELIVERY_INTERNAL_H

#include "proj_internal.h"

int dl_verify_tree(const char *dir, TkJson **manifest_out, TkJson **findings_out, int *status_out);
int dl_install(int argc, char **argv, const char *root, const char *into, const char *zig, const char *report_path, const char *policy);
int dl_consume_main(const char *dir, const char *work, const char *zig, const char *report);
int dl_benchmark_main(const char *root, const char *work, int samples, const char *zig, const char *report, const char *policy);
int dl_core_main(const char *dll, const char *work_in, const char *zig, const char *report);
TkJson *dl_build_proof(const TkJson *report, const TkJson *delivery, TkJson *findings);
int dl_proof_artifact_digest(const TkJson *manifest, char out[65]);
int dl_verify_proof(const TkJson *manifest, TkJson *findings);

#endif
