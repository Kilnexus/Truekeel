#include "proj_internal.h"
#include "delivery_native_internal.h"

static void dp_finding(TkJson *fs, const char *status, const char *rule, const char *path, const char *detail) {
    TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", status); tk_json_object_set_z(f, "rule", rule);
    tk_json_object_set_z(f, "path", path); tk_json_object_set_z(f, "detail", detail); tk_json_array_push(fs, f);
}

static int dp_bind_safety_claim(const TkJson *rep, const char *c, TkJson *ev, char *why, size_t cap) {
    const TkJson *checked = tk_json_get(tk_json_get(tk_json_get(rep, "static_gate"), "safety"), "checked");
    if (!checked || checked->kind != TK_JSON_ARRAY || checked->as.array.len == 0) { snprintf(why, cap, "claim '%s' has no checked safety items", c); return 0; }
    const char *prop = NULL; int full = 0;
    if (!strcmp(c, "bounded-safety-subset")) full = 1;
    else if (!strncmp(c, "safety:", 7) && (!strcmp(c + 7, "memory") || !strcmp(c + 7, "type") || !strcmp(c + 7, "numeric") || !strcmp(c + 7, "lifetime"))) prop = c + 7;
    else { snprintf(why, cap, "claim '%s' has no native evidence producer (missing property or unsupported ownership/contract claim)", c); return 0; }
    size_t matched = 0;
    for (size_t i = 0; i < checked->as.array.len; ++i) {
        const TkJson *it = checked->as.array.items[i];
        if (!full && strcmp(tk_json_get_str(it, "property", ""), prop)) continue;
        ++matched;
        if (strcmp(tk_json_get_str(it, "status", "INCOMPLETE"), "PASSED")) { snprintf(why, cap, "claim '%s' lacks complete PASSED evidence at %s::%s", c, tk_json_get_str(it, "function", "?"), tk_json_get_str(it, "property", "?")); return 0; }
        tk_json_array_push(ev, tk_json_deep_copy(it));
    }
    if (!matched) { snprintf(why, cap, "claim '%s' has zero supporting checked items", c); return 0; }
    return 1;
}

TkJson *dl_build_proof(const TkJson *rep, const TkJson *delivery, TkJson *findings) {
    const TkJson *claims = tk_json_get(delivery, "claims");
    TkJson *covered = tk_json_new_array(0), *evidence = tk_json_new_array(0); int ok = 1;
    if (!claims || claims->kind != TK_JSON_ARRAY || claims->as.array.len == 0) {
        dp_finding(findings, "INCOMPLETE", "TK.DELIVERY.CLAIM", "truekeel.json", "no delivered claim requested; managed build is not a blanket safety claim");
        ok = 0;
    }
    for (size_t i = 0; claims && claims->kind == TK_JSON_ARRAY && i < claims->as.array.len; ++i) {
        if (claims->as.array.items[i]->kind != TK_JSON_STRING) { dp_finding(findings, "INCOMPLETE", "TK.DELIVERY.CLAIM", "truekeel.json", "claim must be a string"); ok = 0; continue; }
        const char *c = claims->as.array.items[i]->as.string.data;
        TkJson *ce = tk_json_new_object(4); tk_json_object_set_z(ce, "claim", c);
        if (!strcmp(c, "managed-build")) {
            tk_json_object_set_z(ce, "status", "PASSED"); tk_json_object_set_z(ce, "source", "native managed-build authorization report");
            tk_json_object_set(ce, "evidence", tk_json_new_array(0));
            tk_json_array_push(covered, tk_json_new_string_z(c)); tk_json_array_push(evidence, ce);
        } else {
            TkJson *ev = tk_json_new_array(0); char why[420] = "";
            if (!dp_bind_safety_claim(rep, c, ev, why, sizeof(why))) {
                dp_finding(findings, "INCOMPLETE", "TK.DELIVERY.CLAIM", "truekeel.json", why); ok = 0; tk_json_free(ce);
            } else {
                tk_json_object_set_z(ce, "status", "PASSED"); tk_json_object_set_z(ce, "source", "static_gate.safety.checked per-function/property items");
                tk_json_object_set(ce, "evidence", ev);
                tk_json_array_push(covered, tk_json_new_string_z(c)); tk_json_array_push(evidence, ce);
            }
        }
    }
    const TkJson *auth = tk_json_get(rep, "authorization");
    const char *rst = tk_json_get_str(rep, "status", "INCOMPLETE");
    if (strcmp(rst, "PASSED")) { dp_finding(findings, "INCOMPLETE", "TK.DELIVERY.PROOF", "install.json", "managed build report is not PASSED"); ok = 0; }
    if (!auth || !tk_json_get_str(auth, "id", "")[0]) { dp_finding(findings, "INCOMPLETE", "TK.DELIVERY.PROOF", "install.json", "managed build report lacks authorization binding"); ok = 0; }
    TkJson *proof = tk_json_new_object(9);
    tk_json_object_set_z(proof, "status", ok ? "PASSED" : "INCOMPLETE");
    tk_json_object_set(proof, "covered_claims", covered);
    tk_json_object_set(proof, "claim_evidence", evidence);
    tk_json_object_set_z(proof, "method", "native N07 managed-build report bound to one authorization; no blanket property or safety inference");
    tk_json_object_set_z(proof, "authorization_id", auth ? tk_json_get_str(auth, "id", "") : "");
    tk_json_object_set_z(proof, "run_id", tk_json_get_str(rep, "run_id", ""));
    tk_json_object_set_z(proof, "snapshot_sha256", auth ? tk_json_get_str(auth, "snapshot_before_sha256", "") : "");
    const TkJson *tool = tk_json_get(rep, "tool");
    tk_json_object_set_z(proof, "tool_sha256", tool ? tk_json_get_str(tool, "sha256", "") : "");
    tk_json_object_set_z(proof, "build_status", rst);
    tk_json_object_set_z(proof, "limits", "each claim binds its own evidence key list; unsupported ownership/contract/test/ABI claims are refused and never inferred from overall status");
    return proof;
}

int dl_proof_artifact_digest(const TkJson *manifest, char out[65]) {
    TkJson *o = tk_json_new_object(2);
    tk_json_object_set(o, "files", tk_json_deep_copy(tk_json_get(manifest, "files")));
    tk_json_object_set(o, "artifacts", tk_json_deep_copy(tk_json_get(manifest, "artifacts")));
    TkBuf b; tk_buf_init(&b); tk_json_write(&b, o, 0, 0);
    tk_sha256_hex(b.data ? b.data : "", b.len, out);
    tk_buf_free(&b); tk_json_free(o); return 1;
}

static void dp_vfinding(TkJson *fs, const char *detail) {
    TkJson *f = tk_json_new_object(5); tk_json_object_set_z(f, "status", "VIOLATED");
    tk_json_object_set_z(f, "rule", "TK.DELIVERY.PROOF"); tk_json_object_set_z(f, "path", "install.json");
    tk_json_object_set_z(f, "detail", detail); tk_json_array_push(fs, f);
}

int dl_verify_proof(const TkJson *m, TkJson *fs) {
    int ok = 1;
    const TkJson *proof = tk_json_get(m, "proof");
    if (!proof || proof->kind != TK_JSON_OBJECT) { dp_vfinding(fs, "missing or invalid proof object"); return 0; }
    if (strcmp(tk_json_get_str(proof, "status", ""), "PASSED")) { dp_vfinding(fs, "proof is not PASSED"); ok = 0; }
    const char *auth = tk_json_get_str(proof, "authorization_id", ""), *run = tk_json_get_str(proof, "run_id", "");
    const char *snap = tk_json_get_str(proof, "snapshot_sha256", ""), *tool = tk_json_get_str(proof, "tool_sha256", "");
    if (!auth[0] || !run[0] || strlen(snap) != 64 || strlen(tool) != 64) { dp_vfinding(fs, "proof lacks valid authorization/run/snapshot/tool identity"); ok = 0; }
    const TkJson *minputs = tk_json_get(m, "inputs");
    if (strcmp(tk_json_get_str(minputs, "snapshot", ""), snap)) { dp_vfinding(fs, "proof snapshot does not match manifest input snapshot"); ok = 0; }
    if (strcmp(tk_json_get_str(minputs, "authorization_id", ""), auth)) { dp_vfinding(fs, "proof authorization_id does not match manifest input authorization"); ok = 0; }
    if (strcmp(tk_json_get_str(minputs, "tool_sha256", ""), tool)) { dp_vfinding(fs, "proof tool_sha256 does not match manifest input tool"); ok = 0; }
    if (strcmp(tk_json_get_str(m, "run_id", ""), run)) { dp_vfinding(fs, "proof run_id does not match manifest run_id"); ok = 0; }
    if (strcmp(tk_json_get_str(proof, "target", ""), tk_json_get_str(m, "target", ""))) { dp_vfinding(fs, "proof target does not match manifest target"); ok = 0; }
    const TkJson *mp = tk_json_get(m, "project"), *pp = tk_json_get(proof, "project");
    if (!mp || !pp || strcmp(tk_json_get_str(mp, "name", ""), tk_json_get_str(pp, "name", "")) || strcmp(tk_json_get_str(mp, "version", ""), tk_json_get_str(pp, "version", ""))) { dp_vfinding(fs, "proof project identity does not match manifest project"); ok = 0; }
    if (strcmp(tk_json_get_str(proof, "build_status", ""), tk_json_get_str(tk_json_get(m, "build"), "status", ""))) { dp_vfinding(fs, "proof build_status does not match manifest build status"); ok = 0; }
    char ad[65] = ""; dl_proof_artifact_digest(m, ad);
    if (strcmp(tk_json_get_str(proof, "artifact_set_sha256", ""), ad)) { dp_vfinding(fs, "proof artifact set hash does not match manifest files/artifacts"); ok = 0; }
    const TkJson *claims = tk_json_get(m, "claims"), *ces = tk_json_get(proof, "claim_evidence");
    if (!claims || claims->kind != TK_JSON_ARRAY || claims->as.array.len == 0) { dp_vfinding(fs, "manifest has no requested claims"); ok = 0; }
    if (!ces || ces->kind != TK_JSON_ARRAY) { dp_vfinding(fs, "proof has no per-claim evidence list"); return 0; }
    for (size_t i = 0; claims && claims->kind == TK_JSON_ARRAY && i < claims->as.array.len; ++i) {
        if (claims->as.array.items[i]->kind != TK_JSON_STRING) { dp_vfinding(fs, "manifest claim is not a string"); ok = 0; continue; }
        const char *c = claims->as.array.items[i]->as.string.data;
        const TkJson *ce = NULL;
        for (size_t k = 0; k < ces->as.array.len; ++k)
            if (!strcmp(tk_json_get_str(ces->as.array.items[k], "claim", ""), c)) { ce = ces->as.array.items[k]; break; }
        if (!ce || strcmp(tk_json_get_str(ce, "status", ""), "PASSED")) { dp_vfinding(fs, "manifest claim lacks matching PASSED claim_evidence"); ok = 0; continue; }
        const TkJson *ev = tk_json_get(ce, "evidence");
        if (!ev || ev->kind != TK_JSON_ARRAY) { dp_vfinding(fs, "claim evidence is not an array"); ok = 0; continue; }
        if (!strcmp(c, "managed-build")) {
            if (strcmp(tk_json_get_str(proof, "build_status", ""), "PASSED")) { dp_vfinding(fs, "managed-build claim proof build_status is not PASSED"); ok = 0; }
            continue;
        }
        if (strncmp(c, "safety:", 7)) { dp_vfinding(fs, "proof contains unsupported claim name"); ok = 0; continue; }
        const char *prop = c + 7;
        int full = !strcmp(c, "bounded-safety-subset");
        if (!full && strcmp(prop, "memory") && strcmp(prop, "type") && strcmp(prop, "numeric") && strcmp(prop, "lifetime")) { dp_vfinding(fs, "safety claim names unsupported property"); ok = 0; continue; }
        if (ev->as.array.len == 0) { dp_vfinding(fs, "safety claim has zero evidence items"); ok = 0; continue; }
        int seen_props[4] = {0,0,0,0};
        for (size_t k = 0; k < ev->as.array.len; ++k) {
            const TkJson *it = ev->as.array.items[k];
            const char *p = tk_json_get_str(it, "property", ""), *st = tk_json_get_str(it, "status", ""), *ru = tk_json_get_str(it, "rule", ""), *ob = tk_json_get_str(it, "object", "");
            int idx = !strcmp(p, "memory") ? 0 : !strcmp(p, "type") ? 1 : !strcmp(p, "numeric") ? 2 : !strcmp(p, "lifetime") ? 3 : -1;
            if (idx < 0 || !ob[0] || strcmp(st, "PASSED")) { dp_vfinding(fs, "safety evidence item has invalid property/identity or is not PASSED"); ok = 0; break; }
            static const char *rules[4] = {"TK.SAFETY.MEMORY", "TK.SAFETY.TYPE", "TK.SAFETY.NUMERIC", "TK.SAFETY.LIFETIME"};
            if (strcmp(p, prop) && !full) { dp_vfinding(fs, "safety evidence property does not match declared claim"); ok = 0; break; }
            if (strcmp(ru, rules[idx])) { dp_vfinding(fs, "safety evidence rule does not match property"); ok = 0; break; }
            seen_props[idx] = 1;
        }
        if (full && ok && !(seen_props[0] && seen_props[1] && seen_props[2] && seen_props[3])) { dp_vfinding(fs, "bounded-safety-subset lacks all four property classes"); ok = 0; }
    }
    return ok;
}
