#include "safe_expr_internal.h"

SafeVal safe_eval_call(ExprP *p, const char *name, long line) {
    SafeVal args[12];
    size_t argc = 0;
    char fmt[256] = "";
    int first_string = p->idx + 1 < p->end && p->ctx->tokens->items[p->idx + 1].kind == SAFE_ST_STRING;
    if (first_string) snprintf(fmt, sizeof(fmt), "%s", p->ctx->tokens->items[p->idx + 1].text);
    if (p->idx < p->end && !strcmp(p->ctx->tokens->items[p->idx].text, "(")) {
        size_t close = safe_match_delim(p->ctx->tokens, p->idx, p->end);
        if (close == SIZE_MAX) { safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "unterminated call"); return safe_val_unknown(); }
        p->idx++;
        while (p->idx < close) {
            if (argc < 12) args[argc] = safe_eval_expr_prec(p, 0);
            else safe_skip_expr(p);
            ++argc;
            if (p->idx < close && !strcmp(p->ctx->tokens->items[p->idx].text, ",")) { p->idx++; continue; }
            if (p->idx < close) { safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "cannot parse call arguments"); p->idx = close; break; }
        }
        if (p->idx < close) p->idx = close;
        p->idx = close + 1;
    }
    SafeVal result = safe_val_unknown();
    int handled = 0, invalid = 0;
    const SafeEffectTable *tab = p->ctx->effects;
    int has_contract = 0;
    for (size_t i = 0; tab && i < tab->len; ++i)
        if (!strcmp(tab->items[i].symbol, name)) { has_contract = 1; break; }
    safe_record_call_edge(p->ctx, name, line, has_contract);
    if (!has_contract) safe_apply_recursion_summary(p->ctx, p->state, name, args, argc, &result, &handled, line);
    for (size_t i = 0; tab && i < tab->len; ++i) {
        const SafeEffect *e = &tab->items[i];
        if (strcmp(e->symbol, name)) continue;
        if (e->invalid) { invalid = 1; continue; }
        handled = 1;
        if (!strcmp(e->kind, "acquire")) {
            long long length = 0; int length_known = 0;
            if (e->len_mode == 1) { length = e->len_const; length_known = 1; }
            else if (e->len_mode == 2 && e->len_arg >= 0 && (size_t)e->len_arg < argc) {
                SafeVal lv = args[e->len_arg];
                if (lv.kind == SAFE_V_INT && lv.range_known && lv.lo == lv.hi) { length = lv.lo; length_known = 1; }
                else if (lv.kind == SAFE_V_INT && lv.range_known && lv.hi == lv.lo) { length = lv.hi; length_known = 1; }
            }
            if (!length_known) {
                safe_gap(p->ctx, "TK.MEMORY.BOUNDS_UNKNOWN", line,
                         "acquire length is not a single statically known range; allocation size cannot be proven");
            }
            long long capacity = -1;
            if (length_known) {
                if (length < 0) {
                    safe_violation(p->ctx, 2, "TK.NUMERIC.OVERFLOW", line, "acquire length is negative");
                    length_known = 0;
                } else if (!strcmp(e->len_unit, "bytes")) {
                    capacity = length / (e->elem_bytes > 0 ? e->elem_bytes : 1);
                } else {
                    capacity = length;
                }
            }
            char canon[64] = "";
            int is_ptr = 0, w = 0, u = 0;
            if (!safe_type_from_text(e->type_name, p->ctx->lang, canon, sizeof(canon), &is_ptr, &w, &u))
                snprintf(canon, sizeof(canon), "%s", e->type_name ? e->type_name : "");
            SafeRes res;
            memset(&res, 0, sizeof(res));
            res.alive = 1; res.refcount = 1; res.maybe_fail = e->may_fail; res.capacity = capacity;
            res.param_index = -1;
            res.type_name = canon; res.elem_bytes = e->elem_bytes; res.elem_align = e->elem_align;
            res.source_file = (char *)p->ctx->file; res.line = line; res.owner_var = NULL;
            int rid = -1;
            if (safe_add_resource(p->state, &res, &rid)) {
                result = safe_val_unknown();
                result.kind = SAFE_V_PTR;
                result.ptr_state = SAFE_P_RESOURCE;
                result.res_id = rid;
                result.maybe_null = e->may_fail ? 1 : 0;
                result.nonzero = e->may_fail ? 0 : 1;
                snprintf(result.ptr_type, sizeof(result.ptr_type), "%s", canon);
                result.ptr_elem_bytes = e->elem_bytes;
                result.ptr_elem_align = e->elem_align;
                result.ptr_base_align = e->elem_align;
            }
        } else if (!strcmp(e->kind, "release")) {
            if (e->arg < 0 || (size_t)e->arg >= argc) { safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "release effect argument is missing"); continue; }
            SafeVal av = args[e->arg];
            if (av.kind == SAFE_V_PTR && av.ptr_state == SAFE_P_NULL) continue;
            if (av.kind == SAFE_V_UNINIT) {
                safe_violation(p->ctx, 0, "TK.MEMORY.UNINITIALIZED", line, "release argument is uninitialized");
            } else if (av.kind == SAFE_V_PTR && av.ptr_state == SAFE_P_RESOURCE) {
                if (av.view) {
                    TkBuf d; tk_buf_init(&d);
                    tk_buf_printf(&d, "release of derived view (resource generation %d, offset %lld, length %lld)",
                                  av.res_id, av.view_offset, av.view_len);
                    safe_violation(p->ctx, 3, "TK.LIFETIME.VIEW_RELEASE", line, d.data); tk_buf_free(&d);
                } else {
                    int ri = safe_res_find(p->state, av.res_id);
                    if (ri < 0) safe_gap(p->ctx, "TK.LIFETIME.UNKNOWN_RELEASE", line, "release of an unknown resource instance");
                    else if (!p->state->resources[ri].alive) {
                        TkBuf d; tk_buf_init(&d);
                        tk_buf_printf(&d, "resource %d was already released; release location %s:%ld", av.res_id,
                                      p->state->resources[ri].source_file, p->state->resources[ri].line);
                        safe_violation(p->ctx, 3, "TK.LIFETIME.DOUBLE_FREE", line, d.data); tk_buf_free(&d);
                    } else {
                        SafeRes *res = &p->state->resources[ri];
                        res->may_release = 1;
                        if (res->pending_transfer) {
                            safe_violation(p->ctx, 3, "TK.TRANSFER.UNKNOWN_OUTCOME", line,
                                           "release while a conditional transfer outcome is unresolved");
                        } else if (res->thread_pending) {
                            safe_violation(p->ctx, 3, "TK.THREAD.OWNER_CONFLICT", line,
                                           "release while ownership is handed to a thread and not joined");
                        } else if (res->callback_registered) {
                            safe_violation(p->ctx, 3, "TK.CALLBACK.REGISTERED_RELEASE", line,
                                           "release while a callback is still registered; cancel it first");
                        } else if (res->refcount > 1) {
                            res->refcount--;
                        } else {
                            res->alive = 0; res->refcount = 0;
                            size_t keep = 0;
                            for (size_t b = 0; b < p->state->borrow_count; ++b)
                                if (p->state->borrows[b].res_id != av.res_id) p->state->borrows[keep++] = p->state->borrows[b];
                            p->state->borrow_count = keep;
                        }
                    }
                }
            } else if (av.kind == SAFE_V_PTR && av.ptr_state == SAFE_P_UNKNOWN) {
                safe_gap(p->ctx, "TK.LIFETIME.UNKNOWN_RELEASE", line, "release of a pointer with unknown provenance");
            } else {
                safe_gap(p->ctx, "TK.LIFETIME.UNKNOWN_RELEASE", line, "release of a non-resource pointer is unsupported");
            }
            result = safe_val_int(0, 0, 32, 0, 1);
        } else if (!strcmp(e->kind, "borrow")) {
            if (e->arg < 0 || (size_t)e->arg >= argc) { safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "borrow effect argument is missing"); continue; }
            SafeVal base = args[e->arg];
            SafeVal off = safe_val_unknown(), len = safe_val_unknown();
            if (e->offset_mode == 1) off = safe_val_int(e->offset_const, e->offset_const, 64, 0, 1);
            else if (e->offset_mode == 2 && e->offset_arg >= 0 && (size_t)e->offset_arg < argc) off = args[e->offset_arg];
            if (e->len_mode == 1) len = safe_val_int(e->len_const, e->len_const, 64, 0, 1);
            else if (e->len_mode == 2 && e->len_arg >= 0 && (size_t)e->len_arg < argc) len = args[e->len_arg];
            if (base.kind != SAFE_V_PTR || base.ptr_state != SAFE_P_RESOURCE) {
                safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "borrow base is not a known resource pointer");
                continue;
            }
            int ri = safe_res_find(p->state, base.res_id);
            if (ri < 0) { safe_gap(p->ctx, "TK.LIFETIME.UNKNOWN_RELEASE", line, "borrow base resource is unknown"); continue; }
            SafeRes *res = &p->state->resources[ri];
            if (!res->alive) {
                safe_violation(p->ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line, "borrow from an already released resource");
                continue;
            }
            if (res->thread_pending) {
                safe_violation(p->ctx, 3, "TK.THREAD.OWNER_CONFLICT", line,
                               "borrow while ownership is handed to a thread and not joined");
                continue;
            }
            long long o = off.kind == SAFE_V_INT && off.range_known && off.lo == off.hi ? off.lo : LLONG_MIN;
            long long ln = len.kind == SAFE_V_INT && len.range_known && len.lo == len.hi ? len.lo : LLONG_MIN;
            if (o == LLONG_MIN || ln == LLONG_MIN || res->capacity < 0) {
                safe_gap(p->ctx, "TK.MEMORY.BOUNDS_UNKNOWN", line,
                         "borrow offset/length or base capacity is not statically known");
            } else {
                long long base_cap = base.view ? base.view_len : res->capacity;
                long long base_off = base.view ? base.view_offset : 0;
                if (o < 0 || ln < 0 || o > base_cap || ln > base_cap - o) {
                    TkBuf d; tk_buf_init(&d);
                    tk_buf_printf(&d, "borrow [%lld,%lld) exceeds resource generation %d capacity %lld (acquired at %s:%ld)",
                                  o, o + ln, base.res_id, base_cap, res->source_file, res->line);
                    safe_violation(p->ctx, 0, "TK.MEMORY.BOUNDS", line, d.data); tk_buf_free(&d);
                } else {
                    int readonly = !strcmp(e->borrow_mode, "read");
                    for (size_t b = 0; b < p->state->borrow_count; ++b) {
                        SafeBorrow *old = &p->state->borrows[b];
                        if (old->res_id != base.res_id) continue;
                        long long os = old->offset + base_off, oe = os + old->length;
                        long long ns = o + base_off, ne = ns + ln;
                        if (oe <= ns || ne <= os) continue;
                        if (old->readonly && readonly) continue;
                        TkBuf d; tk_buf_init(&d);
                        tk_buf_printf(&d, "borrow ranges overlap on resource %d: existing [%lld,%lld) %s, new [%lld,%lld) %s",
                                      base.res_id, old->offset, old->offset + old->length,
                                      old->readonly ? "read" : "write", o, o + ln,
                                      readonly ? "read" : "write");
                        safe_violation(p->ctx, 3, "TK.LIFETIME.BORROW_CONFLICT", line, d.data);
                        tk_buf_free(&d);
                        break;
                    }
                    SafeBorrow nb = {base.res_id, o + base_off, ln, readonly};
                    SafeBorrow *next = (SafeBorrow *)tk_realloc(p->state->borrows,
                        (p->state->borrow_count + 1) * sizeof(SafeBorrow));
                    if (next) { p->state->borrows = next; p->state->borrows[p->state->borrow_count++] = nb; }
                    result = base;
                    result.view = 1;
                    result.view_offset = o + base_off;
                    result.view_len = ln;
                    result.view_base = result.view_offset;
                    result.view_readonly = readonly;
                }
            }
        } else if (!strcmp(e->kind, "transfer")) {
            if (e->arg < 0 || (size_t)e->arg >= argc) {
                safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "transfer arg missing"); continue;
            }
            SafeVal av = args[e->arg];
            if (av.kind == SAFE_V_PTR && av.ptr_state == SAFE_P_RESOURCE) {
                int ri = safe_res_find(p->state, av.res_id);
                if (ri < 0) { safe_gap(p->ctx, "TK.TRANSFER.UNKNOWN", line, "transfer source unknown"); continue; }
                SafeRes *res = &p->state->resources[ri];
                res->may_release = 1;
                if (!res->alive) {
                    safe_violation(p->ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line, "transfer from released resource"); continue;
                }
                if (res->thread_pending) {
                    safe_violation(p->ctx, 3, "TK.THREAD.OWNER_CONFLICT", line, "transfer while thread pending"); continue;
                }
                if (res->callback_registered) {
                    safe_violation(p->ctx, 3, "TK.CALLBACK.REGISTERED_RELEASE", line, "transfer while callback live"); continue;
                }
                if (e->has_cond_result_eq) {
                    res->pending_transfer = 1;
                    result = safe_val_int(0, 0, 32, 0, 0);
                    result.pending_res_id = av.res_id;
                    result.nonzero = 0;
                } else {
                    res->alive = 0; res->refcount = 0; res->pending_transfer = 0;
                    size_t keep = 0;
                    for (size_t b = 0; b < p->state->borrow_count; ++b)
                        if (p->state->borrows[b].res_id != av.res_id) p->state->borrows[keep++] = p->state->borrows[b];
                    p->state->borrow_count = keep;
                    result = safe_val_int(0, 0, 32, 0, 0);
                }
            } else if (av.kind == SAFE_V_PTR && av.ptr_state == SAFE_P_NULL) {
                result = safe_val_int(0, 0, 32, 0, 0);
            } else {
                safe_gap(p->ctx, "TK.TRANSFER.UNKNOWN", line, "transfer arg not a known resource");
            }
        } else if (!strcmp(e->kind, "retain")) {
            safe_eval_retain_ext(p->ctx, p->state, e, args, argc, line, &result);
        } else if (!strcmp(e->kind, "close")) {
            safe_eval_close_ext(p->ctx, p->state, e, args, argc, line, &result);
        } else if (!strcmp(e->kind, "callback_save") || !strcmp(e->kind, "callback_queue") ||
                   !strcmp(e->kind, "callback_post") || !strcmp(e->kind, "callback_dispatch")) {
            safe_eval_callback_ext(p->ctx, p->state, e, args, argc, line, &result);
        } else if (!strcmp(e->kind, "thread_send") || !strcmp(e->kind, "thread_join")) {
            safe_eval_thread_ext(p->ctx, p->state, e, args, argc, line, &result);
        } else if (!strcmp(e->kind, "callback_register") || !strcmp(e->kind, "callback_cancel") ||
                   !strcmp(e->kind, "callback_enter") || !strcmp(e->kind, "callback_exit")) {
            const char *kind = e->kind;
            if (e->arg < 0 || (size_t)e->arg >= argc) {
                safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED", line, "callback arg missing"); continue;
            }
            SafeVal av = args[e->arg];
            if (av.kind == SAFE_V_PTR && av.ptr_state == SAFE_P_RESOURCE) {
                int ri = safe_res_find(p->state, av.res_id);
                if (ri < 0) { safe_gap(p->ctx, "TK.CALLBACK.UNKNOWN", line, "callback resource unknown"); continue; }
                SafeRes *res = &p->state->resources[ri];
                if (!res->alive) { safe_violation(p->ctx, 3, "TK.LIFETIME.USE_AFTER_FREE", line, "callback on released resource"); continue; }
                if (!strcmp(kind, "callback_register")) {
                    if (res->callback_registered) safe_violation(p->ctx, 3, "TK.CALLBACK.DOUBLE_REGISTER", line, "callback already registered");
                    else res->callback_registered = 1;
                } else if (!strcmp(kind, "callback_cancel")) {
                    if (!res->callback_registered) safe_violation(p->ctx, 3, "TK.CALLBACK.CANCEL_UNREGISTERED", line, "cancel without a registered callback");
                    else if (res->callback_active) safe_violation(p->ctx, 3, "TK.CALLBACK.CANCEL_ACTIVE", line, "cancel while callback is active");
                    else { res->callback_registered = 0; res->callback_pending = 0; res->callback_saved = 0; }
                } else if (!strcmp(kind, "callback_enter")) {
                    if (!res->callback_registered) safe_violation(p->ctx, 3, "TK.CALLBACK.ENTER_UNREGISTERED", line, "callback enter without registration");
                    else if (res->callback_active) safe_violation(p->ctx, 3, "TK.CALLBACK.REENTRANT", line, "reentrant callback entry on the same registration");
                    else res->callback_active = 1;
                } else if (!strcmp(kind, "callback_exit")) {
                    if (!res->callback_active) safe_violation(p->ctx, 3, "TK.CALLBACK.EXIT_UNREGISTERED", line, "callback exit without active entry");
                    else res->callback_active = 0;
                } else {
                    safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED_EFFECT", line, "unknown callback lifecycle event");
                }
            } else {
                safe_gap(p->ctx, "TK.CALLBACK.UNKNOWN", line, "callback effect argument is not a known resource pointer");
            }
            result = safe_val_int(0, 0, 32, 0, 1);
        } else {
            safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED_EFFECT", line, "effect kind is not modeled by local safety analysis");
        }
    }
    if (invalid) safe_gap(p->ctx, "TK.ANALYSIS.CONTRACT", line, "contract effect is incomplete for this call");
    if (!handled) handled = safe_eval_extra_call(p->ctx, p->state, name, first_string ? fmt : NULL, args, argc, line, &result);
    if (!handled) {
        int ptr_ret = 0;
        const SafeTokens *all = p->ctx->tokens;
        for (size_t ti = 1; all && ti + 1 < all->len; ++ti) {
            if (all->items[ti].kind != SAFE_ST_IDENT || strcmp(all->items[ti].text, name) || strcmp(all->items[ti + 1].text, "(")) continue;
            const char *prev = all->items[ti - 1].text;
            if (prev[0] && prev[strlen(prev) - 1] == '*') { ptr_ret = 1; break; }
        }
        TkBuf d; tk_buf_init(&d);
        tk_buf_printf(&d, "call to %s has no verified local effect summary (result and side effects unknown)", name);
        safe_gap(p->ctx, "TK.ANALYSIS.UNSUPPORTED_CALL", line, d.data);
        tk_buf_free(&d);
        if (ptr_ret) {
            result = safe_val_unknown(); result.kind = SAFE_V_PTR; result.ptr_state = SAFE_P_UNKNOWN; result.maybe_null = 1; result.res_id = -1;
        }
    }
    return result;
}
