#include <stdint.h>
#include "resource.h"
int main(void) {
    return 0;
}
int c_calls_zig(int mode) {
    TkQueue *q = tk_queue_new();
    TkBuf *first = tk_acquire(4);
    TkBuf *second = tk_acquire(4);
    if (q == 0 || first == 0 || second == 0) {
        tk_release(first);
        tk_release(second);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push(q, first) != 0) {
        tk_release(first);
        tk_release(second);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push(q, second) == 0) {
        tk_queue_clear(q);
    } else {
        tk_release(second);
        tk_queue_clear(q);
    }
    if (mode == 0) {
        return 0;
    }
    return 0;
}

int c_calls_zig_bad_alias(void) {
    TkQueue *q = tk_queue_new();
    TkBuf *first = tk_acquire(4);
    if (q == 0 || first == 0) {
        tk_release(first);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push(q, first) != 0) {
        tk_release(first);
        tk_queue_clear(q);
        return -1;
    }
    tk_release(first);
    tk_queue_clear(q);
    return 0;
}

int c_calls_zig_bad_leak(void) {
    TkQueue *q = tk_queue_new();
    TkBuf *first = tk_acquire(4);
    TkBuf *second = tk_acquire(4);
    if (q == 0 || first == 0 || second == 0) {
        tk_release(first);
        tk_release(second);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push(q, first) != 0) {
        tk_release(first);
        tk_release(second);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push(q, second) != 0) {
        tk_queue_clear(q);
        return 0;
    }
    tk_queue_clear(q);
    return 0;
}

int c_calls_zig_acquire_maybe(int32_t n) {
    TkBuf *p = tk_z_acquire_maybe(n);
    if (p == 0) {
        return 0;
    }
    p[0] = 1;
    tk_release(p);
    return 1;
}

int c_calls_zig_acquire_maybe_bad(int32_t n) {
    TkBuf *p = tk_z_acquire_maybe(n);
    if (p != 0) {
        return 1;
    }
    return 0;
}

int c_calls_zig_acquire_maybe_known(void) {
    return c_calls_zig_acquire_maybe(4);
}

int c_calls_zig_acquire_maybe_null_use(int32_t n) {
    TkBuf *p = tk_z_acquire_maybe(n);
    p[0] = 1;
    tk_release(p);
    return 0;
}

int c_calls_zig_acquire_maybe_null_use_known(void) {
    return c_calls_zig_acquire_maybe_null_use(4);
}

int c_calls_zig_borrow_read(void) {
    TkBuf *p = tk_acquire(4);
    int32_t *view = tk_z_borrow_read(p, 0, 2);
    view[0] = 1;
    tk_release(p);
    return 0;
}

int c_calls_zig_borrow_bad_view(void) {
    TkBuf *p = tk_acquire(4);
    int32_t *view = tk_z_borrow_read(p, 0, 2);
    tk_release(p);
    view[0] = 1;
    return 0;
}

int c_calls_zig_borrow_unknown(void) {
    TkBuf *p = tk_acquire(4);
    int32_t *view = tk_z_borrow_read(p, 0, 2);
    tk_z_unknown_touch(p);
    view[0] = 1;
    tk_release(p);
    return 0;
}

int good_callback_sync(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_callback_invoke(token);
    tk_callback_cancel(token);
    tk_release(owner);
    return 0;
}

int bad_callback_owner_freed(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_release(owner);
    tk_callback_cancel(token);
    return 0;
}

int bad_callback_after_cancel(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_callback_cancel(token);
    tk_callback_invoke(token);
    tk_release(owner);
    return 0;
}

int bad_callback_after_owner(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_release(owner);
    tk_callback_invoke(token);
    tk_callback_cancel(token);
    return 0;
}

int good_thread_handoff(void) {
    TkThreadTask *task = tk_thread_new();
    TkBuf *item = tk_acquire(4);
    tk_thread_send(task, item);
    TkBuf *received = tk_thread_recv(task);
    received[0] = 1;
    tk_release(received);
    tk_thread_join(task);
    return 0;
}

int bad_thread_send_alias(void) {
    TkThreadTask *task = tk_thread_new();
    TkBuf *item = tk_acquire(4);
    tk_thread_send(task, item);
    item[0] = 1;
    TkBuf *received = tk_thread_recv(task);
    tk_release(received);
    tk_thread_join(task);
    return 0;
}

int bad_thread_receive_leak(void) {
    TkThreadTask *task = tk_thread_new();
    TkBuf *item = tk_acquire(4);
    tk_thread_send(task, item);
    TkBuf *received = tk_thread_recv(task);
    tk_thread_join(task);
    return 0;
}

int bad_thread_receive_empty(void) {
    TkThreadTask *task = tk_thread_new();
    TkBuf *received = tk_thread_recv(task);
    if (received == 0) {
        tk_thread_join(task);
        return 0;
    }
    tk_release(received);
    tk_thread_join(task);
    return 1;
}

int bad_thread_double_send(void) {
    TkThreadTask *task = tk_thread_new();
    TkBuf *first = tk_acquire(4);
    TkBuf *second = tk_acquire(4);
    tk_thread_send(task, first);
    tk_thread_send(task, second);
    TkBuf *received = tk_thread_recv(task);
    tk_release(received);
    tk_release(second);
    tk_thread_join(task);
    return 0;
}

int bad_thread_join_pending(void) {
    TkThreadTask *task = tk_thread_new();
    TkBuf *item = tk_acquire(4);
    tk_thread_send(task, item);
    tk_thread_join(task);
    TkBuf *received = tk_thread_recv(task);
    tk_release(received);
    tk_thread_join(task);
    return 0;
}

int tk_mut_release_a(TkBuf *p, int32_t n);
int tk_mut_release_b(TkBuf *p, int32_t n);

int tk_mut_release_a(TkBuf *p, int32_t n) {
    if (n <= 0) {
        tk_release(p);
        return 0;
    }
    return tk_mut_release_b(p, n - 1);
}

int tk_mut_release_b(TkBuf *p, int32_t n) {
    if (n <= 0) {
        tk_release(p);
        return 0;
    }
    return tk_mut_release_a(p, n - 1);
}

int good_mutual_release(void) {
    TkBuf *p = tk_acquire(4);
    return tk_mut_release_a(p, 3);
}

int tk_mut_preserve_a(TkBuf *p, int32_t n);
int tk_mut_preserve_b(TkBuf *p, int32_t n);

int tk_mut_preserve_a(TkBuf *p, int32_t n) {
    if (n <= 0) {
        return 0;
    }
    return tk_mut_preserve_b(p, n - 1);
}

int tk_mut_preserve_b(TkBuf *p, int32_t n) {
    if (n <= 0) {
        return 0;
    }
    return tk_mut_preserve_a(p, n - 1);
}

int bad_mutual_preserve(void) {
    TkBuf *p = tk_acquire(4);
    return tk_mut_preserve_a(p, 3);
}

int tk_mut_pair_a(TkBuf *p, TkBuf *q, int32_t n);
int tk_mut_pair_b(TkBuf *p, TkBuf *q, int32_t n);

int tk_mut_pair_a(TkBuf *p, TkBuf *q, int32_t n) {
    if (n <= 0) {
        tk_release(p);
        return 0;
    }
    return tk_mut_pair_b(p, q, n - 1);
}

int tk_mut_pair_b(TkBuf *p, TkBuf *q, int32_t n) {
    if (n <= 0) {
        tk_release(p);
        return 0;
    }
    return tk_mut_pair_a(p, q, n - 1);
}

int good_mutual_pair_release(void) {
    TkBuf *p = tk_acquire(4);
    TkBuf *q = tk_acquire(4);
    tk_mut_pair_a(p, q, 3);
    tk_release(q);
    return 0;
}

int bad_mutual_pair_leak(void) {
    TkBuf *p = tk_acquire(4);
    TkBuf *q = tk_acquire(4);
    tk_mut_pair_a(p, q, 3);
    return 0;
}

int good_callback_queued(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_callback_save(token);
    tk_callback_post(token);
    tk_callback_dispatch(token);
    tk_callback_cancel(token);
    tk_release(owner);
    return 0;
}

int good_callback_sequential(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_callback_enter(token);
    tk_callback_exit(token);
    tk_callback_enter(token);
    tk_callback_exit(token);
    tk_callback_cancel(token);
    tk_release(owner);
    return 0;
}

int bad_callback_no_event(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_callback_dispatch(token);
    tk_callback_cancel(token);
    tk_release(owner);
    return 0;
}

int bad_callback_dispatch_after_cancel(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_callback_post(token);
    tk_callback_cancel(token);
    tk_callback_dispatch(token);
    tk_release(owner);
    return 0;
}

int bad_callback_dispatch_after_owner(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_callback_post(token);
    tk_release(owner);
    tk_callback_dispatch(token);
    tk_callback_cancel(token);
    return 0;
}

int bad_callback_reentrant(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_callback_enter(token);
    tk_callback_enter(token);
    tk_callback_cancel(token);
    tk_release(owner);
    return 0;
}

int bad_callback_cancel_invoking(void) {
    TkBuf *owner = tk_acquire(4);
    TkCallbackToken *token = tk_callback_register(owner, 0, 1);
    tk_callback_enter(token);
    tk_callback_cancel(token);
    tk_release(owner);
    return 0;
}

int good_close_failure_protocol(void) {
    TkHandle *handle = tk_handle_open();
    tk_handle_close(handle);
    tk_handle_close_force(handle);
    return 0;
}

int bad_close_failure_leak(void) {
    TkHandle *handle = tk_handle_open();
    if (tk_handle_close(handle) != 0) {
        return 0;
    }
    return 0;
}

int good_region_borrow(void) {
    TkRegion *region = tk_region_open(16);
    int32_t *view = tk_region_view(region, 0, 4);
    int32_t value = view[0];
    tk_region_close(region);
    return value;
}

int bad_region_after_close(void) {
    TkRegion *region = tk_region_open(16);
    int32_t *view = tk_region_view(region, 0, 4);
    tk_region_close(region);
    int32_t value = view[0];
    return value;
}

int bad_region_leak(void) {
    TkRegion *region = tk_region_open(16);
    return region == 0 ? 0 : 0;
}

int good_mapping_view(void) {
    TkMapping *mapping = tk_mapping_open(32);
    int32_t *view = tk_mapping_view(mapping, 0, 4);
    int32_t value = view[0];
    tk_mapping_close(mapping);
    return value;
}

int bad_mapping_after_close(void) {
    TkMapping *mapping = tk_mapping_open(32);
    int32_t *view = tk_mapping_view(mapping, 0, 4);
    tk_mapping_close(mapping);
    int32_t value = view[0];
    return value;
}

int bad_mapping_leak(void) {
    TkMapping *mapping = tk_mapping_open(32);
    return mapping == 0 ? 0 : 0;
}
