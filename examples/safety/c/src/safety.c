#include <stdint.h>
#include <stdlib.h>
#include "resource.h"

/* Queue implementation: ownership is transferred only on successful push. */
int tk_queue_push(TkQueue *q, TkBuf *item) {
    if (q == 0 || item == 0) {
        return -1;
    }
    if (q->owned != 0) {
        return -1;
    }
    q->owned = item;
    return 0;
}

TkBuf *tk_queue_take(TkQueue *q) {
    TkBuf *item;
    if (q == 0) {
        return 0;
    }
    item = q->owned;
    if (item == 0) {
        return 0;
    }
    q->owned = 0;
    return item;
}

void tk_queue_clear(TkQueue *q) {
    if (q == 0) {
        return;
    }
    if (q->owned != 0) {
        tk_release(q->owned);
        q->owned = 0;
    }
    tk_queue_release(q);
}

int good_cleanup(int fail) {
    TkBuf *item = tk_acquire(4);
    if (item == 0) {
        return -1;
    }
    if (fail) {
        tk_release(item);
        return 0;
    }
    item[0] = 1;
    tk_release(item);
    return 0;
}

int good_cleanup_goto(int fail) {
    TkBuf *item = tk_acquire(4);
    if (item == 0) {
        return -1;
    }
    if (fail) {
        goto cleanup;
    }
    item[0] = 1;
cleanup:
    tk_release(item);
    return 0;
}

int bad_cleanup_leak(int fail) {
    TkBuf *item = tk_acquire(4);
    if (item == 0) {
        return -1;
    }
    if (fail) {
        return -1;
    }
    tk_release(item);
    return 0;
}

int good_bounds(void) {
    TkBuf *p = tk_acquire(4);
    if (p == 0) {
        return -1;
    }
    p[3] = 7;
    tk_release(p);
    return 0;
}

int bad_bounds(void) {
    TkBuf *p = tk_acquire(4);
    if (p == 0) {
        return -1;
    }
    p[4] = 7;
    tk_release(p);
    return 0;
}

int good_units(void) {
    TkBuf *p = tk_acquire_bytes(32);
    TkBuf *q = tk_acquire_ints(8);
    if (p == 0 || q == 0) {
        tk_release(p);
        tk_release(q);
        return -1;
    }
    p[7] = 1;
    q[7] = 2;
    tk_release(p);
    tk_release(q);
    return 0;
}

int bad_units(void) {
    TkBuf *p = tk_acquire_bytes(10);
    p[2] = 1;
    tk_release(p);
    return 0;
}

int bad_alloc_overflow(void) {
    int32_t n = 1000000000;
    TkBuf *p = tk_acquire_bytes(n * 4);
    if (p != 0) {
        tk_release(p);
    }
    return 0;
}

int good_uninit_guard(int fail) {
    TkBuf *p = 0;
    if (fail) {
        p = tk_acquire(4);
    }
    if (p != 0) {
        p[0] = 1;
        tk_release(p);
    }
    return 0;
}

int good_null_guard(void) {
    TkBuf *p = 0;
    if (p != 0) {
        p[0] = 1;
    }
    return 0;
}

int bad_uninit(void) {
    TkBuf *p;
    p[0] = 1;
    return 0;
}

int bad_null(void) {
    TkBuf *p = 0;
    p[0] = 1;
    return 0;
}

int bad_double_free(void) {
    TkBuf *p = tk_acquire(4);
    TkBuf *alias = p;
    tk_release(p);
    tk_release(alias);
    return 0;
}

int good_single_release(void) {
    TkBuf *p = tk_acquire(4);
    TkBuf *alias = p;
    alias[0] = 1;
    tk_release(p);
    return 0;
}

int bad_view_after_free(void) {
    TkBuf *p = tk_acquire(4);
    TkBuf *view = p;
    tk_release(p);
    view[0] = 1;
    return 0;
}

int bad_reused_generation(void) {
    TkBuf *old = tk_acquire(4);
    tk_release(old);
    TkBuf *fresh = tk_acquire(4);
    fresh[0] = 1;
    old[0] = 2;
    tk_release(fresh);
    return 0;
}

int good_realloc(void) {
    void *p = realloc(0, 16);
    void *q = 0;
    if (p == 0) {
        return -1;
    }
    q = realloc(p, 32);
    if (q != 0) {
        p = q;
        ((int32_t *)p)[0] = 1;
        free(p);
        return 0;
    }
    free(p);
    return 0;
}

int bad_signed_overflow(void) {
    int32_t x = 2147483647;
    x = x + 1;
    return x;
}

int good_unsigned_wrap(void) {
    uint32_t x = 4294967295U;
    x = x + 1U;
    return (int32_t)x;
}

int bad_truncation(void) {
    int64_t x = 2147483647;
    int32_t y = (int32_t)(x + 1);
    return y;
}

int good_div_guard(int32_t d) {
    if (d != 0) {
        return 100 / d;
    }
    return 0;
}

int bad_div_unguarded(int32_t d) {
    return 100 / d;
}

int bad_div_wrong_branch(int32_t d) {
    if (d == 0) {
        return 100 / d;
    }
    return 10 / d;
}

int good_borrow_disjoint(void) {
    TkBuf *p = tk_acquire(4);
    int32_t *left = tk_borrow_mut(p, 0, 2);
    int32_t *right = tk_borrow_mut(p, 2, 2);
    left[0] = 1;
    right[0] = 2;
    tk_release(p);
    return 0;
}

int bad_borrow_overlap(void) {
    TkBuf *p = tk_acquire(4);
    int32_t *left = tk_borrow_mut(p, 0, 3);
    int32_t *right = tk_borrow_mut(p, 1, 2);
    left[0] = 1;
    right[0] = 2;
    tk_release(p);
    return 0;
}

int good_borrow_reads(void) {
    TkBuf *p = tk_acquire(4);
    int32_t *a = tk_borrow_read(p, 0, 3);
    int32_t *b = tk_borrow_read(p, 1, 2);
    (void)a;
    (void)b;
    tk_release(p);
    return 0;
}

int32_t *bad_stack_escape(void) {
    int32_t x = 1;
    return &x;
}

int good_queue_roundtrip(int32_t mode) {
    TkQueue *q = tk_queue_new();
    TkBuf *item = tk_acquire(4);
    TkBuf *taken;
    if (q == 0 || item == 0) {
        tk_release(item);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push(q, item) == 0) {
        if (mode == 0) {
            taken = tk_queue_take(q);
            if (taken != 0) {
                taken[0] = 3;
                tk_release(taken);
            }
        } else if (mode == 1) {
            tk_queue_clear(q);
            return 0;
        } else {
            tk_queue_clear(q);
            return 0;
        }
    } else {
        tk_release(item);
    }
    tk_queue_clear(q);
    return 0;
}

int bad_queue_failure_steal(int32_t mode) {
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
        tk_queue_clear(q);
    }
    (void)mode;
    return 0;
}

int good_queue_failure_release(int32_t mode) {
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
    (void)mode;
    return 0;
}

int bad_queue_use_after_push(void) {
    TkQueue *q = tk_queue_new();
    TkBuf *item = tk_acquire(4);
    if (q == 0 || item == 0) {
        tk_release(item);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push(q, item) == 0) {
        item[0] = 9;
        tk_release(item);
    }
    tk_queue_clear(q);
    return 0;
}

int good_loop_cleanup(int limit) {
    int i = 0;
    while (i < limit) {
        TkBuf *p = tk_acquire(4);
        if (p != 0) {
            p[0] = i;
            tk_release(p);
        }
        i = i + 1;
    }
    return 0;
}

int bad_loop_leak(int limit) {
    int i = 0;
    while (i < limit) {
        TkBuf *p = tk_acquire(4);
        if (p != 0) {
            p[0] = i;
        }
        i = i + 1;
    }
    return 0;
}

int budget_case(int limit) {
    TkBuf *p = 0;
    p[0] = 1;
    int i = 0;
    while (i < limit) {
        i = i + 1;
    }
    return 0;
}

int good_loop_three(void) {
    return good_loop_cleanup(3);
}

int good_loop_zero(void) {
    return good_loop_cleanup(0);
}

int bad_loop_three_leak(void) {
    return bad_loop_leak(3);
}

int bad_realloc_overwrite(void) {
    void *p = realloc(0, 16);
    void *q;
    if (p == 0) {
        return -1;
    }
    q = realloc(p, 32);
    p = q;
    if (q != 0) {
        ((int32_t *)p)[0] = 1;
        free(p);
    }
    return 0;
}

int bad_borrow_after_release(void) {
    TkBuf *p = tk_acquire(4);
    int32_t *view = tk_borrow_read(p, 0, 2);
    tk_release(p);
    view[0] = 1;
    return 0;
}

int32_t *bad_borrow_return(TkBuf *p) {
    return tk_borrow_read(p, 0, 2);
}

int bad_type_access(void) {
    TkBuf *p = tk_acquire(4);
    uint16_t *q = (uint16_t *)p;
    if (q != 0) {
        q[0] = 1;
    }
    tk_release(p);
    return 0;
}

int bad_alignment(void) {
    TkBuf *p = tk_acquire(4);
    double *q = (double *)p;
    if (q != 0) {
        q[0] = 1.0;
    }
    tk_release(p);
    return 0;
}

int bad_const_write(void) {
    TkBuf *p = tk_acquire(4);
    int32_t *view = tk_borrow_read(p, 0, 2);
    view[0] = 1;
    tk_release(p);
    return 0;
}

int bad_unknown_source(TkBuf *p) {
    p[0] = 1;
    return 0;
}

int good_acquire_maybe(int32_t n) {
    TkBuf *p = tk_acquire_maybe(n);
    if (p == 0) {
        return 0;
    }
    p[0] = 1;
    tk_release(p);
    return 1;
}

int good_acquire_maybe_else(int32_t n) {
    TkBuf *p = tk_acquire_maybe(n);
    if (p != 0) {
        p[0] = 1;
        tk_release(p);
        return 1;
    }
    return 0;
}

int bad_acquire_maybe_use(int32_t n) {
    TkBuf *p = tk_acquire_maybe(n);
    p[0] = 1;
    tk_release(p);
    return 0;
}

int bad_acquire_maybe_release(int32_t n) {
    TkBuf *p = tk_acquire_maybe(n);
    tk_release(p);
    return 0;
}

int good_acquire_maybe_known(void) {
    return good_acquire_maybe(4);
}

int good_acquire_maybe_else_known(void) {
    return good_acquire_maybe_else(4);
}

int tk_take_unknown(int32_t *p) {
    if (p == 0) {
        return 1;
    }
    return p[0];
}

int tk_take_zero_without_transfer(int32_t *p) {
    if (p == 0) {
        return 1;
    }
    return 0;
}

int bad_pair_external(void) {
    TkBuf *a = tk_acquire(4);
    TkBuf *b = tk_acquire(4);
    if (a == 0 || b == 0) {
        tk_release(a);
        tk_release(b);
        return -1;
    }
    tk_pair_external(a, b);
    tk_release(a);
    tk_release(b);
    return 0;
}

int tk_queue_push_wrong(TkQueue *q, TkBuf *item) {
    if (q == 0 || item == 0) {
        return -1;
    }
    if (q->owned != 0) {
        q->owned = item;
        return -1;
    }
    q->owned = item;
    return 0;
}

int bad_queue_wrong_call(void) {
    TkQueue *q = tk_queue_new();
    TkBuf *a = tk_acquire(4);
    TkBuf *b = tk_acquire(4);
    if (q == 0 || a == 0 || b == 0) {
        tk_release(a);
        tk_release(b);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push_wrong(q, a) != 0) {
        tk_release(a);
        tk_release(b);
        tk_queue_clear(q);
        return -1;
    }
    if (tk_queue_push_wrong(q, b) != 0) {
        tk_release(b);
        tk_queue_clear(q);
        return 0;
    }
    tk_queue_clear(q);
    return 0;
}

int bad_callback_call(TkCallback cb, int32_t x) {
    return cb(x);
}

int bad_thread_start(void) {
    tk_thread_start(0, 0);
    return 0;
}

int bad_shared_retain(TkBuf *p) {
    tk_retain_shared(p);
    return 0;
}

int good_shared_retain_release(void) {
    TkBuf *p = tk_acquire(4);
    tk_retain_shared(p);
    tk_release(p);
    tk_release(p);
    return 0;
}

int sum_recursive(int32_t n) {
    if (n <= 0) {
        return 0;
    }
    return n + sum_recursive(n - 1);
}

int good_recursive_known(void) {
    return sum_recursive(3);
}

int bad_external_callback(TkCallback cb) {
    return tk_register_callback(cb, 1);
}

int store_callback(TkCallback cb) {
    (void)cb;
    return 0;
}

int bad_mutex_lock(void *mutex) {
    return pthread_mutex_lock(mutex);
}

int pure_add(int32_t a, int32_t b) {
    return a + b;
}

int pure_caller(int32_t x) {
    return pure_add(x, 2);
}

int pure_known(void) {
    return pure_add(2, 3);
}

int mut_b(int32_t n);

int mut_a(int32_t n) {
    if (n <= 0) {
        return 0;
    }
    return mut_b(n - 1);
}

int mut_b(int32_t n) {
    if (n <= 0) {
        return 0;
    }
    return mut_a(n - 1);
}
