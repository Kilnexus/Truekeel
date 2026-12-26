#include <stdlib.h>
#include "resource.h"

TkBuf *tk_acquire(int32_t n) {
    if (n <= 0) {
        return NULL;
    }
    return calloc((size_t)n, sizeof(TkBuf));
}

TkBuf *tk_acquire_maybe(int32_t n) {
    if (n <= 0) {
        return NULL;
    }
    return calloc((size_t)n, sizeof(TkBuf));
}

TkBuf *tk_acquire_bytes(int32_t bytes) {
    return tk_acquire(bytes / 4);
}

TkBuf *tk_acquire_ints(int32_t count) {
    return tk_acquire(count);
}

void tk_release(TkBuf *buf) {
    free(buf);
}

TkQueue *tk_queue_new(void) {
    return calloc(1, sizeof(TkQueue));
}

void tk_queue_release(TkQueue *q) {
    free(q);
}

int32_t *tk_borrow_mut(TkBuf *buf, int32_t offset, int32_t length) {
    (void)length;
    return buf + offset;
}

int32_t *tk_borrow_read(TkBuf *buf, int32_t offset, int32_t length) {
    (void)length;
    return buf + offset;
}

void tk_consume(TkBuf *buf) {
    tk_release(buf);
}

int tk_pair_external(int32_t *a, int32_t *b) {
    (void)a;
    (void)b;
    return 2;
}

void *tk_thread_start(TkThreadFn fn, void *arg) {
    (void)fn;
    (void)arg;
    return NULL;
}

void tk_retain_shared(TkBuf *buf) {
    (void)buf;
}

int tk_register_callback(TkCallback cb, int32_t x) {
    (void)cb;
    (void)x;
    return 0;
}

int pthread_mutex_lock(void *mutex) {
    (void)mutex;
    return 0;
}
