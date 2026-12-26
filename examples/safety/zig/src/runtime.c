#include <stdlib.h>
#include "resource.h"

TkBuf *tk_acquire(int32_t n) {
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
