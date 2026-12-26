#include "resource.h"

TkQueue *tk_c_queue_new(void) {
    return tk_queue_new();
}

int tk_c_queue_push(TkQueue *q, TkBuf *item) {
    if (q == 0 || item == 0) {
        return -1;
    }
    if (q->owned != 0) {
        return -1;
    }
    q->owned = item;
    return 0;
}

void tk_c_queue_clear(TkQueue *q) {
    if (q == 0) {
        return;
    }
    tk_release_opt(q->owned);
    q->owned = 0;
    tk_queue_release(q);
}

void tk_c_queue_release(TkQueue *q) {
    tk_queue_release(q);
}

int32_t *tk_c_borrow_read(TkBuf *p, int32_t offset, int32_t length) {
    (void)offset;
    (void)length;
    return p;
}

int32_t tk_read_first(int32_t *view) {
    return view[0];
}
