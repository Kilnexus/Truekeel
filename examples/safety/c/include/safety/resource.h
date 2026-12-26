#ifndef TK_SAFETY_RESOURCE_H
#define TK_SAFETY_RESOURCE_H

#include <stdint.h>

typedef int32_t TkBuf;
typedef int32_t (*TkCallback)(int32_t);
typedef void *(*TkThreadFn)(void *);

typedef struct TkQueue {
    TkBuf *owned;
} TkQueue;

TkBuf *tk_acquire(int32_t n);
TkBuf *tk_acquire_maybe(int32_t n);
TkBuf *tk_acquire_bytes(int32_t bytes);
TkBuf *tk_acquire_ints(int32_t count);
void tk_release(TkBuf *buf);
TkQueue *tk_queue_new(void);
int tk_queue_push(TkQueue *q, TkBuf *item);
TkBuf *tk_queue_take(TkQueue *q);
void tk_queue_clear(TkQueue *q);
void tk_queue_release(TkQueue *q);
int32_t *tk_borrow_mut(TkBuf *buf, int32_t offset, int32_t length);
int32_t *tk_borrow_read(TkBuf *buf, int32_t offset, int32_t length);
void tk_consume(TkBuf *buf);
int tk_pair_external(int32_t *a, int32_t *b);
void *tk_thread_start(TkThreadFn fn, void *arg);
void tk_retain_shared(TkBuf *buf);
int tk_register_callback(TkCallback cb, int32_t x);
int pthread_mutex_lock(void *mutex);

#endif
