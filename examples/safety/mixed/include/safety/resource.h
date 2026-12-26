#ifndef TK_SAFETY_RESOURCE_H
#define TK_SAFETY_RESOURCE_H

#include <stdint.h>

typedef int32_t TkBuf;

typedef struct TkQueue {
    TkBuf *owned;
} TkQueue;

typedef void (*TkCallback)(int32_t event);

typedef struct TkCallbackToken {
    int32_t dummy;
} TkCallbackToken;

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
void tk_release_opt(TkBuf *buf);
int32_t *tk_borrow_mut(TkBuf *buf, int32_t offset, int32_t length);
int32_t *tk_borrow_read(TkBuf *buf, int32_t offset, int32_t length);
void tk_consume(TkBuf *buf);
TkQueue *tk_c_queue_new(void);
int tk_c_queue_push(TkQueue *q, TkBuf *item);
void tk_c_queue_clear(TkQueue *q);
void tk_c_queue_release(TkQueue *q);
TkBuf *tk_z_acquire_maybe(int32_t n);
int32_t *tk_z_borrow_read(TkBuf *p, int32_t offset, int32_t length);
int32_t *tk_c_borrow_read(TkBuf *p, int32_t offset, int32_t length);
void tk_z_unknown_touch(TkBuf *p);
void tk_c_unknown_touch(TkBuf *p);
int32_t tk_read_first(int32_t *view);
TkCallbackToken *tk_callback_register(TkBuf *owner, TkCallback callback, int32_t event);
void tk_callback_cancel(TkCallbackToken *token);
void tk_callback_invoke(TkCallbackToken *token);
void tk_callback_save(TkCallbackToken *token);
void tk_callback_post(TkCallbackToken *token);
void tk_callback_dispatch(TkCallbackToken *token);
void tk_callback_enter(TkCallbackToken *token);
void tk_callback_exit(TkCallbackToken *token);

typedef struct TkThreadTask {
    TkBuf *item;
} TkThreadTask;

TkThreadTask *tk_thread_new(void);
int tk_thread_send(TkThreadTask *task, TkBuf *item);
TkBuf *tk_thread_recv(TkThreadTask *task);
void tk_thread_join(TkThreadTask *task);

typedef struct TkHandle {
    int32_t dummy;
} TkHandle;

TkHandle *tk_handle_open(void);
int tk_handle_close(TkHandle *handle);
void tk_handle_close_force(TkHandle *handle);

typedef struct TkRegion {
    int32_t dummy;
} TkRegion;

TkRegion *tk_region_open(int32_t bytes);
void tk_region_close(TkRegion *region);
int32_t *tk_region_view(TkRegion *region, int32_t offset, int32_t length);

typedef struct TkMapping {
    int32_t dummy;
} TkMapping;

TkMapping *tk_mapping_open(int32_t bytes);
void tk_mapping_close(TkMapping *mapping);
int32_t *tk_mapping_view(TkMapping *mapping, int32_t offset, int32_t length);

#endif
