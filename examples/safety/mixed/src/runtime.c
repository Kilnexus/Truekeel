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

void tk_release_opt(TkBuf *buf) {
    tk_release(buf);
}

void tk_z_unknown_touch(TkBuf *buf) {
    (void)buf;
}

void tk_c_unknown_touch(TkBuf *buf) {
    (void)buf;
}

TkCallbackToken *tk_callback_register(TkBuf *owner, TkCallback callback, int32_t event) {
    (void)owner;
    (void)callback;
    (void)event;
    static TkCallbackToken token;
    return &token;
}

void tk_callback_cancel(TkCallbackToken *token) {
    (void)token;
}

void tk_callback_invoke(TkCallbackToken *token) {
    (void)token;
}

void tk_callback_save(TkCallbackToken *token) {
    (void)token;
}

void tk_callback_post(TkCallbackToken *token) {
    (void)token;
}

void tk_callback_dispatch(TkCallbackToken *token) {
    (void)token;
}

void tk_callback_enter(TkCallbackToken *token) {
    (void)token;
}

void tk_callback_exit(TkCallbackToken *token) {
    (void)token;
}

TkThreadTask *tk_thread_new(void) {
    static TkThreadTask task;
    task.item = NULL;
    return &task;
}

int tk_thread_send(TkThreadTask *task, TkBuf *item) {
    if (task == NULL || item == NULL) {
        return -1;
    }
    task->item = item;
    return 0;
}

TkBuf *tk_thread_recv(TkThreadTask *task) {
    TkBuf *item;
    if (task == NULL) {
        return NULL;
    }
    item = task->item;
    task->item = NULL;
    return item;
}

void tk_thread_join(TkThreadTask *task) {
    (void)task;
}

TkHandle *tk_handle_open(void) {
    static TkHandle handle;
    return &handle;
}

int tk_handle_close(TkHandle *handle) {
    return handle == NULL ? -1 : 0;
}

void tk_handle_close_force(TkHandle *handle) {
    (void)handle;
}

TkRegion *tk_region_open(int32_t bytes) {
    static TkRegion region;
    (void)bytes;
    return &region;
}

void tk_region_close(TkRegion *region) {
    (void)region;
}

int32_t *tk_region_view(TkRegion *region, int32_t offset, int32_t length) {
    static int32_t storage[4];
    (void)region;
    (void)offset;
    if (length <= 0) {
        return NULL;
    }
    return storage;
}

TkMapping *tk_mapping_open(int32_t bytes) {
    static TkMapping mapping;
    (void)bytes;
    return &mapping;
}

void tk_mapping_close(TkMapping *mapping) {
    (void)mapping;
}

int32_t *tk_mapping_view(TkMapping *mapping, int32_t offset, int32_t length) {
    static int32_t storage[4];
    (void)mapping;
    (void)offset;
    if (length <= 0) {
        return NULL;
    }
    return storage;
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
