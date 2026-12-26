#include <stdlib.h>
#include "queue/queue.h"

int tk_queue_init(TkQueue *queue, int capacity) {
    if (queue == NULL) {
        return -1;
    }
    queue->store = tk_store_new(capacity);
    if (queue->store == NULL) {
        return -1;
    }
    queue->next_read = 0;
    return 0;
}

void tk_queue_clear(TkQueue *queue) {
    if (queue == NULL) {
        return;
    }
    tk_store_free(queue->store);
    queue->store = NULL;
    queue->next_read = 0;
}

int tk_queue_push(TkQueue *queue, int value) {
    if (queue == NULL || queue->store == NULL) {
        return -1;
    }
    return tk_store_put(queue->store, value);
}

int tk_queue_pop(TkQueue *queue, int *out) {
    if (queue == NULL || queue->store == NULL || out == NULL) {
        return -1;
    }
    if (tk_store_get(queue->store, queue->next_read, out) != 0) {
        return -1;
    }
    queue->next_read += 1;
    return 0;
}
