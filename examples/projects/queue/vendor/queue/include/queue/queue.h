#ifndef TK_QUEUE_H
#define TK_QUEUE_H

#include "store/store.h"

typedef struct {
    TkStore *store;
    int next_read;
} TkQueue;

int tk_queue_init(TkQueue *queue, int capacity);
void tk_queue_clear(TkQueue *queue);
int tk_queue_push(TkQueue *queue, int value);
int tk_queue_pop(TkQueue *queue, int *out);

#endif
