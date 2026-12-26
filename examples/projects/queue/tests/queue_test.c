#include <stdio.h>
#include "queue/queue.h"

int main(void) {
    TkQueue queue;
    int first = 0;
    int second = 0;
    if (tk_queue_init(&queue, 4) != 0) {
        return 1;
    }
    if (tk_queue_push(&queue, 42) != 0 || tk_queue_push(&queue, 7) != 0) {
        tk_queue_clear(&queue);
        return 2;
    }
    if (tk_queue_pop(&queue, &first) != 0 || tk_queue_pop(&queue, &second) != 0) {
        tk_queue_clear(&queue);
        return 3;
    }
    tk_queue_clear(&queue);
    if (first != 42 || second != 7) {
        return 4;
    }
    printf("queue-ok:%d\n", first);
    return 0;
}
