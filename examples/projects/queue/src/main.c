#include <stdio.h>
#include "queue/queue.h"

int main(void) {
    TkQueue queue;
    int value = 0;
    if (tk_queue_init(&queue, 4) != 0) {
        return 1;
    }
    if (tk_queue_push(&queue, 42) != 0 || tk_queue_pop(&queue, &value) != 0) {
        tk_queue_clear(&queue);
        return 2;
    }
    tk_queue_clear(&queue);
    printf("queue-ok:%d\n", value);
    return value == 42 ? 0 : 3;
}
