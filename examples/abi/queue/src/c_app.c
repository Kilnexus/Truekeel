#include <stdio.h>
#include "zlib.h"

static int32_t add_one(int32_t value, void *ctx) {
    return value + *(int32_t *)ctx;
}

int main(void) {
    TkPacket packet = {40, 2, 0};
    int32_t extra = 1;
    int32_t first = tk_z_packet_sum(packet);
    int32_t second = tk_z_invoke(add_one, 41, &extra);
    printf("abi-ok:%d:%d\n", first, second);
    return first == 42 && second == 42 ? 0 : 1;
}
