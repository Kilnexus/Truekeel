#include "cprov.h"

int32_t tk_c_packet_sum(TkPacket packet) {
    return (int32_t)(packet.len + packet.kind + packet.flags);
}

int32_t tk_c_invoke_cb(int32_t (*callback)(int32_t value, void *ctx),
                       int32_t value, void *ctx) {
    return callback(value, ctx);
}
