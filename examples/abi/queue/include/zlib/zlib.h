#ifndef TK_ABI_ZLIB_H
#define TK_ABI_ZLIB_H

#include <stdint.h>

typedef struct TkPacket {
    uint32_t len;
    uint8_t kind;
    uint16_t flags;
} TkPacket;

int32_t tk_z_packet_sum(TkPacket packet);
int32_t tk_z_invoke(int32_t (*callback)(int32_t value, void *ctx),
                    int32_t value, void *ctx);

#endif
