#include "proj_internal.h"

static const char tk_b64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *tk_proj_b64_encode(const unsigned char *data, size_t len) {
    if (len > (SIZE_MAX - 2) / 4 * 3) return NULL;
    size_t out_len = ((len + 2) / 3) * 4;
    char *out = (char *)tk_malloc(out_len + 1);
    if (!out) return NULL;
    size_t i = 0, j = 0;
    while (i < len) {
        unsigned long a = i < len ? data[i++] : 0;
        unsigned long b = i < len ? data[i++] : 0;
        unsigned long c = i < len ? data[i++] : 0;
        unsigned long triple = (a << 16) | (b << 8) | c;
        out[j++] = tk_b64_table[(triple >> 18) & 63];
        out[j++] = tk_b64_table[(triple >> 12) & 63];
        out[j++] = tk_b64_table[(triple >> 6) & 63];
        out[j++] = tk_b64_table[triple & 63];
    }
    size_t full = len % 3;
    if (full == 1) {
        out[out_len - 2] = '=';
        out[out_len - 1] = '=';
    } else if (full == 2) {
        out[out_len - 1] = '=';
    }
    out[out_len] = '\0';
    return out;
}

static int tk_b64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

unsigned char *tk_proj_b64_decode(const char *text, size_t len, size_t *out_len) {
    if (!text || len % 4 != 0) return NULL;
    size_t pad = 0;
    if (len && text[len - 1] == '=') pad = 1;
    if (len > 1 && text[len - 2] == '=') pad = 2;
    if (pad && len < 4) return NULL;
    size_t decoded = (len / 4) * 3 - pad;
    unsigned char *out = (unsigned char *)tk_malloc(decoded + 1);
    if (!out) return NULL;
    size_t i = 0, j = 0;
    while (i < len) {
        int a = tk_b64_value((unsigned char)text[i++]);
        int b = tk_b64_value((unsigned char)text[i++]);
        int c1 = -1, d1 = -1;
        int last = i + 2 >= len;
        if (text[i] == '=') {
            if (!last || i + 1 >= len || text[i + 1] != '=') {
                free(out);
                return NULL;
            }
            c1 = 0;
            d1 = 0;
            ++i;
            ++i;
        } else if (text[i + 1] == '=') {
            if (!last) {
                free(out);
                return NULL;
            }
            c1 = tk_b64_value((unsigned char)text[i]);
            d1 = 0;
            i += 2;
        } else {
            c1 = tk_b64_value((unsigned char)text[i]);
            d1 = tk_b64_value((unsigned char)text[i + 1]);
            i += 2;
        }
        if (a < 0 || b < 0 || c1 < 0 || d1 < 0) {
            free(out);
            return NULL;
        }
        unsigned long triple = ((unsigned long)a << 18) | ((unsigned long)b << 12) |
                               ((unsigned long)c1 << 6) | (unsigned long)d1;
        if (j < decoded) out[j++] = (unsigned char)((triple >> 16) & 0xff);
        if (j < decoded) out[j++] = (unsigned char)((triple >> 8) & 0xff);
        if (j < decoded) out[j++] = (unsigned char)(triple & 0xff);
    }
    out[decoded] = 0;
    if (out_len) *out_len = decoded;
    return out;
}

void tk_proj_blobs_free(ProjBlobList *list) {
    if (!list) return;
    for (size_t i = 0; i < list->len; ++i) {
        free(list->items[i].path);
        free(list->items[i].data);
    }
    free(list->items);
    memset(list, 0, sizeof(*list));
}
