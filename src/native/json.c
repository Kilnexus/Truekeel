#include "tk_internal.h"

#include <math.h>

typedef struct TkJsonOrder {
    const char *key;
    size_t index;
    size_t seq;
} TkJsonOrder;

static int tk_json_order_cmp(const void *left, const void *right) {
    const TkJsonOrder *a = (const TkJsonOrder *)left;
    const TkJsonOrder *b = (const TkJsonOrder *)right;
    int c = strcmp(a->key, b->key);
    if (c) return c;
    if (a->seq < b->seq) return -1;
    if (a->seq > b->seq) return 1;
    return 0;
}

static int tk_json_indent(TkBuf *out, int level) {
    for (int i = 0; i < level; ++i) {
        if (!tk_buf_puts(out, "  ")) return 0;
    }
    return 1;
}

static int tk_json_write_value(TkBuf *out, const TkJson *value, int pretty,
                               int ensure_ascii, int level);

static int tk_json_write_array(TkBuf *out, const TkJson *value, int pretty,
                               int ensure_ascii, int level) {
    if (!tk_buf_putc(out, '[')) return 0;
    if (!value->as.array.len) return tk_buf_putc(out, ']');
    if (pretty && !tk_buf_putc(out, '\n')) return 0;
    for (size_t i = 0; i < value->as.array.len; ++i) {
        if (pretty && (!tk_json_indent(out, level + 1))) return 0;
        if (!tk_json_write_value(out, value->as.array.items[i], pretty, ensure_ascii, level + 1)) return 0;
        if (i + 1 < value->as.array.len) {
            if (!tk_buf_putc(out, ',')) return 0;
        }
        if (pretty && !tk_buf_putc(out, '\n')) return 0;
    }
    if (pretty && !tk_json_indent(out, level)) return 0;
    return tk_buf_putc(out, ']');
}

static int tk_json_write_object(TkBuf *out, const TkJson *value, int pretty,
                                int ensure_ascii, int level) {
    if (!tk_buf_putc(out, '{')) return 0;
    size_t count = value->as.object.len;
    if (!count) return tk_buf_putc(out, '}');
    TkJsonOrder *order = (TkJsonOrder *)tk_malloc(count * sizeof(TkJsonOrder));
    if (!order) return 0;
    for (size_t i = 0; i < count; ++i) {
        order[i].key = value->as.object.members[i].key;
        order[i].index = i;
        order[i].seq = i;
    }
    qsort(order, count, sizeof(TkJsonOrder), tk_json_order_cmp);
    if (pretty && !tk_buf_putc(out, '\n')) {
        free(order);
        return 0;
    }
    int ok = 1;
    for (size_t i = 0; i < count && ok; ++i) {
        const TkJsonMember *member = &value->as.object.members[order[i].index];
        if (pretty && !tk_json_indent(out, level + 1)) {
            ok = 0;
            break;
        }
        if (!tk_buf_append_json_string(out, member->key, strlen(member->key), ensure_ascii) ||
            !tk_buf_putc(out, ':') || (pretty && !tk_buf_putc(out, ' ')) ||
            !tk_json_write_value(out, member->value, pretty, ensure_ascii, level + 1)) {
            ok = 0;
            break;
        }
        if (i + 1 < count && !tk_buf_putc(out, ',')) ok = 0;
        if (pretty && ok && !tk_buf_putc(out, '\n')) ok = 0;
    }
    free(order);
    if (!ok) return 0;
    if (pretty && !tk_json_indent(out, level)) return 0;
    return tk_buf_putc(out, '}');
}

static int tk_json_write_value(TkBuf *out, const TkJson *value, int pretty,
                               int ensure_ascii, int level) {
    if (!value) return 0;
    switch (value->kind) {
        case TK_JSON_NULL: return tk_buf_puts(out, "null");
        case TK_JSON_BOOL: return tk_buf_puts(out, value->as.boolean ? "true" : "false");
        case TK_JSON_INT: return tk_buf_printf(out, "%lld", value->as.integer);
        case TK_JSON_DOUBLE: {
            if (!isfinite(value->as.number)) return 0;
            size_t before = out->len;
            if (!tk_buf_printf(out, "%.17g", value->as.number)) return 0;
            int has_marker = 0;
            for (size_t i = before; i < out->len; ++i) {
                if (out->data[i] == '.' || out->data[i] == 'e' || out->data[i] == 'E') {
                    has_marker = 1;
                    break;
                }
            }
            if (!has_marker && !tk_buf_puts(out, ".0")) return 0;
            return 1;
        }
        case TK_JSON_STRING:
            return tk_buf_append_json_string(out, value->as.string.data,
                                             value->as.string.len, ensure_ascii);
        case TK_JSON_ARRAY:
            return tk_json_write_array(out, value, pretty, ensure_ascii, level);
        case TK_JSON_OBJECT:
            return tk_json_write_object(out, value, pretty, ensure_ascii, level);
    }
    return 0;
}

int tk_json_write(TkBuf *out, const TkJson *value, int pretty, int ensure_ascii) {
    if (!out || !value) return 0;
    return tk_json_write_value(out, value, pretty, ensure_ascii, 0);
}

int tk_json_digest(const TkJson *value, char out_hex[65]) {
    TkBuf buf;
    tk_buf_init(&buf);
    if (!tk_json_write(&buf, value, 0, 1)) {
        tk_buf_free(&buf);
        return 0;
    }
    tk_sha256_hex(buf.data, buf.len, out_hex);
    tk_buf_free(&buf);
    return 1;
}
