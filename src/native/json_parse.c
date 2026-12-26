#include "tk_internal.h"

#include <math.h>

typedef struct TkJsonParser {
    const char *text;
    size_t len;
    size_t pos;
    size_t line;
    int reject_duplicates;
    int depth;
    char *err;
    size_t errcap;
} TkJsonParser;

static void tk_json_error(TkJsonParser *p, const char *message) {
    if (p->err && p->errcap && !p->err[0]) {
        tk_set_error(p->err, p->errcap, "JSON line %zu at byte %zu: %s",
                     p->line, p->pos, message);
    }
}

TkJson *tk_json_new_null(void) {
    TkJson *v = (TkJson *)tk_calloc(1, sizeof(TkJson));
    if (v) v->kind = TK_JSON_NULL;
    return v;
}

TkJson *tk_json_new_bool(int value) {
    TkJson *v = (TkJson *)tk_calloc(1, sizeof(TkJson));
    if (v) {
        v->kind = TK_JSON_BOOL;
        v->as.boolean = value != 0;
    }
    return v;
}

TkJson *tk_json_new_int(long long value) {
    TkJson *v = (TkJson *)tk_calloc(1, sizeof(TkJson));
    if (v) {
        v->kind = TK_JSON_INT;
        v->as.integer = value;
    }
    return v;
}

TkJson *tk_json_new_double(double value) {
    TkJson *v = (TkJson *)tk_calloc(1, sizeof(TkJson));
    if (v) {
        v->kind = TK_JSON_DOUBLE;
        v->as.number = value;
    }
    return v;
}

TkJson *tk_json_new_string(const char *text, size_t len) {
    TkJson *v = (TkJson *)tk_calloc(1, sizeof(TkJson));
    if (!v) return NULL;
    v->kind = TK_JSON_STRING;
    v->as.string.data = tk_strndup(text ? text : "", len);
    if (!v->as.string.data) {
        free(v);
        return NULL;
    }
    v->as.string.len = len;
    return v;
}

TkJson *tk_json_new_string_z(const char *text) {
    if (!text) text = "";
    return tk_json_new_string(text, strlen(text));
}

TkJson *tk_json_new_array(size_t reserve) {
    TkJson *v = (TkJson *)tk_calloc(1, sizeof(TkJson));
    if (!v) return NULL;
    v->kind = TK_JSON_ARRAY;
    if (reserve) {
        v->as.array.items = (TkJson **)tk_calloc(reserve, sizeof(TkJson *));
        if (!v->as.array.items) {
            free(v);
            return NULL;
        }
        v->as.array.cap = reserve;
    }
    return v;
}

TkJson *tk_json_new_object(size_t reserve) {
    TkJson *v = (TkJson *)tk_calloc(1, sizeof(TkJson));
    if (!v) return NULL;
    v->kind = TK_JSON_OBJECT;
    if (reserve) {
        v->as.object.members = (TkJsonMember *)tk_calloc(reserve, sizeof(TkJsonMember));
        if (!v->as.object.members) {
            free(v);
            return NULL;
        }
        v->as.object.cap = reserve;
    }
    return v;
}

int tk_json_array_push(TkJson *array, TkJson *value) {
    if (!array || array->kind != TK_JSON_ARRAY || !value) return 0;
    if (array->as.array.len == array->as.array.cap) {
        size_t cap = array->as.array.cap ? array->as.array.cap * 2 : 4;
        if (cap < array->as.array.cap || cap > SIZE_MAX / sizeof(TkJson *)) return 0;
        TkJson **next = (TkJson **)tk_realloc(array->as.array.items, cap * sizeof(TkJson *));
        if (!next) return 0;
        array->as.array.items = next;
        array->as.array.cap = cap;
    }
    array->as.array.items[array->as.array.len++] = value;
    return 1;
}

static int tk_json_object_add_raw(TkJson *object, const char *key, TkJson *value) {
    if (!object || object->kind != TK_JSON_OBJECT || !key || !value) return 0;
    if (object->as.object.len == object->as.object.cap) {
        size_t cap = object->as.object.cap ? object->as.object.cap * 2 : 4;
        if (cap < object->as.object.cap || cap > SIZE_MAX / sizeof(TkJsonMember)) return 0;
        TkJsonMember *next = (TkJsonMember *)tk_realloc(object->as.object.members,
                                                        cap * sizeof(TkJsonMember));
        if (!next) return 0;
        object->as.object.members = next;
        object->as.object.cap = cap;
    }
    char *copy = tk_strdup(key);
    if (!copy) return 0;
    object->as.object.members[object->as.object.len].key = copy;
    object->as.object.members[object->as.object.len].value = value;
    ++object->as.object.len;
    return 1;
}

int tk_json_object_set(TkJson *object, const char *key, TkJson *value) {
    if (!object || object->kind != TK_JSON_OBJECT || !key || !value) return 0;
    for (size_t i = 0; i < object->as.object.len; ++i) {
        if (!strcmp(object->as.object.members[i].key, key)) {
            tk_json_free(object->as.object.members[i].value);
            object->as.object.members[i].value = value;
            return 1;
        }
    }
    return tk_json_object_add_raw(object, key, value);
}

int tk_json_object_set_z(TkJson *object, const char *key, const char *value) {
    TkJson *item = tk_json_new_string_z(value ? value : "");
    if (!item || !tk_json_object_set(object, key, item)) {
        tk_json_free(item);
        return 0;
    }
    return 1;
}

int tk_json_object_set_int(TkJson *object, const char *key, long long value) {
    TkJson *item = tk_json_new_int(value);
    if (!item || !tk_json_object_set(object, key, item)) {
        tk_json_free(item);
        return 0;
    }
    return 1;
}

int tk_json_object_set_bool(TkJson *object, const char *key, int value) {
    TkJson *item = tk_json_new_bool(value);
    if (!item || !tk_json_object_set(object, key, item)) {
        tk_json_free(item);
        return 0;
    }
    return 1;
}

int tk_json_object_set_null(TkJson *object, const char *key) {
    TkJson *item = tk_json_new_null();
    if (!item || !tk_json_object_set(object, key, item)) {
        tk_json_free(item);
        return 0;
    }
    return 1;
}

const TkJson *tk_json_get(const TkJson *object, const char *key) {
    if (!object || object->kind != TK_JSON_OBJECT || !key) return NULL;
    for (size_t i = 0; i < object->as.object.len; ++i) {
        if (!strcmp(object->as.object.members[i].key, key)) {
            return object->as.object.members[i].value;
        }
    }
    return NULL;
}

const char *tk_json_get_str(const TkJson *object, const char *key, const char *fallback) {
    const TkJson *value = tk_json_get(object, key);
    if (!value || value->kind != TK_JSON_STRING) return fallback;
    return value->as.string.data;
}

long long tk_json_get_int(const TkJson *object, const char *key, long long fallback) {
    const TkJson *value = tk_json_get(object, key);
    if (!value || value->kind != TK_JSON_INT) return fallback;
    return value->as.integer;
}

int tk_json_get_bool(const TkJson *object, const char *key, int fallback) {
    const TkJson *value = tk_json_get(object, key);
    if (!value || value->kind != TK_JSON_BOOL) return fallback;
    return value->as.boolean;
}

void tk_json_free(TkJson *value) {
    if (!value) return;
    switch (value->kind) {
        case TK_JSON_STRING:
            free(value->as.string.data);
            break;
        case TK_JSON_ARRAY:
            for (size_t i = 0; i < value->as.array.len; ++i) {
                tk_json_free(value->as.array.items[i]);
            }
            free(value->as.array.items);
            break;
        case TK_JSON_OBJECT:
            for (size_t i = 0; i < value->as.object.len; ++i) {
                free(value->as.object.members[i].key);
                tk_json_free(value->as.object.members[i].value);
            }
            free(value->as.object.members);
            break;
        default:
            break;
    }
    free(value);
}

static void tk_json_skip_ws(TkJsonParser *p) {
    while (p->pos < p->len) {
        char c = p->text[p->pos];
        if (c == ' ' || c == '\t' || c == '\r') {
            ++p->pos;
        } else if (c == '\n') {
            ++p->pos;
            ++p->line;
        } else {
            break;
        }
    }
}

static int tk_json_hex(TkJsonParser *p) {
    if (p->pos >= p->len) return -1;
    char c = p->text[p->pos++];
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int tk_json_parse_hex4(TkJsonParser *p, unsigned *out) {
    unsigned value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        int digit = tk_json_hex(p);
        if (digit < 0) return 0;
        value = (value << 4) | (unsigned)digit;
    }
    *out = value;
    return 1;
}

static int tk_json_parse_string_raw(TkJsonParser *p, char **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    if (p->pos >= p->len || p->text[p->pos] != '"') {
        tk_json_error(p, "expected string");
        return 0;
    }
    ++p->pos;
    TkBuf buf;
    tk_buf_init(&buf);
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->text[p->pos++];
        if (c == '"') {
            if (!buf.data) {
                if (!tk_buf_reserve(&buf, 0)) return 0;
            }
            *out = buf.data;
            *out_len = buf.len;
            return 1;
        }
        if (c < 0x20) {
            tk_json_error(p, "unescaped control character in string");
            goto fail;
        }
        if (c == '\\') {
            if (p->pos >= p->len) {
                tk_json_error(p, "truncated escape");
                goto fail;
            }
            char esc = p->text[p->pos++];
            switch (esc) {
                case '"': if (!tk_buf_putc(&buf, '"')) goto alloc_fail; break;
                case '\\': if (!tk_buf_putc(&buf, '\\')) goto alloc_fail; break;
                case '/': if (!tk_buf_putc(&buf, '/')) goto alloc_fail; break;
                case 'b': if (!tk_buf_putc(&buf, '\b')) goto alloc_fail; break;
                case 'f': if (!tk_buf_putc(&buf, '\f')) goto alloc_fail; break;
                case 'n': if (!tk_buf_putc(&buf, '\n')) goto alloc_fail; break;
                case 'r': if (!tk_buf_putc(&buf, '\r')) goto alloc_fail; break;
                case 't': if (!tk_buf_putc(&buf, '\t')) goto alloc_fail; break;
                case 'u': {
                    unsigned cp = 0;
                    if (!tk_json_parse_hex4(p, &cp)) {
                        tk_json_error(p, "invalid unicode escape");
                        goto fail;
                    }
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (p->pos + 2 > p->len || p->text[p->pos] != '\\' ||
                            p->text[p->pos + 1] != 'u') {
                            tk_json_error(p, "unpaired high surrogate");
                            goto fail;
                        }
                        p->pos += 2;
                        unsigned low = 0;
                        if (!tk_json_parse_hex4(p, &low) || low < 0xDC00 || low > 0xDFFF) {
                            tk_json_error(p, "invalid low surrogate");
                            goto fail;
                        }
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        tk_json_error(p, "unpaired low surrogate");
                        goto fail;
                    }
                    if (!tk_utf8_encode_one(&buf, cp)) goto alloc_fail;
                    break;
                }
                default:
                    tk_json_error(p, "invalid escape");
                    goto fail;
            }
            continue;
        }
        if (c < 0x80) {
            if (!tk_buf_putc(&buf, (char)c)) goto alloc_fail;
        } else {
            size_t used = 0;
            uint32_t cp = 0;
            const unsigned char *start = (const unsigned char *)p->text + p->pos - 1;
            size_t available = p->len - (p->pos - 1);
            if (!tk_utf8_decode_one(start, available, &used, &cp)) {
                tk_json_error(p, "invalid UTF-8 in string");
                goto fail;
            }
            if (!tk_buf_append(&buf, start, used)) goto alloc_fail;
            p->pos += used - 1;
        }
    }
    tk_json_error(p, "unterminated string");
fail:
    tk_buf_free(&buf);
    return 0;
alloc_fail:
    tk_json_error(p, "out of memory");
    tk_buf_free(&buf);
    return 0;
}

static int tk_json_is_digit(char c) {
    return c >= '0' && c <= '9';
}

static TkJson *tk_json_parse_value(TkJsonParser *p);

static TkJson *tk_json_parse_number(TkJsonParser *p) {
    size_t start = p->pos;
    if (p->pos < p->len && p->text[p->pos] == '-') ++p->pos;
    if (p->pos >= p->len) {
        tk_json_error(p, "truncated number");
        return NULL;
    }
    if (p->text[p->pos] == '0') {
        ++p->pos;
        if (p->pos < p->len && tk_json_is_digit(p->text[p->pos])) {
            tk_json_error(p, "leading zero in number");
            return NULL;
        }
    } else if (tk_json_is_digit(p->text[p->pos])) {
        while (p->pos < p->len && tk_json_is_digit(p->text[p->pos])) ++p->pos;
    } else {
        tk_json_error(p, "invalid number");
        return NULL;
    }
    int is_float = 0;
    if (p->pos < p->len && p->text[p->pos] == '.') {
        is_float = 1;
        ++p->pos;
        if (p->pos >= p->len || !tk_json_is_digit(p->text[p->pos])) {
            tk_json_error(p, "fraction requires digits");
            return NULL;
        }
        while (p->pos < p->len && tk_json_is_digit(p->text[p->pos])) ++p->pos;
    }
    if (p->pos < p->len && (p->text[p->pos] == 'e' || p->text[p->pos] == 'E')) {
        is_float = 1;
        ++p->pos;
        if (p->pos < p->len && (p->text[p->pos] == '+' || p->text[p->pos] == '-')) ++p->pos;
        if (p->pos >= p->len || !tk_json_is_digit(p->text[p->pos])) {
            tk_json_error(p, "exponent requires digits");
            return NULL;
        }
        while (p->pos < p->len && tk_json_is_digit(p->text[p->pos])) ++p->pos;
    }
    size_t length = p->pos - start;
    if (length >= 120) {
        tk_json_error(p, "number token too long");
        return NULL;
    }
    char token[120];
    memcpy(token, p->text + start, length);
    token[length] = '\0';
    if (!is_float) {
        errno = 0;
        char *end = NULL;
        long long value = strtoll(token, &end, 10);
        if (errno == 0 && end && !*end) return tk_json_new_int(value);
    }
    errno = 0;
    char *end = NULL;
    double d = strtod(token, &end);
    if (errno == ERANGE || !end || *end || !isfinite(d)) {
        tk_json_error(p, "number out of range");
        return NULL;
    }
    return tk_json_new_double(d);
}

static TkJson *tk_json_parse_array(TkJsonParser *p) {
    ++p->pos;
    TkJson *array = tk_json_new_array(4);
    if (!array) goto alloc_fail;
    tk_json_skip_ws(p);
    if (p->pos < p->len && p->text[p->pos] == ']') {
        ++p->pos;
        return array;
    }
    for (;;) {
        TkJson *item = tk_json_parse_value(p);
        if (!item) goto fail;
        if (!tk_json_array_push(array, item)) {
            tk_json_free(item);
            goto alloc_fail;
        }
        tk_json_skip_ws(p);
        if (p->pos >= p->len) {
            tk_json_error(p, "unterminated array");
            goto fail;
        }
        char c = p->text[p->pos++];
        if (c == ']') return array;
        if (c != ',') {
            tk_json_error(p, "expected ',' or ']' in array");
            goto fail;
        }
        tk_json_skip_ws(p);
    }
fail:
    tk_json_free(array);
    return NULL;
alloc_fail:
    tk_json_error(p, "out of memory");
    tk_json_free(array);
    return NULL;
}

static int tk_json_object_has_dup(TkJson *object, const char *key) {
    for (size_t i = 0; i < object->as.object.len; ++i) {
        if (!strcmp(object->as.object.members[i].key, key)) return 1;
    }
    return 0;
}

static TkJson *tk_json_parse_object(TkJsonParser *p) {
    ++p->pos;
    TkJson *object = tk_json_new_object(4);
    if (!object) goto alloc_fail;
    tk_json_skip_ws(p);
    if (p->pos < p->len && p->text[p->pos] == '}') {
        ++p->pos;
        return object;
    }
    for (;;) {
        tk_json_skip_ws(p);
        char *key = NULL;
        size_t key_len = 0;
        if (!tk_json_parse_string_raw(p, &key, &key_len)) goto fail;
        tk_json_skip_ws(p);
        if (p->pos >= p->len || p->text[p->pos] != ':') {
            free(key);
            tk_json_error(p, "expected ':' after object key");
            goto fail;
        }
        ++p->pos;
        TkJson *value = tk_json_parse_value(p);
        if (!value) {
            free(key);
            goto fail;
        }
        if (p->reject_duplicates && tk_json_object_has_dup(object, key)) {
            tk_json_error(p, "duplicate object key");
            free(key);
            tk_json_free(value);
            goto fail;
        }
        int ok = tk_json_object_add_raw(object, key, value);
        free(key);
        if (!ok) {
            tk_json_free(value);
            goto alloc_fail;
        }
        tk_json_skip_ws(p);
        if (p->pos >= p->len) {
            tk_json_error(p, "unterminated object");
            goto fail;
        }
        char c = p->text[p->pos++];
        if (c == '}') return object;
        if (c != ',') {
            tk_json_error(p, "expected ',' or '}' in object");
            goto fail;
        }
    }
fail:
    tk_json_free(object);
    return NULL;
alloc_fail:
    tk_json_error(p, "out of memory");
    tk_json_free(object);
    return NULL;
}

static TkJson *tk_json_parse_value(TkJsonParser *p) {
    tk_json_skip_ws(p);
    if (p->pos >= p->len) {
        tk_json_error(p, "unexpected end of input");
        return NULL;
    }
    if (p->depth >= 256) {
        tk_json_error(p, "nesting too deep");
        return NULL;
    }
    ++p->depth;
    TkJson *result = NULL;
    char c = p->text[p->pos];
    if (c == '"') {
        char *text = NULL;
        size_t len = 0;
        if (tk_json_parse_string_raw(p, &text, &len)) {
            result = tk_json_new_string(text, len);
            free(text);
            if (!result) tk_json_error(p, "out of memory");
        }
    } else if (c == '{') {
        result = tk_json_parse_object(p);
    } else if (c == '[') {
        result = tk_json_parse_array(p);
    } else if (c == '-' || tk_json_is_digit(c)) {
        result = tk_json_parse_number(p);
    } else if (p->pos + 4 <= p->len && !memcmp(p->text + p->pos, "true", 4)) {
        p->pos += 4;
        result = tk_json_new_bool(1);
        if (!result) tk_json_error(p, "out of memory");
    } else if (p->pos + 5 <= p->len && !memcmp(p->text + p->pos, "false", 5)) {
        p->pos += 5;
        result = tk_json_new_bool(0);
        if (!result) tk_json_error(p, "out of memory");
    } else if (p->pos + 4 <= p->len && !memcmp(p->text + p->pos, "null", 4)) {
        p->pos += 4;
        result = tk_json_new_null();
        if (!result) tk_json_error(p, "out of memory");
    } else {
        tk_json_error(p, "unexpected token");
    }
    --p->depth;
    return result;
}

TkJson *tk_json_parse(const char *text, size_t len, char *err, size_t errcap,
                      int reject_duplicates) {
    if (err && errcap) err[0] = '\0';
    if (!text) {
        tk_set_error(err, errcap, "JSON input is NULL");
        return NULL;
    }
    TkJsonParser parser;
    memset(&parser, 0, sizeof(parser));
    parser.text = text;
    parser.len = len;
    parser.line = 1;
    parser.reject_duplicates = reject_duplicates;
    parser.err = err;
    parser.errcap = errcap;
    if (len >= 3 && (unsigned char)text[0] == 0xEF &&
        (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF) {
        parser.pos = 3;
    }
    if (!tk_utf8_valid(text + parser.pos, len - parser.pos)) {
        tk_json_error(&parser, "input is not valid UTF-8");
        return NULL;
    }
    TkJson *root = tk_json_parse_value(&parser);
    if (!root) return NULL;
    tk_json_skip_ws(&parser);
    if (parser.pos != len) {
        tk_json_error(&parser, "trailing content after JSON value");
        tk_json_free(root);
        return NULL;
    }
    return root;
}
