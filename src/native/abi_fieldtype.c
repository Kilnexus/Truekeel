#include "abi_internal.h"

int abi_field_type_canon(const char *ctype, char *out, size_t cap) {
    char compact[256] = "", base[256] = "";
    size_t n = 0;
    for (const char *p = ctype ? ctype : ""; *p && n + 1 < sizeof(compact); ++p)
        if (!isspace((unsigned char)*p)) compact[n++] = *p;
    compact[n] = 0;
    char *base_src = compact;
    char arr[64] = "";
    char *br = strchr(compact, '[');
    if (br) {
        *br = 0;
        snprintf(arr, sizeof(arr), "%s", br);
    }
    snprintf(base, sizeof(base), "%s", base_src);
    struct { const char *c; const char *z; } map[] = {
        {"void","void"},{"bool","bool"},{"_Bool","bool"},
        {"char","i8"},{"signedchar","i8"},{"signedchar_t","i8"},
        {"unsignedchar","u8"},{"int8_t","i8"},{"uint8_t","u8"},
        {"short","i16"},{"shortint","i16"},{"int16_t","i16"},
        {"unsignedshort","u16"},{"unsignedshortint","u16"},{"uint16_t","u16"},
        {"int","i32"},{"signedint","i32"},{"int32_t","i32"},
        {"unsigned","u32"},{"unsignedint","u32"},{"uint32_t","u32"},
        {"long","i32"},{"longint","i32"},{"unsignedlong","u32"},{"unsignedlongint","u32"},
        {"longlong","i64"},{"longlongint","i64"},{"unsignedlonglong","u64"},
        {"unsignedlonglongint","u64"},{"int64_t","i64"},{"uint64_t","u64"},
        {"size_t","usize"},{"ssize_t","isize"}
    };
    const char *z = NULL;
    for (size_t i = 0; i < sizeof(map)/sizeof(map[0]); ++i) if (!strcmp(base, map[i].c)) z = map[i].z;
    if (!z) return 0;
    snprintf(out, cap, "%s%s", arr, z);
    return 1;
}
