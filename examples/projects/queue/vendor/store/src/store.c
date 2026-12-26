#include <stdlib.h>
#include "store/store.h"

struct TkStore {
    int *values;
    int count;
    int capacity;
};

TkStore *tk_store_new(int capacity) {
    if (capacity <= 0) {
        return NULL;
    }
    TkStore *store = calloc(1, sizeof(*store));
    if (store == NULL) {
        return NULL;
    }
    store->values = calloc((size_t)capacity, sizeof(int));
    if (store->values == NULL) {
        free(store);
        return NULL;
    }
    store->capacity = capacity;
    return store;
}

void tk_store_free(TkStore *store) {
    if (store == NULL) {
        return;
    }
    free(store->values);
    free(store);
}

int tk_store_put(TkStore *store, int value) {
    if (store == NULL || store->count >= store->capacity) {
        return -1;
    }
    store->values[store->count++] = value;
    return 0;
}

int tk_store_get(const TkStore *store, int index, int *out) {
    if (store == NULL || out == NULL || index < 0 || index >= store->count) {
        return -1;
    }
    *out = store->values[index];
    return 0;
}
