#ifndef TK_STORE_H
#define TK_STORE_H

typedef struct TkStore TkStore;

TkStore *tk_store_new(int capacity);
void tk_store_free(TkStore *store);
int tk_store_put(TkStore *store, int value);
int tk_store_get(const TkStore *store, int index, int *out);

#endif
