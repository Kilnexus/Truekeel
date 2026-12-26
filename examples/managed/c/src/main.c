#include <stdio.h>
#include <math.h>
#include "generated/config.h"
int main(void) {
    printf("c-ok:%d\n", tk_add(GENERATED_VALUE, 0));
    return 0;
}
