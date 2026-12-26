#include <stdio.h>
#include <ziglib.h>
int main(void) {
    printf("mixed-ok:%d\n", (int)zig_add(40, 2));
    return 0;
}
