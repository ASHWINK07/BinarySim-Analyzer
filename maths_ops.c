// math_ops.c
#include <stdio.h>

int add(int a, int b) { return a + b; }
int multiply(int a, int b) { return a * b; }
int square(int x) { return multiply(x, x); }
int max(int a, int b) { return (a > b) ? a : b; }

void show_operations(int x, int y) {
    printf("Add: %d\n", add(x, y));
    printf("Multiply: %d\n", multiply(x, y));
    printf("Square of %d: %d\n", x, square(x));
    printf("Max: %d\n", max(x, y));
}

int main() {
    int x = 7, y = 4;
    show_operations(x, y);
    return 0;
}
