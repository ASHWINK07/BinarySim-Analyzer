// text_tool.c
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void greet() {
    printf("Hello! Welcome to the string utility tool.\n");
}

int count_vowels(const char *str) {
    int count = 0;
    for (int i = 0; str[i]; ++i) {
        char c = str[i] | 32;
        if (c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u') count++;
    }
    return count;
}

void reverse(char *str) {
    int len = strlen(str);
    for (int i = 0; i < len / 2; ++i) {
        char tmp = str[i];
        str[i] = str[len - i - 1];
        str[len - i - 1] = tmp;
    }
}

void print_summary(const char *str) {
    printf("Original: %s\n", str);
    printf("Length: %zu\n", strlen(str));
    printf("Vowels: %d\n", count_vowels(str));
}

int main() {
    char input[100];
    greet();
    printf("Enter a string: ");
    scanf("%99s", input);
    print_summary(input);
    reverse(input);
    printf("Reversed: %s\n", input);
    return 0;
}
