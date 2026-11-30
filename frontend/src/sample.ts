export const SAMPLE = `#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void greet(const char *name) {
    char buffer[16];
    strcpy(buffer, name);
    printf(buffer);
}

int total(const char *path) {
    int values[8];
    int *copy = malloc(sizeof(values));
    for (int i = 0; i <= 8; i++)
        values[i] = i;
    copy[0] = values[0];
    free(copy);
    return copy[0];
}
`
