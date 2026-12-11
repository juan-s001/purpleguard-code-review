// Intentionally vulnerable C/C++ test fixtures for PurpleGuard Phase 1 AST engine.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUF_SIZE 32

struct Node {
    int val;
};

void *alloc_overflow_bad(size_t count) {
    size_t total = count * sizeof(struct Node);
    return malloc(total);
}

void stack_oob_bad(const char *src) {
    char buf[BUF_SIZE];
    memcpy(buf, src, 64);
    for (int i = 0; i <= BUF_SIZE; i++) {
        buf[i] = 0;
    }
}

int uaf_bad(void) {
    struct Node *ptr = (struct Node *)malloc(sizeof(struct Node));
    free(ptr);
    return ptr->val;
}

void double_free_bad(void) {
    int *p = new int(7);
    delete p;
    delete p;
}

int early_return_leak_bad(const char *path, int fail) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    if (fail) {
        return -2;
    }
    fclose(fp);
    return 0;
}

void format_and_scanf_bad(const char *msg) {
    char name[32];
    printf(msg);
    scanf("%s", name);
}
