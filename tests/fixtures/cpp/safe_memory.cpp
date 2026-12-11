// Safe / patched C/C++ test fixtures — MUST produce zero PurpleGuard findings.
#include <memory>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUF_SIZE 32

struct Node {
    int val;
};

void *alloc_overflow_good(size_t count) {
    if (count > SIZE_MAX / sizeof(struct Node)) {
        return NULL;
    }
    size_t total = count * sizeof(struct Node);
    return malloc(total);
}

void stack_oob_good(const char *src) {
    char buf[BUF_SIZE];
    memcpy(buf, src, sizeof(buf) - 1);
    for (int i = 0; i < BUF_SIZE; i++) {
        buf[i] = 0;
    }
}

int lifetime_good(int err) {
    char *buf = (char *)malloc(64);
    if (!buf) {
        return -1;
    }
    if (err) {
        free(buf);
        return -2;
    }
    buf[0] = 'A';
    free(buf);
    buf = nullptr;

    std::unique_ptr<int> up = std::make_unique<int>(42);
    return *up;
}

int early_return_leak_good(const char *path, int fail) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    if (fail) {
        fclose(fp);
        return -2;
    }
    fclose(fp);
    return 0;
}

void format_and_scanf_good(const char *msg) {
    // printf(msg);  <-- comment must never trigger
    char name[32];
    printf("%s\n", msg);
    scanf("%31s", name);
}
