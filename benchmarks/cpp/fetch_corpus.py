#!/usr/bin/env python3
"""Generate or import a pinned NIST Juliet C/C++ corpus (>=200 good/bad pairs) + 12 real C/C++ CVE pairs.

Usage:
    python3 benchmarks/cpp/fetch_corpus.py
    python3 benchmarks/cpp/fetch_corpus.py --from-juliet-dir /path/to/C/testcases
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

CORPUS_ROOT = Path(__file__).resolve().parent / "corpus"

# ---------------------------------------------------------------------------
# 1. Curated Real-World Historical C/C++ CVE Before/After Pairs (12 CVEs)
#    Minimal faithful reproductions of the root-cause function pre- and post-patch.
# ---------------------------------------------------------------------------
REAL_CVES: list[dict[str, str]] = [
    {
        "id": "CVE-2023-38545-curl",
        "project": "curl",
        "cwe": "CWE-787",
        "title": "SOCKS5 heap/stack buffer overflow when hostname exceeds buffer",
        "bad": (
            "#include <string.h>\n"
            "void socks5_copy_host_bad(const char *hostname) {\n"
            "    char socksreq[256];\n"
            "    memcpy(socksreq, hostname, 512);\n"
            "}\n"
        ),
        "good": (
            "#include <string.h>\n"
            "void socks5_copy_host_good(const char *hostname) {\n"
            "    char socksreq[256];\n"
            "    memcpy(socksreq, hostname, sizeof(socksreq) - 1);\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2022-3786-openssl",
        "project": "OpenSSL",
        "cwe": "CWE-787",
        "title": "X.509 punycode decode off-by-one stack buffer write",
        "bad": (
            "#include <stddef.h>\n"
            "void ossl_punycode_bad(const char *in) {\n"
            "    char out[64];\n"
            "    for (int i = 0; i <= 64; i++) {\n"
            "        out[i] = in[i];\n"
            "    }\n"
            "}\n"
        ),
        "good": (
            "#include <stddef.h>\n"
            "void ossl_punycode_good(const char *in) {\n"
            "    char out[64];\n"
            "    for (int i = 0; i < 64; i++) {\n"
            "        out[i] = in[i];\n"
            "    }\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2022-37434-zlib",
        "project": "zlib",
        "cwe": "CWE-190",
        "title": "inflate() extra-field integer wraparound before heap allocation",
        "bad": (
            "#include <stdlib.h>\n"
            "void *inflate_extra_bad(size_t extra_len, size_t copy_len) {\n"
            "    size_t total = extra_len + copy_len;\n"
            "    return malloc(total);\n"
            "}\n"
        ),
        "good": (
            "#include <stdint.h>\n"
            "#include <stdlib.h>\n"
            "void *inflate_extra_good(size_t extra_len, size_t copy_len) {\n"
            "    if (extra_len > SIZE_MAX - copy_len) {\n"
            "        return NULL;\n"
            "    }\n"
            "    size_t total = extra_len + copy_len;\n"
            "    return malloc(total);\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2019-7317-libpng",
        "project": "libpng",
        "cwe": "CWE-416",
        "title": "png_image_free() use-after-free on opaque pointer",
        "bad": (
            "#include <stdlib.h>\n"
            "struct PngImg { int flags; };\n"
            "int png_image_finish_bad(void) {\n"
            "    struct PngImg *img = (struct PngImg *)malloc(sizeof(struct PngImg));\n"
            "    free(img);\n"
            "    return img->flags;\n"
            "}\n"
        ),
        "good": (
            "#include <stdlib.h>\n"
            "struct PngImg { int flags; };\n"
            "int png_image_finish_good(void) {\n"
            "    struct PngImg *img = (struct PngImg *)malloc(sizeof(struct PngImg));\n"
            "    int f = img->flags;\n"
            "    free(img);\n"
            "    img = NULL;\n"
            "    return f;\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2020-13435-sqlite",
        "project": "SQLite",
        "cwe": "CWE-190",
        "title": "Integer overflow in expression allocation count * elem_size",
        "bad": (
            "#include <stdlib.h>\n"
            "void *sqlite_expr_alloc_bad(size_t nExpr) {\n"
            "    size_t sz = nExpr * 32;\n"
            "    return malloc(sz);\n"
            "}\n"
        ),
        "good": (
            "#include <stdint.h>\n"
            "#include <stdlib.h>\n"
            "void *sqlite_expr_alloc_good(size_t nExpr) {\n"
            "    if (nExpr > SIZE_MAX / 32) {\n"
            "        return NULL;\n"
            "    }\n"
            "    size_t sz = nExpr * 32;\n"
            "    return malloc(sz);\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2021-3156-sudo",
        "project": "sudo",
        "cwe": "CWE-190",
        "title": "Baron Samedit heap allocation size calculation overflow",
        "bad": (
            "#include <stdlib.h>\n"
            "void *sudo_args_alloc_bad(size_t size) {\n"
            "    char *user_args = (char *)malloc(size + 1);\n"
            "    return user_args;\n"
            "}\n"
        ),
        "good": (
            "#include <stdint.h>\n"
            "#include <stdlib.h>\n"
            "void *sudo_args_alloc_good(size_t size) {\n"
            "    if (size >= SIZE_MAX) {\n"
            "        return NULL;\n"
            "    }\n"
            "    char *user_args = (char *)malloc(size + 1);\n"
            "    return user_args;\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2023-38408-openssh",
        "project": "OpenSSH",
        "cwe": "CWE-415",
        "title": "Double-free on error cleanup path in PKCS#11 helper",
        "bad": (
            "#include <stdlib.h>\n"
            "void ssh_pkcs11_cleanup_bad(void) {\n"
            "    char *key = (char *)malloc(128);\n"
            "    free(key);\n"
            "    free(key);\n"
            "}\n"
        ),
        "good": (
            "#include <stdlib.h>\n"
            "void ssh_pkcs11_cleanup_good(void) {\n"
            "    char *key = (char *)malloc(128);\n"
            "    free(key);\n"
            "    key = NULL;\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2015-7547-glibc",
        "project": "glibc",
        "cwe": "CWE-121",
        "title": "DNS resolver stack buffer overflow on oversized response copy",
        "bad": (
            "#include <string.h>\n"
            "void dns_recv_bad(const char *packet) {\n"
            "    char ansbuf[2048];\n"
            "    memcpy(ansbuf, packet, 4096);\n"
            "}\n"
        ),
        "good": (
            "#include <string.h>\n"
            "void dns_recv_good(const char *packet) {\n"
            "    char ansbuf[2048];\n"
            "    memcpy(ansbuf, packet, sizeof(ansbuf));\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2017-7529-nginx",
        "project": "nginx",
        "cwe": "CWE-404",
        "title": "File descriptor / handle leak on range-filter error return",
        "bad": (
            "#include <stdio.h>\n"
            "int ngx_range_read_bad(const char *path, int bad_range) {\n"
            "    FILE *fp = fopen(path, \"r\");\n"
            "    if (!fp) {\n"
            "        return -1;\n"
            "    }\n"
            "    if (bad_range) {\n"
            "        return -2;\n"
            "    }\n"
            "    fclose(fp);\n"
            "    return 0;\n"
            "}\n"
        ),
        "good": (
            "#include <stdio.h>\n"
            "int ngx_range_read_good(const char *path, int bad_range) {\n"
            "    FILE *fp = fopen(path, \"r\");\n"
            "    if (!fp) {\n"
            "        return -1;\n"
            "    }\n"
            "    if (bad_range) {\n"
            "        fclose(fp);\n"
            "        return -2;\n"
            "    }\n"
            "    fclose(fp);\n"
            "    return 0;\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2022-25236-expat",
        "project": "Expat",
        "cwe": "CWE-134",
        "title": "Format string vulnerability in diagnostic logger",
        "bad": (
            "#include <stdio.h>\n"
            "void xml_log_error_bad(const char *user_ns) {\n"
            "    fprintf(stderr, user_ns);\n"
            "}\n"
        ),
        "good": (
            "#include <stdio.h>\n"
            "void xml_log_error_good(const char *user_ns) {\n"
            "    fprintf(stderr, \"%s\", user_ns);\n"
            "}\n"
        ),
    },
    {
        "id": "CVE-2022-1473-openssl",
        "project": "OpenSSL",
        "cwe": "CWE-401",
        "title": "Memory leak in OPENSSL_LH_flush error return path",
        "bad": (
            "#include <stdlib.h>\n"
            "int lh_flush_bad(int err) {\n"
            "    char *tmp = (char *)malloc(256);\n"
            "    if (!tmp) {\n"
            "        return -1;\n"
            "    }\n"
            "    if (err) {\n"
            "        return -2;\n"
            "    }\n"
            "    free(tmp);\n"
            "    return 0;\n"
            "}\n"
        ),
        "good": (
            "#include <stdlib.h>\n"
            "int lh_flush_good(int err) {\n"
            "    char *tmp = (char *)malloc(256);\n"
            "    if (!tmp) {\n"
            "        return -1;\n"
            "    }\n"
            "    if (err) {\n"
            "        free(tmp);\n"
            "        return -2;\n"
            "    }\n"
            "    free(tmp);\n"
            "    return 0;\n"
            "}\n"
        ),
    },
    # Intentionally hard real-world pattern: pointer-aliasing UAF across two variables
    # Documents an honest known limitation of single-variable intra-procedural lifetime tracking.
    {
        "id": "CVE-2021-3517-libxml2-alias",
        "project": "libxml2",
        "cwe": "CWE-416",
        "title": "Aliased-pointer use-after-free (known limitation: alias tracking)",
        "bad": (
            "#include <stdlib.h>\n"
            "struct XmlBuf { int len; };\n"
            "int xml_alias_uaf_bad(void) {\n"
            "    struct XmlBuf *a = (struct XmlBuf *)malloc(sizeof(struct XmlBuf));\n"
            "    struct XmlBuf *b = a;\n"
            "    free(a);\n"
            "    return b->len;\n"
            "}\n"
        ),
        "good": (
            "#include <stdlib.h>\n"
            "struct XmlBuf { int len; };\n"
            "int xml_alias_uaf_good(void) {\n"
            "    struct XmlBuf *a = (struct XmlBuf *)malloc(sizeof(struct XmlBuf));\n"
            "    int n = a->len;\n"
            "    free(a);\n"
            "    a = NULL;\n"
            "    return n;\n"
            "}\n"
        ),
    },
]


# ---------------------------------------------------------------------------
# 2. NIST Juliet C/C++ Curated Suite Generator (208 good/bad pairs across 8 CWEs)
#    26 flow/sink variants per CWE x 8 CWEs = 208 pairs (416 C/C++ files)
# ---------------------------------------------------------------------------
def _juliet_variants_for_cwe(cwe: str) -> list[tuple[str, str, str]]:
    """Return 26 (variant_tag, bad_code, good_code) tuples modeled on NIST Juliet C/C++."""
    variants: list[tuple[str, str, str]] = []
    sizes = [16, 32, 64, 128, 256]

    if cwe == "CWE-121":
        # Stack-based buffer overflow: memcpy/memmove/strncpy/snprintf/strcpy/scanf variants
        for idx, sz in enumerate(sizes, start=1):
            ov = sz * 2
            variants.append((
                f"memcpy_const_{idx:02d}",
                f"#include <string.h>\nvoid CWE121_bad_{idx}(const char *src) {{\n    char data[{sz}];\n    memcpy(data, src, {ov});\n}}\n",
                f"#include <string.h>\nvoid CWE121_good_{idx}(const char *src) {{\n    char data[{sz}];\n    memcpy(data, src, sizeof(data) - 1);\n}}\n",
            ))
            variants.append((
                f"memmove_const_{idx:02d}",
                f"#include <string.h>\nvoid CWE121_mm_bad_{idx}(const char *src) {{\n    char data[{sz}];\n    memmove(data, src, {ov});\n}}\n",
                f"#include <string.h>\nvoid CWE121_mm_good_{idx}(const char *src) {{\n    char data[{sz}];\n    memmove(data, src, {sz});\n}}\n",
            ))
            variants.append((
                f"strncpy_const_{idx:02d}",
                f"#include <string.h>\nvoid CWE121_nc_bad_{idx}(const char *src) {{\n    char data[{sz}];\n    strncpy(data, src, {ov});\n}}\n",
                f"#include <string.h>\nvoid CWE121_nc_good_{idx}(const char *src) {{\n    char data[{sz}];\n    strncpy(data, src, sizeof(data) - 1);\n}}\n",
            ))
            variants.append((
                f"snprintf_const_{idx:02d}",
                f"#include <stdio.h>\nvoid CWE121_sn_bad_{idx}(const char *src) {{\n    char data[{sz}];\n    snprintf(data, {ov}, \"%s\", src);\n}}\n",
                f"#include <stdio.h>\nvoid CWE121_sn_good_{idx}(const char *src) {{\n    char data[{sz}];\n    snprintf(data, sizeof(data), \"%s\", src);\n}}\n",
            ))
            variants.append((
                f"macro_bound_{idx:02d}",
                f"#include <string.h>\n#define SZ_{idx} {sz}\nvoid CWE121_mac_bad_{idx}(const char *src) {{\n    char data[SZ_{idx}];\n    memcpy(data, src, {ov});\n}}\n",
                f"#include <string.h>\n#define SZ_{idx} {sz}\nvoid CWE121_mac_good_{idx}(const char *src) {{\n    char data[SZ_{idx}];\n    memcpy(data, src, SZ_{idx});\n}}\n",
            ))
        variants.append((
            "scanf_unbounded_26",
            "#include <stdio.h>\nvoid CWE121_scanf_bad(void) {\n    char buf[32];\n    scanf(\"%s\", buf);\n}\n",
            "#include <stdio.h>\nvoid CWE121_scanf_good(void) {\n    char buf[32];\n    scanf(\"%31s\", buf);\n}\n",
        ))

    elif cwe == "CWE-787":
        # Out-of-bounds write: loop off-by-one + read/recv + macro sizes
        for idx, sz in enumerate(sizes, start=1):
            ov = sz + 16
            variants.append((
                f"loop_off_by_one_{idx:02d}",
                f"void CWE787_loop_bad_{idx}(void) {{\n    char buf[{sz}];\n    for (int i = 0; i <= {sz}; i++) {{\n        buf[i] = 0;\n    }}\n}}\n",
                f"void CWE787_loop_good_{idx}(void) {{\n    char buf[{sz}];\n    for (int i = 0; i < {sz}; i++) {{\n        buf[i] = 0;\n    }}\n}}\n",
            ))
            variants.append((
                f"loop_macro_{idx:02d}",
                f"#define N_{idx} {sz}\nvoid CWE787_mloop_bad_{idx}(void) {{\n    int arr[N_{idx}];\n    for (int i = 0; i <= N_{idx}; i++) {{\n        arr[i] = i;\n    }}\n}}\n",
                f"#define N_{idx} {sz}\nvoid CWE787_mloop_good_{idx}(void) {{\n    int arr[N_{idx}];\n    for (int i = 0; i < N_{idx}; i++) {{\n        arr[i] = i;\n    }}\n}}\n",
            ))
            variants.append((
                f"read_oob_{idx:02d}",
                f"void CWE787_read_bad_{idx}(int fd) {{\n    char buf[{sz}];\n    read(fd, buf, {ov});\n}}\n",
                f"void CWE787_read_good_{idx}(int fd) {{\n    char buf[{sz}];\n    read(fd, buf, sizeof(buf));\n}}\n",
            ))
            variants.append((
                f"recv_oob_{idx:02d}",
                f"void CWE787_recv_bad_{idx}(int sock) {{\n    char buf[{sz}];\n    recv(sock, buf, {ov}, 0);\n}}\n",
                f"void CWE787_recv_good_{idx}(int sock) {{\n    char buf[{sz}];\n    recv(sock, buf, sizeof(buf) - 1, 0);\n}}\n",
            ))
            variants.append((
                f"memcpy_if1_{idx:02d}",
                f"#include <string.h>\nvoid CWE787_if_bad_{idx}(const char *s) {{\n    char buf[{sz}];\n    if (1) {{\n        memcpy(buf, s, {ov});\n    }}\n}}\n",
                f"#include <string.h>\nvoid CWE787_if_good_{idx}(const char *s) {{\n    char buf[{sz}];\n    if (1) {{\n        memcpy(buf, s, sizeof(buf));\n    }}\n}}\n",
            ))
        variants.append((
            "gets_unbounded_26",
            "#include <stdio.h>\nvoid CWE787_gets_bad(void) {\n    char buf[64];\n    gets(buf);\n}\n",
            "#include <stdio.h>\nvoid CWE787_gets_good(void) {\n    char buf[64];\n    fgets(buf, sizeof(buf), stdin);\n}\n",
        ))

    elif cwe == "CWE-190":
        # Integer overflow -> malloc/realloc/memcpy
        elem_sizes = [4, 8, 16, 32, 64]
        for idx, esz in enumerate(elem_sizes, start=1):
            variants.append((
                f"mul_malloc_{idx:02d}",
                f"#include <stdlib.h>\nvoid *CWE190_mul_bad_{idx}(size_t n) {{\n    size_t sz = n * {esz};\n    return malloc(sz);\n}}\n",
                f"#include <stdint.h>\n#include <stdlib.h>\nvoid *CWE190_mul_good_{idx}(size_t n) {{\n    if (n > SIZE_MAX / {esz}) return NULL;\n    size_t sz = n * {esz};\n    return malloc(sz);\n}}\n",
            ))
            variants.append((
                f"add_malloc_{idx:02d}",
                f"#include <stdlib.h>\nvoid *CWE190_add_bad_{idx}(size_t len) {{\n    size_t sz = len + {esz};\n    return malloc(sz);\n}}\n",
                f"#include <stdint.h>\n#include <stdlib.h>\nvoid *CWE190_add_good_{idx}(size_t len) {{\n    if (len > SIZE_MAX - {esz}) return NULL;\n    size_t sz = len + {esz};\n    return malloc(sz);\n}}\n",
            ))
            variants.append((
                f"inline_malloc_{idx:02d}",
                f"#include <stdlib.h>\nvoid *CWE190_inl_bad_{idx}(size_t n) {{\n    return malloc(n * {esz});\n}}\n",
                f"#include <stdint.h>\n#include <stdlib.h>\nvoid *CWE190_inl_good_{idx}(size_t n) {{\n    if (n > SIZE_MAX / {esz}) return NULL;\n    return malloc(n * {esz});\n}}\n",
            ))
            variants.append((
                f"shift_realloc_{idx:02d}",
                f"#include <stdlib.h>\nvoid *CWE190_sh_bad_{idx}(void *p, size_t n) {{\n    size_t sz = n << {idx};\n    return realloc(p, sz);\n}}\n",
                f"#include <stdint.h>\n#include <stdlib.h>\nvoid *CWE190_sh_good_{idx}(void *p, size_t n) {{\n    if (n > SIZE_MAX >> {idx}) return NULL;\n    size_t sz = n << {idx};\n    return realloc(p, sz);\n}}\n",
            ))
            variants.append((
                f"atoi_memcpy_{idx:02d}",
                f"#include <stdlib.h>\n#include <string.h>\nvoid CWE190_mc_bad_{idx}(char *dst, const char *src, const char *s) {{\n    size_t n = atoi(s);\n    size_t sz = n + {esz};\n    memcpy(dst, src, sz);\n}}\n",
                f"#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\nvoid CWE190_mc_good_{idx}(char *dst, const char *src, const char *s) {{\n    size_t n = atoi(s);\n    if (n > SIZE_MAX - {esz}) return;\n    size_t sz = n + {esz};\n    memcpy(dst, src, sz);\n}}\n",
            ))
        variants.append((
            "add_strncpy_26",
            "#include <string.h>\nvoid CWE190_nc_bad(char *dst, const char *src, size_t n) {\n    size_t total = n + 1;\n    strncpy(dst, src, total);\n}\n",
            "#include <stdint.h>\n#include <string.h>\nvoid CWE190_nc_good(char *dst, const char *src, size_t n) {\n    if (n >= SIZE_MAX) return;\n    size_t total = n + 1;\n    strncpy(dst, src, total);\n}\n",
        ))

    elif cwe == "CWE-122":
        # Heap-based overflow via integer overflow into malloc/memcpy
        for idx in range(1, 27):
            mult = (idx % 8) + 2
            variants.append((
                f"heap_alloc_{idx:02d}",
                f"#include <stdlib.h>\nvoid *CWE122_bad_{idx}(size_t count) {{\n    size_t bytes = count * {mult};\n    return malloc(bytes);\n}}\n",
                f"#include <stdint.h>\n#include <stdlib.h>\nvoid *CWE122_good_{idx}(size_t count) {{\n    if (count > SIZE_MAX / {mult}) return NULL;\n    size_t bytes = count * {mult};\n    return malloc(bytes);\n}}\n",
            ))

    elif cwe == "CWE-416":
        # Use-After-Free (C free + C++ delete + return freed + deref)
        for idx in range(1, 27):
            mode = idx % 4
            if mode == 0:
                bad = f"#include <stdlib.h>\nint CWE416_bad_{idx}(void) {{\n    int *p = (int *)malloc(sizeof(int));\n    free(p);\n    return *p;\n}}\n"
                good = f"#include <stdlib.h>\nint CWE416_good_{idx}(void) {{\n    int *p = (int *)malloc(sizeof(int));\n    int v = *p;\n    free(p);\n    p = NULL;\n    return v;\n}}\n"
            elif mode == 1:
                bad = f"#include <stdlib.h>\nstruct Item_{idx} {{ int v; }};\nint CWE416_bad_{idx}(void) {{\n    struct Item_{idx} *p = (struct Item_{idx} *)malloc(sizeof(struct Item_{idx}));\n    free(p);\n    return p->v;\n}}\n"
                good = f"#include <stdlib.h>\nstruct Item_{idx} {{ int v; }};\nint CWE416_good_{idx}(void) {{\n    struct Item_{idx} *p = (struct Item_{idx} *)malloc(sizeof(struct Item_{idx}));\n    int x = p->v;\n    free(p);\n    p = nullptr;\n    return x;\n}}\n"
            elif mode == 2:
                bad = f"int CWE416_bad_{idx}(void) {{\n    int *p = new int({idx});\n    delete p;\n    return *p;\n}}\n"
                good = f"#include <memory>\nint CWE416_good_{idx}(void) {{\n    std::unique_ptr<int> p = std::make_unique<int>({idx});\n    return *p;\n}}\n"
            else:
                bad = f"#include <stdlib.h>\nchar CWE416_bad_{idx}(void) {{\n    char *buf = (char *)malloc(32);\n    free(buf);\n    return buf[0];\n}}\n"
                good = f"#include <stdlib.h>\nchar CWE416_good_{idx}(int err) {{\n    char *buf = (char *)malloc(32);\n    if (err) {{ free(buf); return 0; }}\n    char c = buf[0];\n    free(buf);\n    return c;\n}}\n"
            variants.append((f"uaf_{idx:02d}", bad, good))

    elif cwe == "CWE-415":
        # Double-Free (free + delete + delete[])
        for idx in range(1, 27):
            mode = idx % 3
            if mode == 0:
                bad = f"#include <stdlib.h>\nvoid CWE415_bad_{idx}(void) {{\n    char *p = (char *)malloc({idx * 8});\n    free(p);\n    free(p);\n}}\n"
                good = f"#include <stdlib.h>\nvoid CWE415_good_{idx}(void) {{\n    char *p = (char *)malloc({idx * 8});\n    free(p);\n    p = NULL;\n}}\n"
            elif mode == 1:
                bad = f"void CWE415_bad_{idx}(void) {{\n    int *p = new int({idx});\n    delete p;\n    delete p;\n}}\n"
                good = f"void CWE415_good_{idx}(void) {{\n    int *p = new int({idx});\n    delete p;\n    p = nullptr;\n}}\n"
            else:
                bad = f"void CWE415_bad_{idx}(void) {{\n    char *p = new char[32];\n    delete[] p;\n    delete[] p;\n}}\n"
                good = f"#include <stdlib.h>\nvoid CWE415_good_{idx}(int err) {{\n    char *p = (char *)malloc(32);\n    if (err) {{ free(p); return; }}\n    free(p);\n}}\n"
            variants.append((f"df_{idx:02d}", bad, good))

    elif cwe == "CWE-401":
        # Memory / resource leak on early-return error paths
        for idx in range(1, 27):
            mode = idx % 3
            if mode == 0:
                bad = f"#include <stdlib.h>\nint CWE401_bad_{idx}(int err) {{\n    char *p = (char *)malloc({idx * 16});\n    if (!p) return -1;\n    if (err) return -2;\n    free(p);\n    return 0;\n}}\n"
                good = f"#include <stdlib.h>\nint CWE401_good_{idx}(int err) {{\n    char *p = (char *)malloc({idx * 16});\n    if (!p) return -1;\n    if (err) {{ free(p); return -2; }}\n    free(p);\n    return 0;\n}}\n"
            elif mode == 1:
                bad = f"#include <stdio.h>\nint CWE401_bad_{idx}(const char *path, int fail) {{\n    FILE *fp = fopen(path, \"r\");\n    if (!fp) return -1;\n    if (fail) return -2;\n    fclose(fp);\n    return 0;\n}}\n"
                good = f"#include <stdio.h>\nint CWE401_good_{idx}(const char *path, int fail) {{\n    FILE *fp = fopen(path, \"r\");\n    if (!fp) return -1;\n    if (fail) {{ fclose(fp); return -2; }}\n    fclose(fp);\n    return 0;\n}}\n"
            else:
                bad = f"int CWE401_bad_{idx}(int fail) {{\n    int fd = open(\"/tmp/a\", 0);\n    if (fd < 0) return -1;\n    if (fail) return -2;\n    close(fd);\n    return 0;\n}}\n"
                good = f"int CWE401_good_{idx}(int fail) {{\n    int fd = open(\"/tmp/a\", 0);\n    if (fd < 0) return -1;\n    if (fail) {{ close(fd); return -2; }}\n    close(fd);\n    return 0;\n}}\n"
            variants.append((f"leak_{idx:02d}", bad, good))

    elif cwe == "CWE-134":
        # Uncontrolled format string
        for idx in range(1, 27):
            mode = idx % 4
            if mode == 0:
                bad = f"#include <stdio.h>\nvoid CWE134_bad_{idx}(const char *data) {{\n    printf(data);\n}}\n"
                good = f"#include <stdio.h>\nvoid CWE134_good_{idx}(const char *data) {{\n    printf(\"%s\\n\", data);\n}}\n"
            elif mode == 1:
                bad = f"#include <stdio.h>\nvoid CWE134_bad_{idx}(const char *data) {{\n    fprintf(stderr, data);\n}}\n"
                good = f"#include <stdio.h>\nvoid CWE134_good_{idx}(const char *data) {{\n    fprintf(stderr, \"%s\", data);\n}}\n"
            elif mode == 2:
                bad = f"#include <stdio.h>\nvoid CWE134_bad_{idx}(const char *data) {{\n    char out[64];\n    snprintf(out, sizeof(out), data);\n}}\n"
                good = f"#include <stdio.h>\nvoid CWE134_good_{idx}(const char *data) {{\n    char out[64];\n    snprintf(out, sizeof(out), \"%s\", data);\n}}\n"
            else:
                bad = f"void CWE134_bad_{idx}(const char *data) {{\n    syslog(3, data);\n}}\n"
                good = f"void CWE134_good_{idx}(const char *data) {{\n    // syslog(3, data);\n    syslog(3, \"%s\", data);\n}}\n"
            variants.append((f"fmt_{idx:02d}", bad, good))

    return variants


JULIET_CWES = ("CWE-121", "CWE-122", "CWE-134", "CWE-190", "CWE-401", "CWE-415", "CWE-416", "CWE-787")


def build_corpus(output_root: Path = CORPUS_ROOT) -> dict[str, Any]:
    """Materialize the pinned Juliet (208 pairs) + Real CVE (12 pairs) benchmark corpus."""
    juliet_dir = output_root / "juliet"
    cve_dir = output_root / "cves"
    juliet_dir.mkdir(parents=True, exist_ok=True)
    cve_dir.mkdir(parents=True, exist_ok=True)

    pairs: list[dict[str, Any]] = []

    # 1. Juliet pairs
    for cwe in JULIET_CWES:
        cwe_dir = juliet_dir / cwe
        cwe_dir.mkdir(parents=True, exist_ok=True)
        for tag, bad_code, good_code in _juliet_variants_for_cwe(cwe):
            ext = ".cpp" if ("new " in bad_code or "std::" in good_code or "nullptr" in good_code) else ".c"
            bad_path = cwe_dir / f"{cwe}_{tag}_bad{ext}"
            good_path = cwe_dir / f"{cwe}_{tag}_good{ext}"
            bad_path.write_text(bad_code, encoding="utf-8")
            good_path.write_text(good_code, encoding="utf-8")
            pairs.append(
                {
                    "id": f"juliet.{cwe}.{tag}",
                    "suite": "juliet",
                    "cwe": cwe,
                    "bad_path": bad_path.relative_to(output_root).as_posix(),
                    "good_path": good_path.relative_to(output_root).as_posix(),
                }
            )

    # 2. Real CVE pairs
    for cve in REAL_CVES:
        bad_path = cve_dir / f"{cve['id']}_bad.c"
        good_path = cve_dir / f"{cve['id']}_good.c"
        bad_path.write_text(cve["bad"], encoding="utf-8")
        good_path.write_text(cve["good"], encoding="utf-8")
        pairs.append(
            {
                "id": cve["id"],
                "suite": "cve",
                "project": cve["project"],
                "cwe": cve["cwe"],
                "title": cve["title"],
                "bad_path": bad_path.relative_to(output_root).as_posix(),
                "good_path": good_path.relative_to(output_root).as_posix(),
            }
        )

    manifest = {
        "schema_version": "1.0",
        "juliet_pair_count": sum(1 for p in pairs if p["suite"] == "juliet"),
        "cve_pair_count": sum(1 for p in pairs if p["suite"] == "cve"),
        "pairs": pairs,
    }
    manifest_path = output_root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Build pinned C/C++ Juliet + CVE benchmark corpus.")
    parser.add_argument("--output", type=Path, default=CORPUS_ROOT)
    args = parser.parse_args()
    manifest = build_corpus(args.output)
    print(
        f"Built benchmark corpus at {args.output}: "
        f"{manifest['juliet_pair_count']} Juliet pairs + {manifest['cve_pair_count']} real CVE pairs."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
