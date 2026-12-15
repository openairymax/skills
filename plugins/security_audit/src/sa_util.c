// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file sa_util.c
 * @brief security_audit 扫描原语与 finding 装配域
 *
 * 自 plugin_security_audit.c 拆出（0.1.21 G24），共享声明见 sa_internal.h。
 */

#include "sa_internal.h"

#include <ctype.h>
#include <string.h>

int sa_isspace_c(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '\v' || c == '\f';
}

/* 大小写不敏感比较（UTF-8 安全：仅对 ASCII 归一化） */
int sa_icmp(const char *a, const char *b)
{
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++;
        b++;
    }
    return (unsigned char)*a - (unsigned char)*b;
}

/* 大小写不敏感前缀比较（n 字节） */
int sa_incmp(const char *s, const char *prefix, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (!s[i]) return -1;
        int ca = tolower((unsigned char)s[i]);
        int cb = tolower((unsigned char)prefix[i]);
        if (ca != cb) return ca - cb;
    }
    return 0;
}

/* 大小写不敏感子串查找 */
const char *sa_ifind(const char *text, const char *needle)
{
    size_t nlen = strlen(needle);
    if (nlen == 0) return text;
    for (const char *p = text; *p; p++) {
        if (sa_incmp(p, needle, nlen) == 0)
            return p;
    }
    return NULL;
}

/* 追加一条 finding（cve 可为 NULL） */
void sa_add(sa_list_t *list, const char *id, const char *sev,
                   const char *cat, const char *title, const char *desc,
                   const char *remed, const char *cve)
{
    if (list->count >= SA_MAX_FINDINGS) return;
    sa_finding_t *f = &list->items[list->count++];
    memset(f, 0, sizeof(*f));
    strncpy(f->id, id, sizeof(f->id) - 1);
    strncpy(f->severity, sev, sizeof(f->severity) - 1);
    strncpy(f->category, cat, sizeof(f->category) - 1);
    strncpy(f->title, title, sizeof(f->title) - 1);
    strncpy(f->description, desc, sizeof(f->description) - 1);
    strncpy(f->remediation, remed, sizeof(f->remediation) - 1);
    if (cve) strncpy(f->cve_ref, cve, sizeof(f->cve_ref) - 1);
}
