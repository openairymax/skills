// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file cr_scan.c
 * @brief code_review 检测域：大小写不敏感扫描原语、模式检测与逐行静态分析
 *
 * 自 plugin_code_review.c 拆出（0.1.21 G24），共享声明见 cr_internal.h。
 */

#include "cr_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

int cr_isspace_c(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '\v' || c == '\f';
}

/* 大小写不敏感比较（UTF-8 安全：仅对 ASCII 归一化） */
int cr_icmp(const char *a, const char *b)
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

/* 大小写不敏感前缀比较 */
static int cr_incmp(const char *s, const char *prefix, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (!s[i]) return -1;
        int ca = tolower((unsigned char)s[i]);
        int cb = tolower((unsigned char)prefix[i]);
        if (ca != cb) return ca - cb;
    }
    return 0;
}

/* 大小写不敏感子串查找（从头 / 从 from 起） */
static const char *cr_ifind(const char *text, const char *needle)
{
    size_t nlen = strlen(needle);
    if (nlen == 0) return text;
    for (const char *p = text; *p; p++) {
        if (cr_incmp(p, needle, nlen) == 0)
            return p;
    }
    return NULL;
}

/* 追加一条 finding */
static void cr_add(cr_list_t *list, const char *id, const char *sev,
                   const char *cat, const char *title, const char *desc,
                   const char *loc, const char *sugg)
{
    if (list->count >= CR_MAX_FINDINGS) return;
    cr_finding_t *f = &list->items[list->count++];
    memset(f, 0, sizeof(*f));
    strncpy(f->id, id, sizeof(f->id) - 1);
    strncpy(f->severity, sev, sizeof(f->severity) - 1);
    strncpy(f->category, cat, sizeof(f->category) - 1);
    strncpy(f->title, title, sizeof(f->title) - 1);
    strncpy(f->description, desc, sizeof(f->description) - 1);
    strncpy(f->location, loc, sizeof(f->location) - 1);
    strncpy(f->suggestion, sugg, sizeof(f->suggestion) - 1);
}

/* ==================== 快速扫描（正则式，大小写不敏感） ==================== */

/* (password|passwd|secret|api_key|apikey) 空白 = 空白 "..." 硬编码赋值 */
static int cr_hardcoded_secret(const char *text)
{
    static const char *keys[] = {"password", "passwd", "secret",
                                 "api_key", "apikey"};
    for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
        const char *p = text;
        while ((p = cr_ifind(p, keys[k])) != NULL) {
            const char *q = p + strlen(keys[k]);
            while (*q && cr_isspace_c(*q)) q++;
            if (*q == '=') {
                q++;
                while (*q && cr_isspace_c(*q)) q++;
                if (*q == '"' || *q == '\'') {
                    const char *r = q + 1;
                    while (*r && *r != *q) r++;
                    if (r > q + 1 && *r == *q) return 1;
                }
            }
            p = q;
        }
    }
    return 0;
}

/* eval( / exec( 调用 */
static int cr_call_paren(const char *text, const char *kw)
{
    const char *p = text;
    while ((p = cr_ifind(p, kw)) != NULL) {
        const char *q = p + strlen(kw);
        while (*q && cr_isspace_c(*q)) q++;
        if (*q == '(') return 1;
        p = q;
    }
    return 0;
}

/* shell 空白 = 空白 True */
static int cr_shell_true(const char *text)
{
    const char *p = text;
    while ((p = cr_ifind(p, "shell")) != NULL) {
        const char *q = p + 5;
        while (*q && cr_isspace_c(*q)) q++;
        if (*q == '=') {
            q++;
            while (*q && cr_isspace_c(*q)) q++;
            if (cr_incmp(q, "true", 4) == 0 &&
                !isalnum((unsigned char)q[4]))
                return 1;
        }
        p = q;
    }
    return 0;
}

/* SELECT ... + ... FROM （SQL 字符串拼接） */
static int cr_sql_concat(const char *text)
{
    const char *s = cr_ifind(text, "select");
    while (s) {
        const char *plus = cr_ifind(s + 6, "+");
        while (plus) {
            if (cr_ifind(plus + 1, "from"))
                return 1;
            plus = cr_ifind(plus + 1, "+");
        }
        s = cr_ifind(s + 6, "select");
    }
    return 0;
}

/* innerHTML 空白 = */
static int cr_innerhtml(const char *text)
{
    const char *p = text;
    while ((p = cr_ifind(p, "innerhtml")) != NULL) {
        const char *q = p + 9;
        while (*q && cr_isspace_c(*q)) q++;
        if (*q == '=') return 1;
        p = q;
    }
    return 0;
}

void cr_quick_scan(const char *code, cr_list_t *list)
{
    if (cr_hardcoded_secret(code)) {
        cr_add(list, "qs-1", "critical", "security",
               "Hardcoded secret or API key",
               "Pattern detected: Hardcoded secret or API key",
               "quick-scan", "Review and remediate");
    }
    if (cr_call_paren(code, "eval")) {
        cr_add(list, "qs-2", "high", "security",
               "Use of eval() — potential code injection",
               "Pattern detected: Use of eval() — potential code injection",
               "quick-scan", "Review and remediate");
    }
    if (cr_call_paren(code, "exec")) {
        cr_add(list, "qs-3", "high", "security",
               "Use of exec() — potential code injection",
               "Pattern detected: Use of exec() — potential code injection",
               "quick-scan", "Review and remediate");
    }
    if (cr_shell_true(code)) {
        cr_add(list, "qs-4", "high", "security",
               "Shell injection risk with subprocess(shell=True)",
               "Pattern detected: Shell injection risk with subprocess(shell=True)",
               "quick-scan", "Review and remediate");
    }
    if (cr_sql_concat(code)) {
        cr_add(list, "qs-5", "high", "security",
               "Potential SQL injection via string concatenation",
               "Pattern detected: Potential SQL injection via string concatenation",
               "quick-scan", "Review and remediate");
    }
    if (cr_innerhtml(code)) {
        cr_add(list, "qs-6", "medium", "security",
               "XSS risk with innerHTML assignment",
               "Pattern detected: XSS risk with innerHTML assignment",
               "quick-scan", "Review and remediate");
    }
}

/* ==================== 逐行静态分析 ==================== */

void cr_static_analysis(const char *code, const char *language,
                        cr_list_t *list)
{
    static const char *markers[] = {"TODO", "FIXME", "HACK", "XXX"};
    size_t sa_no = 0;
    const char *p = code;
    int lineno = 1;

    while (1) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);

        /* 去除首尾空白 */
        const char *s = p;
        size_t l = len;
        while (l && cr_isspace_c(*s)) { s++; l--; }
        while (l && cr_isspace_c(s[l - 1])) l--;

        /* 超长行（>120 字符） */
        if (l > 120) {
            char id[16], desc[CR_DESC_LEN], loc[CR_LOC_LEN];
            snprintf(id, sizeof(id), "sa-%zu", ++sa_no);
            snprintf(desc, sizeof(desc),
                     "Line %d exceeds 120 characters (%zu chars)", lineno, l);
            snprintf(loc, sizeof(loc), "line %d", lineno);
            cr_add(list, id, "info", "style", "Line too long", desc, loc,
                   "Break into multiple lines");
        }

        /* TODO/FIXME/HACK/XXX 注释（大小写不敏感） */
        for (size_t m = 0; m < sizeof(markers) / sizeof(markers[0]); m++) {
            if (cr_ifind(s, markers[m])) {
                char id[16], desc[CR_DESC_LEN], loc[CR_LOC_LEN],
                     title[CR_TITLE_LEN];
                snprintf(id, sizeof(id), "sa-%zu", ++sa_no);
                snprintf(title, sizeof(title), "%s comment found",
                         markers[m]);
                snprintf(desc, sizeof(desc), "Line %d contains %s",
                         lineno, markers[m]);
                snprintf(loc, sizeof(loc), "line %d", lineno);
                cr_add(list, id, "info", "maintainability", title, desc,
                       loc, "Resolve or create tracking issue");
            }
        }

        /* Python 特定检查 */
        if (cr_icmp(language, "python") == 0) {
            if (strstr(s, "except:") && !strstr(s, "except Exception")) {
                char id[16], desc[CR_DESC_LEN], loc[CR_LOC_LEN];
                snprintf(id, sizeof(id), "sa-%zu", ++sa_no);
                snprintf(desc, sizeof(desc),
                         "Line %d: bare 'except:' catches all exceptions "
                         "including KeyboardInterrupt", lineno);
                snprintf(loc, sizeof(loc), "line %d", lineno);
                cr_add(list, id, "medium", "correctness",
                       "Bare except clause", desc, loc,
                       "Use 'except Exception:' or specify exception types");
            }
            if (strstr(s, "import *")) {
                char id[16], desc[CR_DESC_LEN], loc[CR_LOC_LEN];
                snprintf(id, sizeof(id), "sa-%zu", ++sa_no);
                snprintf(desc, sizeof(desc),
                         "Line %d: 'import *' pollutes namespace", lineno);
                snprintf(loc, sizeof(loc), "line %d", lineno);
                cr_add(list, id, "low", "style", "Wildcard import", desc,
                       loc, "Import specific names");
            }
        }

        if (!eol) break;
        p = eol + 1;
        lineno++;
    }
}
