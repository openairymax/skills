// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file sa_internal.h
 * @brief security_audit 插件内部接口：扫描域 / 审计域 / 报告域共享类型与声明
 *
 * 自 plugin_security_audit.c 拆出（0.1.21 G24），插件 ABI 不变。
 */

#ifndef SA_INTERNAL_H
#define SA_INTERNAL_H

#include <stddef.h>

#define SA_MAX_FINDINGS 512   /**< findings 数组容量 */
#define SA_TITLE_LEN     96
#define SA_DESC_LEN      256
#define SA_REMED_LEN     128

typedef struct {
    char id[16];
    char severity[12];
    char category[16];
    char title[SA_TITLE_LEN];
    char description[SA_DESC_LEN];
    char remediation[SA_REMED_LEN];
    char cve_ref[24];
} sa_finding_t;

typedef struct {
    sa_finding_t items[SA_MAX_FINDINGS];
    size_t count;
} sa_list_t;

int sa_isspace_c(char c);
int sa_icmp(const char *a, const char *b);
int sa_incmp(const char *s, const char *prefix, size_t n);
const char *sa_ifind(const char *text, const char *needle);
void sa_add(sa_list_t *list, const char *id, const char *sev,
            const char *cat, const char *title, const char *desc,
            const char *remed, const char *cve);
const char *sa_detect_type(const char *target);
const char *sa_pkg_version(const char *text, const char *pkg,
                           char *ver, size_t ver_sz);
int sa_chmod_777(const char *text);
int sa_chmod_ow(const char *text);
int sa_user_root(const char *text);
int sa_ssl_tls(const char *text);
void sa_quick_scan(const char *target, const char *audit_type, sa_list_t *list);
void sa_static_audit(const char *target, const char *audit_type, sa_list_t *list);
void sa_dedup(sa_list_t *list);
void sa_sort(sa_list_t *list);
void sa_filter(sa_list_t *list, const char *threshold);
double sa_compute_risk(const sa_list_t *list);
const char *sa_risk_level(double score);
void sa_make_summary(char *buf, size_t bufsz, const char *audit_type,
                     const sa_list_t *list, double score);

#endif
