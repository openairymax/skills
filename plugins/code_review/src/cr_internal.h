// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file cr_internal.h
 * @brief code_review 插件内部接口：检测域与聚合域共享类型和声明
 *
 * 自 plugin_code_review.c 拆出（0.1.21 G24，保持插件 ABI 不变）。
 */

#ifndef CR_INTERNAL_H
#define CR_INTERNAL_H

#include <stddef.h>

#define CR_MAX_FINDINGS 512   /**< findings 数组容量 */
#define CR_TITLE_LEN     96
#define CR_DESC_LEN      256
#define CR_LOC_LEN       64
#define CR_SUGGEST_LEN   128

typedef struct {
    char id[16];                /* qs-N / sa-N */
    char severity[12];          /* critical/high/medium/low/info */
    char category[20];          /* security/style/maintainability/correctness */
    char title[CR_TITLE_LEN];
    char description[CR_DESC_LEN];
    char location[CR_LOC_LEN];
    char suggestion[CR_SUGGEST_LEN];
} cr_finding_t;

typedef struct {
    cr_finding_t items[CR_MAX_FINDINGS];
    size_t count;
} cr_list_t;

int cr_isspace_c(char c);
int cr_icmp(const char *a, const char *b);
void cr_quick_scan(const char *code, cr_list_t *list);
void cr_static_analysis(const char *code, const char *language,
                        cr_list_t *list);

#endif
