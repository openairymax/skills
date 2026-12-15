// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file sa_report.c
 * @brief security_audit 报告域：去重、排序、阈值过滤、风险评分与摘要
 *
 * 自 plugin_security_audit.c 拆出（0.1.21 G24），共享声明见 sa_internal.h。
 */

#include "sa_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* ==================== 去重 / 排序 / 过滤 / 评分 ==================== */

static int sa_sev_rank(const char *sev)
{
    if (strcmp(sev, "critical") == 0) return 0;
    if (strcmp(sev, "high") == 0) return 1;
    if (strcmp(sev, "medium") == 0) return 2;
    if (strcmp(sev, "low") == 0) return 3;
    if (strcmp(sev, "info") == 0) return 4;
    return 5;
}

void sa_dedup(sa_list_t *list)
{
    size_t w = 0;
    for (size_t i = 0; i < list->count; i++) {
        int dup = 0;
        for (size_t j = 0; j < w; j++) {
            if (strcmp(list->items[i].category, list->items[j].category) == 0 &&
                strcmp(list->items[i].title, list->items[j].title) == 0) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            if (w != i) list->items[w] = list->items[i];
            w++;
        }
    }
    list->count = w;
}

void sa_sort(sa_list_t *list)
{
    for (size_t i = 1; i < list->count; i++) {
        sa_finding_t key = list->items[i];
        size_t j = i;
        while (j > 0 &&
               sa_sev_rank(list->items[j - 1].severity) >
                   sa_sev_rank(key.severity)) {
            list->items[j] = list->items[j - 1];
            j--;
        }
        list->items[j] = key;
    }
}

void sa_filter(sa_list_t *list, const char *threshold)
{
    int min_level = 1; /* 默认 low */
    if (sa_icmp(threshold, "info") == 0) min_level = 0;
    else if (sa_icmp(threshold, "medium") == 0) min_level = 2;
    else if (sa_icmp(threshold, "high") == 0) min_level = 3;
    else if (sa_icmp(threshold, "critical") == 0) min_level = 4;

    size_t w = 0;
    for (size_t i = 0; i < list->count; i++) {
        int lvl = sa_sev_rank(list->items[i].severity);
        if (lvl >= 5) lvl = 4;
        if (4 - lvl >= min_level) {
            if (w != i) list->items[w] = list->items[i];
            w++;
        }
    }
    list->count = w;
}

/* 风险评分：critical×10 + high×6 + medium×3 + low×1 + info×0.5，×2 后 clamp */
double sa_compute_risk(const sa_list_t *list)
{
    if (list->count == 0) return 0.0;
    double score = 0.0;
    for (size_t i = 0; i < list->count; i++) {
        const char *sev = list->items[i].severity;
        if (strcmp(sev, "critical") == 0) score += 10;
        else if (strcmp(sev, "high") == 0) score += 6;
        else if (strcmp(sev, "medium") == 0) score += 3;
        else if (strcmp(sev, "low") == 0) score += 1;
        else score += 0.5;
    }
    score *= 2.0;
    if (score < 0.0) score = 0.0;
    if (score > 100.0) score = 100.0;
    /* 保留 1 位小数（对应 Python round(x, 1)） */
    score = (double)((long)(score * 10.0 + 0.5)) / 10.0;
    return score;
}

const char *sa_risk_level(double score)
{
    if (score >= 80.0) return "critical";
    if (score >= 50.0) return "high";
    if (score >= 25.0) return "medium";
    if (score >= 10.0) return "low";
    return "info";
}

static void sa_upper(const char *in, char *out, size_t out_sz)
{
    size_t i = 0;
    for (; in[i] && i + 1 < out_sz; i++)
        out[i] = (char)toupper((unsigned char)in[i]);
    out[i] = '\0';
}

void sa_make_summary(char *buf, size_t bufsz, const char *audit_type,
                            const sa_list_t *list, double score)
{
    unsigned counts[5] = {0, 0, 0, 0, 0};
    static const char *names[5] = {"critical", "high", "medium",
                                   "low", "info"};
    for (size_t i = 0; i < list->count; i++) {
        int r = sa_sev_rank(list->items[i].severity);
        if (r >= 0 && r < 5) counts[r]++;
    }
    char level_up[16];
    sa_upper(sa_risk_level(score), level_up, sizeof(level_up));
    buf[0] = '\0';
    size_t n = snprintf(buf, bufsz,
                        "Security audit (%s): %s risk (score %.1f/100)",
                        audit_type, level_up, score);
    for (int i = 0; i < 5; i++) {
        if (counts[i] > 0 && n < bufsz) {
            n += snprintf(buf + n, bufsz - n, ", %u %s", counts[i], names[i]);
        }
    }
}
