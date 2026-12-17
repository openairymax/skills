// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file ws_pipeline.c
 * @brief web_search 结果管线域：结果收集、URL 去重、关键词评分与排序
 *
 * 自 plugin_web_search.c 拆出（0.1.21 G24），共享声明见 ws_internal.h。
 */

#include "ws_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static const ws_authority_t k_authorities[] = {
    {"github.com", 1.2},
    {"docs.rs", 1.3},
    {"python.org", 1.3},
    {"rust-lang.org", 1.3},
    {"arxiv.org", 1.2},
    {"stackoverflow.com", 1.1},
    {"wikipedia.org", 1.1},
    {"mozilla.org", 1.2},
};

/** 追加一条搜索结果（上限 WS_MAX_RESULTS） */
void ws_add_result(ws_result_set_t *set, const char *query,
                   const char *url, const char *snippet,
                   const char *source, double relevance)
{
    if (set->count >= WS_MAX_RESULTS)
        return;
    ws_result_t *r = &set->items[set->count];
    snprintf(r->title, sizeof(r->title), "Search: %s", query);
    snprintf(r->url, sizeof(r->url), "%s", url);
    snprintf(r->snippet, sizeof(r->snippet), "%s", snippet);
    snprintf(r->source, sizeof(r->source), "%s", source);
    r->relevance = relevance;
    set->count++;
}

/** 基于 URL 规范化去重（保序） */
void ws_deduplicate(ws_result_set_t *set)
{
    for (size_t i = 0; i < set->count; i++) {
        char norm[WS_URL_LEN * 2];
        ws_normalize_url(set->items[i].url, norm, sizeof(norm));
        for (size_t j = i + 1; j < set->count; j++) {
            char norm2[WS_URL_LEN * 2];
            ws_normalize_url(set->items[j].url, norm2, sizeof(norm2));
            if (strcmp(norm, norm2) == 0) {
                memmove(&set->items[j], &set->items[j + 1],
                        (set->count - j - 1) * sizeof(ws_result_t));
                set->count--;
                j--;
            }
        }
    }
}

/** 关键词匹配率：query 词在 title+snippet（lowercase）中的子串匹配比例 */
static double ws_keyword_score(const char *title, const char *snippet,
                               const char *query)
{
    char qbuf[WS_MAX_QUERY + 1];
    size_t ql = strlen(query);
    if (ql > WS_MAX_QUERY)
        ql = WS_MAX_QUERY;
    memcpy(qbuf, query, ql);
    qbuf[ql] = '\0';
    for (size_t i = 0; i < ql; i++)
        qbuf[i] = (char)tolower((unsigned char)qbuf[i]);

    /* 拼接 title + snippet（lowercase） */
    char text[WS_TITLE_LEN + WS_SNIPPET_LEN + 2];
    size_t tl = 0;
    for (const char *p = title; *p && tl + 1 < sizeof(text); p++)
        text[tl++] = (char)tolower((unsigned char)*p);
    text[tl++] = ' ';
    for (const char *p = snippet; *p && tl + 1 < sizeof(text); p++)
        text[tl++] = (char)tolower((unsigned char)*p);
    text[tl] = '\0';

    size_t nterms = 0, matched = 0;
    const char *p = qbuf;
    while (*p && nterms < WS_MAX_TERMS) {
        while (*p && isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && !isspace((unsigned char)*p))
            p++;
        size_t len = (size_t)(p - start);
        if (len > 0) {
            nterms++;
            char term[WS_MAX_QUERY + 1];
            if (len > WS_MAX_QUERY)
                len = WS_MAX_QUERY;
            memcpy(term, start, len);
            term[len] = '\0';
            if (strstr(text, term))
                matched++;
        }
    }
    if (nterms == 0)
        return 0.0;
    return (double)matched / (double)nterms;
}

/** 相关性排序：0.6×relevance + 0.4×keyword_score，权威域加分，降序 */
void ws_rank(ws_result_set_t *set, const char *query)
{
    for (size_t i = 0; i < set->count; i++) {
        ws_result_t *r = &set->items[i];
        double kw = ws_keyword_score(r->title, r->snippet, query);
        double score = r->relevance * 0.6 + kw * 0.4;

        char url_lower[WS_URL_LEN];
        size_t u = 0;
        for (const char *p = r->url; *p && u + 1 < sizeof(url_lower); p++)
            url_lower[u++] = (char)tolower((unsigned char)*p);
        url_lower[u] = '\0';
        for (size_t a = 0;
             a < sizeof(k_authorities) / sizeof(k_authorities[0]); a++) {
            if (strstr(url_lower, k_authorities[a].domain)) {
                score *= k_authorities[a].boost;
                break;
            }
        }
        r->relevance = score;
    }

    /* 插入排序：按 relevance 降序 */
    for (size_t i = 1; i < set->count; i++) {
        ws_result_t key = set->items[i];
        size_t j = i;
        while (j > 0 && set->items[j - 1].relevance < key.relevance) {
            set->items[j] = set->items[j - 1];
            j--;
        }
        set->items[j] = key;
    }
}
