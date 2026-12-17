// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file ws_internal.h
 * @brief web_search 插件内部接口：URL 域 / 管线域 / 抓取域共享类型与声明
 *
 * 自 plugin_web_search.c 拆出（0.1.21 G24），插件 ABI 不变。
 */

#ifndef WS_INTERNAL_H
#define WS_INTERNAL_H

#include <stddef.h>

#define WS_MAX_QUERY    500      /**< query 最大长度 */
#define WS_MAX_RESULTS  50       /**< 结果上限 */
#define WS_MAX_TERMS    256      /**< query 拆分词数上限 */
#define WS_TITLE_LEN    512      /**< 标题缓冲区 */
#define WS_URL_LEN      1600     /**< URL 缓冲区（容纳全量编码 query） */
#define WS_SNIPPET_LEN  1024     /**< 摘要缓冲区 */
#define WS_SOURCE_LEN   64       /**< 引擎名缓冲区 */

#define WS_HTTP_TIMEOUT_MS 8000  /**< 抓取超时 */
#define WS_HTTP_MAX_BYTES (1 << 20) /**< 响应上限 1MB */

/* ==================== 内部数据结构 ==================== */

typedef struct {
    char title[WS_TITLE_LEN];
    char url[WS_URL_LEN];
    char snippet[WS_SNIPPET_LEN];
    char source[WS_SOURCE_LEN];
    double relevance;        /* 初始基础分，排序后被最终分覆盖 */
} ws_result_t;

typedef struct {
    ws_result_t items[WS_MAX_RESULTS];
    size_t count;
} ws_result_set_t;

/* 权威域加分表（对齐 Python 实现） */
typedef struct {
    const char *domain;
    double boost;
} ws_authority_t;

/* ==================== 跨域声明 ==================== */

int ws_url_encode(const char *src, char *dst, size_t cap);
int ws_url_decode(const char *src, char *dst, size_t cap);
void ws_normalize_url(const char *url, char *out, size_t cap);

void ws_add_result(ws_result_set_t *set, const char *query,
                   const char *url, const char *snippet,
                   const char *source, double relevance);
void ws_deduplicate(ws_result_set_t *set);
void ws_rank(ws_result_set_t *set, const char *query);

int ws_http_get(const char *url, char *out, size_t cap);
int ws_parse_ddg_html(const char *html, const char *query,
                      ws_result_set_t *set, size_t max_results);

#endif
