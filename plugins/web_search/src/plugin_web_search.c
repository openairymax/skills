// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file plugin_web_search.c
 * @brief web_search 技能插件（C 实现，真实逻辑）
 *
 * 网络搜索（真实联网，语义对齐 ecosystem/skills/src/web_search.py）：
 * C 插件经 fork+exec curl 抓取 DuckDuckGo HTML 结果页（可配置端点
 * AIRY_PLUGIN_WS_ENDPOINT），解析 result__a/result__snippet 产出真实结果；
 * 网络不可用/无 curl/超时/反爬时**显式失败**（ok=false、
 * error=search_unavailable、results=[]），绝不生成搜索引擎链接冒充结果——
 * 伪造结果会被模型当作事实引用。管线实现：
 *   1. 结果处理：URL 规范化去重（lowercase、去尾部 /、去 https?://www.
 *      前缀、去 utm_*、ref、source 参数）
 *   2. 相关性排序：query 词在 title+snippet 的匹配率
 *      （0.6×relevance + 0.4×keyword_score），权威域加分，降序
 *   3. 截断到 max_results（默认 10，clamp 1..50）；query 长度>500 拒绝
 *   4. 输出 JSON：query / results[] / total_found / summary / mode / engine /
 *      ok / degraded / error
 *
 * 插件 ABI（遵循 agentrt/daemons/tool_d 插件域约定，见 plugin_service.h）：
 *   - plugin_get_metadata()  （必需）
 *   - plugin_init()          （必需）
 *   - plugin_destroy()       （必需）
 *   - plugin_start()         （可选：内置样例自检）
 *   - plugin_stop()          （可选）
 *   - plugin_execute()       （扩展入口：JSON 入参 → JSON 出参）
 *
 * @copyright (c) 2026 SPHARX. All Rights Reserved.
 */

#include "plugin_service.h"
#include "ws_internal.h"

#include <cjson/cJSON.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 插件 user_data：生命周期状态 */
typedef struct {
    char config_path[256];
    char loaded_at[32];
    unsigned long execute_count;
    int running;
} ws_user_data_t;

/* ==================== 元数据 ==================== */

static const plugin_metadata_t g_metadata = {
    .name = "web_search",
    .version = "1.0.0",
    .author = "SPHARX",
    .description =
        "Web search provider: live DuckDuckGo retrieval with explicit "
        "degradation (no fabricated result links), URL normalization, "
        "keyword-based relevance ranking",
    .type = PLUGIN_TYPE_TOOL_PROVIDER,
    .api_version = 1,
    .min_airy_version = 1,
};

/* ==================== 辅助函数 ==================== */

/** 生成带指定位数小数的 JSON 原始数字节点（保证输出位数精确） */
static cJSON *ws_raw_num(double v, int digits)
{
    char buf[64];
    snprintf(buf, sizeof(buf), "%.*f", digits, v);
    return cJSON_CreateRaw(buf);
}

/* ==================== 插件 ABI 实现 ==================== */

const plugin_metadata_t *plugin_get_metadata(void)
{
    return &g_metadata;
}

int plugin_init(const char *config_path, void **user_data)
{
    if (!user_data)
        return -1;

    ws_user_data_t *ud = (ws_user_data_t *)calloc(1, sizeof(ws_user_data_t));
    if (!ud)
        return -1;

    if (config_path)
        strncpy(ud->config_path, config_path, sizeof(ud->config_path) - 1);
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(ud->loaded_at, sizeof(ud->loaded_at), "%Y-%m-%d %H:%M:%S", &tmv);
    ud->running = 0;

    *user_data = ud;
    return 0;
}

int plugin_start(void *user_data)
{
    ws_user_data_t *ud = (ws_user_data_t *)user_data;
    if (!ud)
        return -1;

    /* 自检：URL 编码 + 去重 + 排序管线可用。夹具仅存活于进程内自检，
     * 绝不作为检索结果对外返回。 */
    char encoded[WS_MAX_QUERY * 3 + 1];
    if (ws_url_encode("rust async", encoded, sizeof(encoded)) != 0)
        return -1;
    if (strcmp(encoded, "rust%20async") != 0)
        return -1;

    ws_result_set_t set;
    memset(&set, 0, sizeof(set));
    ws_add_result(&set, "rust async", "https://example.com/a",
                  "rust async programming", "fixture", 0.5);
    ws_add_result(&set, "rust async", "https://example.com/b",
                  "unrelated content", "fixture", 0.5);
    ws_deduplicate(&set);
    ws_rank(&set, "rust async");
    if (set.count != 2 || set.items[0].relevance < set.items[1].relevance)
        return -1;

    ud->running = 1;
    return 0;
}

int plugin_stop(void *user_data)
{
    ws_user_data_t *ud = (ws_user_data_t *)user_data;
    if (!ud)
        return -1;
    ud->running = 0;
    return 0;
}

void plugin_destroy(void *user_data)
{
    free(user_data);
}

/**
 * @brief 技能执行入口（plugin.execute RPC 调用）
 *
 * 输入 JSON：{"query": "...", "max_results": 10, "engine": "auto",
 *             "time_range": "all", "region": "us"}
 * 输出 JSON：{"query": "...", "results": [{"title","url","snippet",
 *             "source","relevance"}], "total_found": N,
 *             "summary": "...", "engine": "..."}
 *
 * @param[in]  json_input  输入 JSON 字符串
 * @param[out] json_output 输出 JSON 字符串（cJSON malloc，由 tool_d
 *                         通过 AIRY_FREE 释放；POSIX 下即 free）
 * @return 0 成功，非 0 失败（输入为空/字段缺失返回 -1）
 */
int plugin_execute(const char *json_input, char **json_output)
{
    if (!json_input || !json_output)
        return -1;
    *json_output = NULL;

    cJSON *root = cJSON_Parse(json_input);
    if (!root)
        return -1;

    cJSON *q = cJSON_GetObjectItem(root, "query");
    if (!cJSON_IsString(q) || q->valuestring[0] == '\0') {
        cJSON_Delete(root);
        return -1;
    }
    if (strlen(q->valuestring) > WS_MAX_QUERY) {
        /* query 长度 >500 拒绝 */
        cJSON_Delete(root);
        return -1;
    }

    long max_results = 10;
    cJSON *mr = cJSON_GetObjectItem(root, "max_results");
    if (cJSON_IsNumber(mr))
        max_results = (long)mr->valuedouble;
    if (max_results < 1)
        max_results = 1;
    if (max_results > WS_MAX_RESULTS)
        max_results = WS_MAX_RESULTS;

    cJSON *eng = cJSON_GetObjectItem(root, "engine");
    const char *engine = cJSON_IsString(eng) ? eng->valuestring : "auto";
    cJSON *tr = cJSON_GetObjectItem(root, "time_range");
    const char *time_range = cJSON_IsString(tr) ? tr->valuestring : "all";

    /* URL 编码 query */
    char encoded[WS_MAX_QUERY * 3 + 1];
    if (ws_url_encode(q->valuestring, encoded, sizeof(encoded)) != 0) {
        cJSON_Delete(root);
        return -1;
    }

    /* 真实联网：抓取 DuckDuckGo HTML 结果页（可配置端点，默认 DDG）。
     * 抓取/解析失败（无网络、无 curl、超时、反爬）→ 显式失败（见下）。 */
    ws_result_set_t set;
    memset(&set, 0, sizeof(set));
    int online = 0;
    const char *endpoint = getenv("AIRY_PLUGIN_WS_ENDPOINT");
    char ddg_url[WS_URL_LEN + 64];
    snprintf(ddg_url, sizeof(ddg_url), "%s",
             (endpoint && endpoint[0]) ? endpoint
                                       : "https://html.duckduckgo.com/html/");
    char full_url[WS_URL_LEN + 64];
    if (strchr(ddg_url, '?') != NULL)
        snprintf(full_url, sizeof(full_url), "%s&q=%s", ddg_url, encoded);
    else
        snprintf(full_url, sizeof(full_url), "%s?q=%s", ddg_url, encoded);

    char *html_buf = (char *)malloc(WS_HTTP_MAX_BYTES + 1);
    if (html_buf) {
        if (ws_http_get(full_url, html_buf, WS_HTTP_MAX_BYTES + 1) == 0 &&
            ws_parse_ddg_html(html_buf, q->valuestring, &set,
                              (size_t)max_results) == 0) {
            online = 1;
        }
        free(html_buf);
    }

    /* 检索不可用：显式失败，不生成链接冒充结果。返回合法 JSON + ok=false，
     * 让上层能把「检索没做成」与「检索到零条」区分开。 */
    if (!online) {
        cJSON *fail = cJSON_CreateObject();
        if (!fail) {
            cJSON_Delete(root);
            return -1;
        }
        cJSON_AddStringToObject(fail, "query", q->valuestring);
        cJSON_AddArrayToObject(fail, "results");
        cJSON_AddNumberToObject(fail, "total_found", 0);
        cJSON_AddStringToObject(fail, "summary",
                                "Search unavailable: no reachable search backend. "
                                "No results were retrieved; do not infer an answer.");
        cJSON_AddStringToObject(fail, "mode", "unavailable");
        cJSON_AddStringToObject(fail, "engine", engine);
        cJSON_AddBoolToObject(fail, "ok", 0);
        cJSON_AddBoolToObject(fail, "degraded", 1);
        cJSON_AddStringToObject(fail, "error", "search_unavailable");
        cJSON_Delete(root);

        char *serialized = cJSON_PrintUnformatted(fail);
        cJSON_Delete(fail);
        if (!serialized)
            return -1;
        *json_output = serialized;
        return 0;
    }

    /* 去重 → 排序 → 截断 */
    ws_deduplicate(&set);
    ws_rank(&set, q->valuestring);
    if (set.count > (size_t)max_results)
        set.count = (size_t)max_results;

    /* 输出 JSON */
    cJSON *out = cJSON_CreateObject();
    if (!out) {
        cJSON_Delete(root);
        return -1;
    }
    cJSON_AddStringToObject(out, "query", q->valuestring);

    cJSON *results = cJSON_AddArrayToObject(out, "results");
    for (size_t i = 0; i < set.count; i++) {
        cJSON *item = cJSON_CreateObject();
        cJSON_AddStringToObject(item, "title", set.items[i].title);
        cJSON_AddStringToObject(item, "url", set.items[i].url);
        cJSON_AddStringToObject(item, "snippet", set.items[i].snippet);
        cJSON_AddStringToObject(item, "source", set.items[i].source);
        cJSON_AddItemToObject(item, "relevance",
                              ws_raw_num(set.items[i].relevance, 3));
        cJSON_AddItemToArray(results, item);
    }

    cJSON_AddNumberToObject(out, "total_found", (double)set.count);
    char summary[256];
    snprintf(summary, sizeof(summary), "Found %zu results for '%s' (online)",
             set.count, q->valuestring);
    cJSON_AddStringToObject(out, "summary", summary);
    cJSON_AddStringToObject(out, "mode", "online");
    cJSON_AddStringToObject(out, "engine", engine);
    cJSON_AddBoolToObject(out, "ok", 1);
    cJSON_AddBoolToObject(out, "degraded", 0);
    (void)time_range;

    char *serialized = cJSON_PrintUnformatted(out);
    cJSON_Delete(out);
    cJSON_Delete(root);
    if (!serialized)
        return -1;

    *json_output = serialized;
    return 0;
}
