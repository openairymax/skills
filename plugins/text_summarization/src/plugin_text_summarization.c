// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file plugin_text_summarization.c
 * @brief text_summarization 技能插件（C 实现，真实逻辑）
 *
 * 提取式文本摘要：
 *   1. 词频（TF）统计与关键词提取（top keywords）
 *   2. 按标点切分句子，基于 TF + 位置奖励（首句/末句）评分
 *   3. 在摘要预算内贪心选取关键句，输出保持原文顺序
 *   4. 输出 JSON：summary / key_points / top_keywords / 统计指标
 *
 * 插件 ABI（遵循 agentrt/daemons/tool_d 插件域约定，见 plugin_service.h）：
 *   - plugin_get_metadata()  （必需）
 *   - plugin_init()          （必需）
 *   - plugin_destroy()       （必需）
 *   - plugin_start()         （可选：内置样例自检）
 *   - plugin_stop()          （可选）
 *   - plugin_execute()       （扩展入口：JSON 入参 → JSON 出参，tool_d 的
 *                            plugin.execute RPC 通过 dlsym 调用）
 *
 * @copyright (c) 2026 SPHARX. All Rights Reserved.
 */

#include "plugin_service.h"

#include <cjson/cJSON.h>

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ts_internal.h"

/* 插件 user_data：生命周期状态（plugin.init/start/stop/execute 之间共享） */
typedef struct {
    char config_path[256];
    char loaded_at[32];
    unsigned long execute_count;
    int running;
} ts_user_data_t;

/* ==================== 元数据 ==================== */

static const plugin_metadata_t g_metadata = {
    .name = "text_summarization",
    .version = "1.0.0",
    .author = "SPHARX",
    .description =
        "Extractive text summarization: TF-based keyword extraction, "
        "key sentence scoring and compression ratio statistics",
    .type = PLUGIN_TYPE_TOOL_PROVIDER,
    .api_version = 1,
    .min_airy_version = 1,
};

/* ==================== 核心摘要逻辑 ==================== */

static int ts_run(const char *text, long max_length, ts_result_t *out)
{
    size_t text_len = strlen(text);
    if (text_len == 0) return -1;

    out->total_chars = (unsigned long)text_len;

    /* 文本副本（尾部补 3 字节 NUL，保证 ts_punct3 越界安全） */
    char *work = (char *)calloc(text_len + 4, 1);
    if (!work) return -1;
    memcpy(work, text, text_len);

    /* 1) 词频统计 */
    ts_word_table_t table;
    memset(&table, 0, sizeof(table));
    ts_count_words(work, &table);
    out->word_count = table.total_tokens;
    out->distinct_words = (unsigned long)table.count;

    /* 2) 句子切分（. ! ? \n 以及 CJK 。！？ 为句子边界） */
    ts_sentence_t sentences[TS_MAX_SENTENCES];
    size_t ns = 0;
    {
        char *p = work;
        char *start = work;
        while (*p) {
            int is_end = 0;
            size_t end_len = 1; /* 边界字符宽度（ASCII 1 字节；CJK 标点 3 字节） */
            if (*p == '.' || *p == '!' || *p == '?' || *p == '\n') {
                is_end = 1;
            } else if ((unsigned char)*p >= 0x80) {
                unsigned char c0 = (unsigned char)*p;
                if ((c0 == 0xE3 && (unsigned char)p[1] == 0x80 &&
                     (unsigned char)p[2] == 0x82) || /* 。 */
                    (c0 == 0xEF && (unsigned char)p[1] == 0xBC &&
                     ((unsigned char)p[2] == 0x81 ||
                      (unsigned char)p[2] == 0x9F))) { /* ！ ？ */
                    is_end = 1;
                    end_len = 3;
                }
            }
            if (is_end) {
                if (ns < TS_MAX_SENTENCES) {
                    sentences[ns].start = start;
                    sentences[ns].len = (size_t)(p - start) + end_len;
                    sentences[ns].score = 0;
                    ns++;
                }
                p += end_len;
                while (*p == ' ' || *p == '\t' || *p == '\n') p++;
                start = p;
            } else {
                p++;
            }
        }
        if (start < work + text_len && ns < TS_MAX_SENTENCES) {
            sentences[ns].start = start;
            sentences[ns].len = (size_t)(work + text_len - start);
            sentences[ns].score = 0;
            ns++;
        }
    }
    out->sentence_count = (unsigned long)ns;

    /* 3) 句子评分：TF 加权 + 位置奖励 */
    if (ns > 0) {
        unsigned long max_freq = 0;
        for (size_t i = 0; i < table.count; i++) {
            if (table.entries[i].freq > max_freq)
                max_freq = table.entries[i].freq;
        }
        for (size_t i = 0; i < ns; i++) {
            unsigned long score =
                ts_sentence_score(sentences[i].start, sentences[i].len, &table);
            if (i == 0)
                score += max_freq;             /* 首句奖励 */
            else if (i == ns - 1)
                score += max_freq / 2;         /* 末句奖励 */
            sentences[i].score = score;
        }
    }

    /* 4) 选择关键句：按分数降序贪心选取（预算内），输出保持原文顺序 */
    size_t order[TS_MAX_SENTENCES];
    size_t chosen[TS_MAX_SENTENCES];
    size_t nchosen = 0;
    if (ns > 0) {
        for (size_t i = 0; i < ns; i++)
            order[i] = i;
        for (size_t i = 1; i < ns; i++) {
            size_t key = order[i];
            size_t j = i;
            while (j > 0 && sentences[order[j - 1]].score < sentences[key].score) {
                order[j] = order[j - 1];
                j--;
            }
            order[j] = key;
        }
        long budget = max_length;
        for (size_t i = 0; i < ns && budget > 0; i++) {
            size_t idx = order[i];
            if ((long)sentences[idx].len <= budget || nchosen == 0) {
                chosen[nchosen++] = idx;
                budget -= (long)sentences[idx].len;
            }
        }
        /* 按原文顺序重排 */
        for (size_t i = 1; i < nchosen; i++) {
            size_t key = chosen[i];
            size_t j = i;
            while (j > 0 && sentences[chosen[j - 1]].start > sentences[key].start) {
                chosen[j] = chosen[j - 1];
                j--;
            }
            chosen[j] = key;
        }
    }

    /* 5) 拼装摘要与关键句列表 */
    size_t sum_len = 0;
    char *dst = out->summary;
    for (size_t i = 0; i < nchosen; i++) {
        size_t idx = chosen[i];
        size_t take = sentences[idx].len;
        if (take >= TS_SUMMARY_CAP - sum_len - 1)
            take = TS_SUMMARY_CAP - sum_len - 1;
        if (take == 0) break;
        memcpy(dst + sum_len, sentences[idx].start, take);
        sum_len += take;
        dst[sum_len++] = ' ';

        /* key_points：修剪首尾空白后截取 */
        const char *s = sentences[idx].start;
        size_t kl = sentences[idx].len;
        while (kl > 0 && (*s == ' ' || *s == '\t' || *s == '\n')) {
            s++;
            kl--;
        }
        while (kl > 0 && (s[kl - 1] == ' ' || s[kl - 1] == '\t' ||
                          s[kl - 1] == '\n'))
            kl--;
        if (kl > 0 && out->key_point_count < TS_MAX_POINTS) {
            size_t cplen = kl < 255 ? kl : 255;
            memcpy(out->key_points[out->key_point_count], s, cplen);
            out->key_points[out->key_point_count][cplen] = '\0';
            out->key_point_count++;
        }
    }
    if (sum_len > 0 && dst[sum_len - 1] == ' ')
        sum_len--;
    if (sum_len == 0) {
        /* 兜底：无法切分时直接截取原文前缀 */
        size_t take = text_len < (size_t)max_length ? text_len
                                                    : (size_t)max_length;
        take = take < TS_SUMMARY_CAP - 1 ? take : TS_SUMMARY_CAP - 1;
        memcpy(dst, text, take);
        sum_len = take;
    }
    dst[sum_len] = '\0';

    size_t summary_len = strlen(dst);
    if (out->total_chars > 0) {
        out->compression_ratio =
            (1.0 - (double)summary_len / (double)out->total_chars) * 100.0;
        if (out->compression_ratio < 0.0) out->compression_ratio = 0.0;
    }

    /* 6) 关键词 */
    ts_top_keywords(&table, out);

    free(work);
    return 0;
}

/* ==================== 插件 ABI 实现 ==================== */

const plugin_metadata_t *plugin_get_metadata(void)
{
    return &g_metadata;
}

int plugin_init(const char *config_path, void **user_data)
{
    if (!user_data) return -1;

    ts_user_data_t *ud = (ts_user_data_t *)calloc(1, sizeof(ts_user_data_t));
    if (!ud) return -1;

    if (config_path) {
        strncpy(ud->config_path, config_path, sizeof(ud->config_path) - 1);
    }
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
    ts_user_data_t *ud = (ts_user_data_t *)user_data;
    if (!ud) return -1;

    /* 自检：对内置样例执行一次真实摘要，验证核心逻辑可用 */
    static const char sample[] =
        "AgentRT is a runtime for building intelligent agents. "
        "It provides memory, scheduling and skill subsystems. "
        "Plugins extend AgentRT with new capabilities. "
        "The plugin daemon discovers and loads skill plugins. "
        "Text summarization is one of the built-in skills.";

    ts_result_t res;
    memset(&res, 0, sizeof(res));
    if (ts_run(sample, 200, &res) != 0 || res.key_point_count == 0)
        return -1;

    ud->running = 1;
    return 0;
}

int plugin_stop(void *user_data)
{
    ts_user_data_t *ud = (ts_user_data_t *)user_data;
    if (!ud) return -1;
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
 * 输入 JSON：{"text": "...", "max_length": 500, "mode": "extractive"}
 * 输出 JSON：{"ok": true, "summary": "...", "key_points": [...],
 *            "top_keywords": [...], "total_characters": N, ...}
 *
 * @param[in]  json_input  输入 JSON 字符串
 * @param[out] json_output 输出 JSON 字符串（cJSON malloc，由 tool_d
 *                         通过 AIRY_FREE 释放；POSIX 下即 free）
 * @return 0 成功，非 0 失败
 */
int plugin_execute(const char *json_input, char **json_output)
{
    if (!json_input || !json_output) return -1;
    *json_output = NULL;

    cJSON *root = cJSON_Parse(json_input);
    if (!root) return -1;

    cJSON *text_item = cJSON_GetObjectItem(root, "text");
    if (!cJSON_IsString(text_item) || text_item->valuestring[0] == '\0') {
        cJSON_Delete(root);
        return -1;
    }

    cJSON *max_item = cJSON_GetObjectItem(root, "max_length");
    long max_length =
        cJSON_IsNumber(max_item) ? (long)max_item->valuedouble : 500L;
    if (max_length <= 0) max_length = 500;

    cJSON *mode_item = cJSON_GetObjectItem(root, "mode");
    const char *mode =
        cJSON_IsString(mode_item) ? mode_item->valuestring : "extractive";

    ts_result_t result;
    memset(&result, 0, sizeof(result));
    if (ts_run(text_item->valuestring, max_length, &result) != 0) {
        cJSON_Delete(root);
        return -1;
    }

    cJSON *out = cJSON_CreateObject();
    if (!out) {
        cJSON_Delete(root);
        return -1;
    }
    cJSON_AddBoolToObject(out, "ok", true);
    cJSON_AddStringToObject(out, "summary", result.summary);
    cJSON_AddStringToObject(out, "mode", mode);
    cJSON_AddNumberToObject(out, "total_characters",
                            (double)result.total_chars);
    cJSON_AddNumberToObject(out, "word_count", (double)result.word_count);
    cJSON_AddNumberToObject(out, "sentence_count",
                            (double)result.sentence_count);
    cJSON_AddNumberToObject(out, "distinct_words",
                            (double)result.distinct_words);
    cJSON_AddNumberToObject(out, "compression_ratio",
                            result.compression_ratio);

    cJSON *points = cJSON_AddArrayToObject(out, "key_points");
    for (size_t i = 0; i < result.key_point_count; i++) {
        cJSON_AddItemToArray(points, cJSON_CreateString(result.key_points[i]));
    }
    cJSON *kw = cJSON_AddArrayToObject(out, "top_keywords");
    for (size_t i = 0; i < result.keyword_count; i++) {
        cJSON_AddItemToArray(kw, cJSON_CreateString(result.top_keywords[i]));
    }

    char *serialized = cJSON_PrintUnformatted(out);
    cJSON_Delete(out);
    cJSON_Delete(root);
    if (!serialized) return -1;

    *json_output = serialized;
    return 0;
}
