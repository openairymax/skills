// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file plugin_data_analysis.c
 * @brief data_analysis 技能插件（C 实现，真实逻辑）
 *
 * 对结构化/半结构化数据执行统计分析，移植自
 * ecosystem/skills/src/data_analysis.py：
 *   1. 数据解析：JSON 数组（对象列表）/ 单个 JSON 对象 / CSV 文本，
 *      format 参数支持 json/csv/auto（auto 自动检测）
 *   2. 数值字段检测：某字段超过 50% 记录值为数值 → 数值字段，
 *      target_fields 非空时过滤
 *   3. 描述性统计：count/mean/median/std_dev/min/max/p25/p75/p95/p99/
 *      iqr/skewness（百分位线性插值，总体标准差，偏度三阶中心矩）
 *   4. 异常检测：IQR 法与 Z-score 法（|z|>3），各返回 count + 前 10 个值
 *   5. 趋势检测：简单线性回归 slope/intercept/R²，方向 flat/upward/
 *      downward，change_rate_percent = slope/mean*100
 *   6. 洞察生成：样本量评估、异常值提示、显著趋势、偏态分布提示
 *   7. 输出 JSON：summary / record_count / fields_analyzed /
 *      descriptive_stats / outliers / trends / insights
 *
 * 按职责拆分为三件（0.1.21 G24）：本文件保留插件 ABI 与执行编排，
 * JSON/CSV 解析与列收集在 da_parse.c，描述统计、异常与趋势在
 * da_stats.c，共享类型与声明在 da_internal.h。
 *
 * 插件 ABI（遵循 agentrt/daemons/plugin_d 约定，见 plugin_service.h）：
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
#include "da_internal.h"

#include <cjson/cJSON.h>

#include <math.h>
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
} da_user_data_t;

/* ==================== 元数据 ==================== */

static const plugin_metadata_t g_metadata = {
    .name = "data_analysis",
    .version = "1.0.0",
    .author = "SPHARX",
    .description =
        "Statistical analysis for structured data: descriptive statistics, "
        "IQR/Z-score outlier detection and linear trend regression",
    .type = PLUGIN_TYPE_TOOL_PROVIDER,
    .api_version = 1,
    .min_airy_version = 1,
};

/* ==================== 插件 ABI 实现 ==================== */

const plugin_metadata_t *plugin_get_metadata(void)
{
    return &g_metadata;
}

int plugin_init(const char *config_path, void **user_data)
{
    if (!user_data)
        return -1;

    da_user_data_t *ud = (da_user_data_t *)calloc(1, sizeof(da_user_data_t));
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
    da_user_data_t *ud = (da_user_data_t *)user_data;
    if (!ud)
        return -1;

    /* 自检：对内置样例执行一次真实分析，验证核心逻辑可用 */
    static const char sample[] =
        "field,value\nA,1\nB,2\nC,3\nD,10\nE,5\n";
    da_data_t *data = da_parse(sample, "csv");
    if (!data)
        return -1;
    size_t idx[DA_MAX_FIELDS];
    size_t nnum = da_detect_numeric_fields(data, NULL, 0, idx);
    int ok = (nnum == 1);
    da_data_free(data);
    if (!ok)
        return -1;

    ud->running = 1;
    return 0;
}

int plugin_stop(void *user_data)
{
    da_user_data_t *ud = (da_user_data_t *)user_data;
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
 * 输入 JSON：{"data": "...", "format": "auto", "analysis_type": "all",
 *             "target_fields": []}
 * 输出 JSON：{"summary": "...", "record_count": N,
 *             "fields_analyzed": [...], "descriptive_stats": {...},
 *             "outliers": {...}, "trends": {...}, "insights": [...]}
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

    cJSON *data_item = cJSON_GetObjectItem(root, "data");
    if (!cJSON_IsString(data_item) || data_item->valuestring[0] == '\0') {
        cJSON_Delete(root);
        return -1;
    }

    cJSON *fmt_item = cJSON_GetObjectItem(root, "format");
    const char *fmt = cJSON_IsString(fmt_item) ? fmt_item->valuestring : "auto";
    cJSON *atype_item = cJSON_GetObjectItem(root, "analysis_type");
    const char *atype =
        cJSON_IsString(atype_item) ? atype_item->valuestring : "all";

    /* target_fields：过滤数值字段 */
    const char *targets[DA_MAX_FIELDS];
    size_t ntargets = 0;
    cJSON *tf_item = cJSON_GetObjectItem(root, "target_fields");
    if (cJSON_IsArray(tf_item)) {
        cJSON *it = NULL;
        cJSON_ArrayForEach(it, tf_item) {
            if (cJSON_IsString(it) && ntargets < DA_MAX_FIELDS)
                targets[ntargets++] = it->valuestring;
        }
    }

    da_data_t *data = da_parse(data_item->valuestring, fmt);
    if (!data) {
        /* 数据存在但解析失败：对齐 Python 返回 record_count=0 的结果 */
        cJSON *out = cJSON_CreateObject();
        cJSON_AddStringToObject(out, "summary", "No valid data found for analysis");
        cJSON_AddNumberToObject(out, "record_count", 0);
        cJSON_AddArrayToObject(out, "fields_analyzed");
        cJSON_AddObjectToObject(out, "descriptive_stats");
        cJSON_AddObjectToObject(out, "outliers");
        cJSON_AddObjectToObject(out, "trends");
        cJSON *ins = cJSON_AddArrayToObject(out, "insights");
        cJSON_AddItemToArray(ins,
                             cJSON_CreateString("Input data could not be parsed"));
        char *serialized = cJSON_PrintUnformatted(out);
        cJSON_Delete(out);
        cJSON_Delete(root);
        if (!serialized)
            return -1;
        *json_output = serialized;
        return 0;
    }

    /* 检测数值字段 */
    size_t num_idx[DA_MAX_FIELDS];
    size_t nnum = da_detect_numeric_fields(data, targets, ntargets, num_idx);

    int do_desc = strcmp(atype, "descriptive") == 0 || strcmp(atype, "all") == 0;
    int do_outl = strcmp(atype, "outliers") == 0 || strcmp(atype, "all") == 0;
    int do_trend = strcmp(atype, "trend") == 0 || strcmp(atype, "all") == 0;

    cJSON *out = cJSON_CreateObject();
    if (!out) {
        da_data_free(data);
        cJSON_Delete(root);
        return -1;
    }

    cJSON *fields_arr = cJSON_AddArrayToObject(out, "fields_analyzed");
    cJSON *desc_obj = cJSON_AddObjectToObject(out, "descriptive_stats");
    cJSON *outl_obj = cJSON_AddObjectToObject(out, "outliers");
    cJSON *trend_obj = cJSON_AddObjectToObject(out, "trends");

    /* 洞察收集 */
    double skew_of[DA_MAX_FIELDS];
    int skew_ok[DA_MAX_FIELDS];
    size_t outlier_cnt[DA_MAX_FIELDS];
    da_trend_result_t trend_info[DA_MAX_FIELDS];

    for (size_t i = 0; i < nnum; i++) {
        da_column_t *col = &data->cols[num_idx[i]];
        skew_ok[i] = 0;
        outlier_cnt[i] = 0;
        memset(&trend_info[i], 0, sizeof(trend_info[i]));

        cJSON_AddItemToArray(fields_arr,
                             cJSON_CreateString(col->name));

        if (do_desc) {
            da_desc_result_t dr;
            memset(&dr, 0, sizeof(dr));
            cJSON *f = cJSON_CreateObject();
            da_descriptive(col, f, &dr);
            cJSON_AddItemToObject(desc_obj, col->name, f);
            skew_of[i] = dr.skew;
            skew_ok[i] = dr.skew_valid;
        }
        if (do_outl) {
            cJSON *f = cJSON_CreateObject();
            outlier_cnt[i] = da_outliers(col, f);
            cJSON_AddItemToObject(outl_obj, col->name, f);
        }
        if (do_trend) {
            cJSON *f = cJSON_CreateObject();
            da_trend(col, f, &trend_info[i]);
            cJSON_AddItemToObject(trend_obj, col->name, f);
        }
    }

    /* 洞察生成 */
    cJSON *insights = cJSON_AddArrayToObject(out, "insights");
    char buf[512];

    if (data->nrows < 30) {
        snprintf(buf, sizeof(buf),
                 "[Low confidence] Sample size (%zu) is small; "
                 "statistical conclusions may be unreliable",
                 data->nrows);
        cJSON_AddItemToArray(insights, cJSON_CreateString(buf));
    }

    size_t total_outliers = 0;
    for (size_t i = 0; i < nnum; i++)
        total_outliers += outlier_cnt[i];
    if (total_outliers > 0) {
        char flist[512] = "";
        size_t fpos = 0;
        int first_f = 1;
        for (size_t i = 0; i < nnum; i++) {
            if (outlier_cnt[i] > 0) {
                const char *fn = data->cols[num_idx[i]].name;
                size_t need = strlen(fn) + (first_f ? 0 : 2);
                if (fpos + need + 1 < sizeof(flist)) {
                    if (!first_f) {
                        flist[fpos++] = ',';
                        flist[fpos++] = ' ';
                    }
                    size_t fl = strlen(fn);
                    memcpy(flist + fpos, fn, fl);
                    fpos += fl;
                    first_f = 0;
                }
            }
        }
        flist[fpos] = '\0';
        snprintf(buf, sizeof(buf),
                 "Found %zu outlier(s) in field(s): %s",
                 total_outliers, flist);
        cJSON_AddItemToArray(insights, cJSON_CreateString(buf));
    }

    for (size_t i = 0; i < nnum; i++) {
        const da_trend_result_t *t = &trend_info[i];
        if (t->active && strcmp(t->direction, "flat") != 0 &&
            t->r_squared > 0.5) {
            snprintf(buf, sizeof(buf),
                     "%s shows a %s trend (%+.1f%% per period, R²=%.2f)",
                     data->cols[num_idx[i]].name, t->direction,
                     t->change_rate, t->r_squared);
            cJSON_AddItemToArray(insights, cJSON_CreateString(buf));
        }
    }

    for (size_t i = 0; i < nnum; i++) {
        if (skew_ok[i] && fabs(skew_of[i]) > 1.0) {
            const char *dir = skew_of[i] > 0.0 ? "right" : "left";
            snprintf(buf, sizeof(buf),
                     "%s has a %s-skewed distribution (skewness=%.2f)",
                     data->cols[num_idx[i]].name, dir, skew_of[i]);
            cJSON_AddItemToArray(insights, cJSON_CreateString(buf));
        }
    }

    if (cJSON_GetArraySize(insights) == 0) {
        cJSON_AddItemToArray(
            insights,
            cJSON_CreateString(
                "Data appears well-distributed with no significant anomalies"));
    }

    /* 摘要 */
    cJSON *first_ins = cJSON_GetArrayItem(insights, 0);
    const char *first_text =
        cJSON_IsString(first_ins) ? first_ins->valuestring : "";
    snprintf(buf, sizeof(buf),
             "Analyzed %zu records across %zu numeric field(s). "
             "Key insight: %s",
             data->nrows, nnum, first_text);
    cJSON_AddStringToObject(out, "summary", buf);
    cJSON_AddNumberToObject(out, "record_count", (double)data->nrows);

    char *serialized = cJSON_PrintUnformatted(out);
    cJSON_Delete(out);
    da_data_free(data);
    cJSON_Delete(root);
    if (!serialized)
        return -1;

    *json_output = serialized;
    return 0;
}
