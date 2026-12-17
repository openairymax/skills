// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file da_internal.h
 * @brief data_analysis 插件内部接口：解析域 / 统计域 / ABI 域共享类型与声明
 *
 * 自 plugin_data_analysis.c 拆出（0.1.21 G24），插件 ABI 不变。
 */

#ifndef DA_INTERNAL_H
#define DA_INTERNAL_H

#include <cjson/cJSON.h>

#include <stddef.h>

#define DA_MAX_FIELDS    64      /**< 最大字段数 */
#define DA_MAX_FIELDLEN  128     /**< 字段名最大长度 */
#define DA_MAX_RECORDS   65536   /**< 最大记录数 */
#define DA_MAX_OUTLIERS  10      /**< 异常值输出数量上限 */

/* ==================== 内部数据结构 ==================== */

/** 单列数据：字段名 + 按记录顺序收集的数值 */
typedef struct {
    char name[DA_MAX_FIELDLEN];
    double *values;          /* 数值数组（保持记录顺序） */
    size_t value_count;      /* 数值个数 */
    size_t value_cap;        /* 容量 */
    size_t present_count;    /* 该字段在记录中出现的次数 */
} da_column_t;

typedef struct {
    da_column_t cols[DA_MAX_FIELDS];
    size_t ncols;
    size_t nrows;            /* 有效记录数 */
} da_data_t;

/** 描述性统计计算结果（供洞察生成复用） */
typedef struct {
    double mean;
    double std_dev;
    double skew;             /* 仅 skew_valid=1 时有效 */
    int skew_valid;
} da_desc_result_t;

/** 趋势检测计算结果（供洞察生成复用） */
typedef struct {
    int active;
    char direction[16];
    double change_rate;
    double r_squared;
} da_trend_result_t;

/* ==================== 跨域声明 ==================== */

void da_data_free(da_data_t *d);
da_data_t *da_parse(const char *raw, const char *fmt);
size_t da_detect_numeric_fields(const da_data_t *data,
                                const char *targets[], size_t ntargets,
                                size_t out_idx[]);
void da_descriptive(const da_column_t *col, cJSON *out_field,
                    da_desc_result_t *res);
size_t da_outliers(const da_column_t *col, cJSON *out_field);
void da_trend(const da_column_t *col, cJSON *out_field,
              da_trend_result_t *res);

#endif
