// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file da_stats.c
 * @brief data_analysis 统计域：数值字段检测、描述统计、异常与趋势检测
 *
 * 自 plugin_data_analysis.c 拆出（0.1.21 G24），共享声明见 da_internal.h。
 */

#include "da_internal.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int da_cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

/** 复制并排序（描述统计/异常检测需要排序，趋势检测保持原顺序） */
static double *da_sorted(const double *v, size_t n)
{
    double *c = (double *)malloc(n * sizeof(double));
    if (!c)
        return NULL;
    memcpy(c, v, n * sizeof(double));
    qsort(c, n, sizeof(double), da_cmp_double);
    return c;
}

/** 生成带指定位数小数的 JSON 原始数字节点（保证输出位数精确） */
static cJSON *da_raw_num(double v, int digits)
{
    char buf[64];
    snprintf(buf, sizeof(buf), "%.*f", digits, v);
    return cJSON_CreateRaw(buf);
}

/** 生成数值节点：整数值输出无小数（对齐 Python 原值语义），否则 4 位小数 */
static cJSON *da_raw_value(double v)
{
    char buf[64];
    if (fabs(v) < 1e15 && v == (double)(long long)v)
        snprintf(buf, sizeof(buf), "%.0f", v);
    else
        snprintf(buf, sizeof(buf), "%.4f", v);
    return cJSON_CreateRaw(buf);
}

/* ==================== 数值字段检测 ==================== */

size_t da_detect_numeric_fields(const da_data_t *data, const char *targets[],
                                size_t ntargets, size_t out_idx[])
{
    size_t n = 0;
    for (size_t c = 0; c < data->ncols; c++) {
        const da_column_t *col = &data->cols[c];
        if (col->present_count == 0)
            continue;
        /* 超过 50% 记录值为数值 → 数值字段 */
        if (!(col->value_count > col->present_count * 0.5))
            continue;
        if (ntargets > 0) {
            int hit = 0;
            for (size_t t = 0; t < ntargets; t++) {
                if (strcmp(col->name, targets[t]) == 0) {
                    hit = 1;
                    break;
                }
            }
            if (!hit)
                continue;
        }
        out_idx[n++] = c;
    }
    return n;
}

/* ==================== 描述性统计 ==================== */

/** 线性插值百分位：k=(n-1)*pct/100，结果 = sorted[f] + (k-f)*(sorted[c]-sorted[f]) */
static double da_percentile(const double *sorted, size_t n, double pct)
{
    if (n == 0)
        return 0.0;
    double k = (double)(n - 1) * pct / 100.0;
    size_t f = (size_t)k;
    size_t c = f + 1;
    if (c >= n)
        return sorted[n - 1];
    return sorted[f] + (k - (double)f) * (sorted[c] - sorted[f]);
}

/** 偏度 = Σ(v-mean)³/n / std³（n<3 或 std==0 时为 0） */
static double da_skewness(const double *v, size_t n, double mean, double std)
{
    if (n < 3 || std == 0.0)
        return 0.0;
    double m3 = 0.0;
    for (size_t i = 0; i < n; i++) {
        double d = v[i] - mean;
        m3 += d * d * d;
    }
    m3 /= (double)n;
    return m3 / (std * std * std);
}

void da_descriptive(const da_column_t *col, cJSON *out_field,
                    da_desc_result_t *res)
{
    size_t n = col->value_count;
    if (n == 0)
        return;
    double *s = da_sorted(col->values, n);
    if (!s)
        return;

    double sum = 0.0;
    for (size_t i = 0; i < n; i++)
        sum += s[i];
    double mean = sum / (double)n;

    double var = 0.0;
    for (size_t i = 0; i < n; i++) {
        double d = s[i] - mean;
        var += d * d;
    }
    var /= (double)n;
    double std = sqrt(var);

    double p25 = da_percentile(s, n, 25);
    double p75 = da_percentile(s, n, 75);
    double median = da_percentile(s, n, 50);
    double p95 = da_percentile(s, n, 95);
    double p99 = da_percentile(s, n, 99);

    double skew = 0.0;
    int skew_valid = 0;
    if (n >= 3 && std > 0.0) {
        skew = da_skewness(s, n, mean, std);
        skew_valid = 1;
    }

    cJSON_AddNumberToObject(out_field, "count", (double)n);
    cJSON_AddItemToObject(out_field, "mean", da_raw_num(mean, 4));
    cJSON_AddItemToObject(out_field, "median", da_raw_num(median, 4));
    cJSON_AddItemToObject(out_field, "std_dev", da_raw_num(std, 4));
    cJSON_AddItemToObject(out_field, "min", da_raw_value(s[0]));
    cJSON_AddItemToObject(out_field, "max", da_raw_value(s[n - 1]));
    cJSON_AddItemToObject(out_field, "p25", da_raw_num(p25, 4));
    cJSON_AddItemToObject(out_field, "p75", da_raw_num(p75, 4));
    cJSON_AddItemToObject(out_field, "p95", da_raw_num(p95, 4));
    cJSON_AddItemToObject(out_field, "p99", da_raw_num(p99, 4));
    cJSON_AddItemToObject(out_field, "iqr", da_raw_num(p75 - p25, 4));
    cJSON_AddItemToObject(out_field, "skewness",
                          skew_valid ? da_raw_num(skew, 4) : cJSON_CreateRaw("0"));

    if (res) {
        res->mean = mean;
        res->std_dev = std;
        res->skew = skew;
        res->skew_valid = skew_valid;
    }
    free(s);
}

/* ==================== 异常检测 ==================== */

/** 返回 IQR 法检出数量（供洞察生成汇总） */
size_t da_outliers(const da_column_t *col, cJSON *out_field)
{
    size_t n = col->value_count;
    if (n < 4)
        return 0;
    double *s = da_sorted(col->values, n);
    if (!s)
        return 0;

    double q1 = da_percentile(s, n, 25);
    double q3 = da_percentile(s, n, 75);
    double iqr = q3 - q1;
    double lower = q1 - 1.5 * iqr;
    double upper = q3 + 1.5 * iqr;

    /* IQR 方法 */
    cJSON *iqr_obj = cJSON_CreateObject();
    cJSON_AddItemToObject(iqr_obj, "lower_bound", da_raw_num(lower, 4));
    cJSON_AddItemToObject(iqr_obj, "upper_bound", da_raw_num(upper, 4));
    cJSON *ivals = cJSON_CreateArray();
    size_t icnt = 0;
    for (size_t i = 0; i < n && icnt < DA_MAX_OUTLIERS; i++) {
        if (s[i] < lower || s[i] > upper) {
            cJSON_AddItemToArray(ivals, da_raw_value(s[i]));
            icnt++;
        }
    }
    cJSON_AddNumberToObject(iqr_obj, "count", (double)icnt);
    cJSON_AddItemToObject(iqr_obj, "values", ivals);

    /* Z-score 方法 */
    double sum = 0.0;
    for (size_t i = 0; i < n; i++)
        sum += s[i];
    double mean = sum / (double)n;
    double var = 0.0;
    for (size_t i = 0; i < n; i++) {
        double d = s[i] - mean;
        var += d * d;
    }
    var /= (double)n;
    double std = sqrt(var);

    cJSON *z_obj = cJSON_CreateObject();
    cJSON_AddNumberToObject(z_obj, "threshold", 3.0);
    cJSON *zvals = cJSON_CreateArray();
    size_t zcnt = 0;
    if (std > 0.0) {
        for (size_t i = 0; i < n && zcnt < DA_MAX_OUTLIERS; i++) {
            if (fabs((s[i] - mean) / std) > 3.0) {
                cJSON_AddItemToArray(zvals, da_raw_value(s[i]));
                zcnt++;
            }
        }
    }
    cJSON_AddNumberToObject(z_obj, "count", (double)zcnt);
    cJSON_AddItemToObject(z_obj, "values", zvals);

    cJSON_AddItemToObject(out_field, "iqr_method", iqr_obj);
    cJSON_AddItemToObject(out_field, "zscore_method", z_obj);
    free(s);
    return icnt;
}

/* ==================== 趋势检测 ==================== */

/** 简单线性回归：slope/intercept/r_squared（按记录原始顺序） */
void da_trend(const da_column_t *col, cJSON *out_field,
              da_trend_result_t *res)
{
    size_t n = col->value_count;
    if (n < 3)
        return; /* n≥3 才做 */
    const double *v = col->values;

    double sum_x = 0.0, sum_y = 0.0, sum_xy = 0.0, sum_x2 = 0.0;
    for (size_t i = 0; i < n; i++) {
        double x = (double)i;
        sum_x += x;
        sum_y += v[i];
        sum_xy += x * v[i];
        sum_x2 += x * x;
    }

    double denom = (double)n * sum_x2 - sum_x * sum_x;
    double slope, intercept, r2;
    if (denom == 0.0) {
        slope = 0.0;
        intercept = sum_y / (double)n;
        r2 = 0.0;
    } else {
        slope = ((double)n * sum_xy - sum_x * sum_y) / denom;
        intercept = (sum_y - slope * sum_x) / (double)n;
        double mean_y = sum_y / (double)n;
        double ss_tot = 0.0, ss_res = 0.0;
        for (size_t i = 0; i < n; i++) {
            double y = v[i];
            double x = (double)i;
            double dy = y - mean_y;
            ss_tot += dy * dy;
            double e = y - (slope * x + intercept);
            ss_res += e * e;
        }
        r2 = ss_tot > 0.0 ? 1.0 - ss_res / ss_tot : 0.0;
    }

    const char *direction;
    if (fabs(slope) < 1e-10)
        direction = "flat";
    else if (slope > 0.0)
        direction = "upward";
    else
        direction = "downward";

    double mean_val = sum_y / (double)n;
    double change = mean_val != 0.0 ? slope / mean_val * 100.0 : 0.0;

    cJSON_AddStringToObject(out_field, "direction", direction);
    cJSON_AddItemToObject(out_field, "slope", da_raw_num(slope, 6));
    cJSON_AddItemToObject(out_field, "r_squared", da_raw_num(r2, 4));
    cJSON_AddItemToObject(out_field, "change_rate_percent",
                          da_raw_num(change, 2));
    cJSON_AddItemToObject(out_field, "start_value", da_raw_value(v[0]));
    cJSON_AddItemToObject(out_field, "end_value", da_raw_value(v[n - 1]));

    if (res) {
        res->active = 1;
        snprintf(res->direction, sizeof(res->direction), "%s", direction);
        res->change_rate = change;
        res->r_squared = r2;
    }
}
