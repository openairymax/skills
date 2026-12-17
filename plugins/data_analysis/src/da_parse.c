// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file da_parse.c
 * @brief data_analysis 数据解析域：JSON/CSV 解析、列收集与释放
 *
 * 自 plugin_data_analysis.c 拆出（0.1.21 G24），共享声明见 da_internal.h。
 */

#include "da_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *da_strdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *d = (char *)malloc(n);
    if (d)
        memcpy(d, s, n);
    return d;
}

static void da_trim(char *s)
{
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1]))
        s[--len] = '\0';
    char *p = s;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
}

static int da_col_add_value(da_column_t *col, double v)
{
    if (col->value_count >= col->value_cap) {
        size_t nc = col->value_cap ? col->value_cap * 2 : 16;
        double *nv = (double *)realloc(col->values, nc * sizeof(double));
        if (!nv)
            return -1;
        col->values = nv;
        col->value_cap = nc;
    }
    col->values[col->value_count++] = v;
    return 0;
}

void da_data_free(da_data_t *d)
{
    if (!d)
        return;
    for (size_t i = 0; i < d->ncols; i++)
        free(d->cols[i].values);
    free(d);
}

/* ==================== 数据解析 ==================== */

static da_data_t *da_parse_json(const char *raw)
{
    cJSON *root = cJSON_Parse(raw);
    if (!root)
        return NULL;

    da_data_t *data = NULL;
    cJSON *recs[DA_MAX_RECORDS];
    size_t nrec = 0;

    if (cJSON_IsArray(root)) {
        cJSON *it = NULL;
        cJSON_ArrayForEach(it, root) {
            if (cJSON_IsObject(it) && nrec < DA_MAX_RECORDS)
                recs[nrec++] = it;
        }
    } else if (cJSON_IsObject(root)) {
        if (nrec < DA_MAX_RECORDS)
            recs[nrec++] = root;
    } else {
        cJSON_Delete(root);
        return NULL;
    }
    if (nrec == 0) {
        cJSON_Delete(root);
        return NULL;
    }

    data = (da_data_t *)calloc(1, sizeof(da_data_t));
    if (!data) {
        cJSON_Delete(root);
        return NULL;
    }

    /* 字段名：取自第一条记录的 item（对齐 Python records[0].keys()） */
    cJSON *item = NULL;
    cJSON_ArrayForEach(item, recs[0]) {
        if (data->ncols >= DA_MAX_FIELDS)
            break;
        if (item->string) {
            snprintf(data->cols[data->ncols].name, DA_MAX_FIELDLEN, "%s",
                     item->string);
            data->ncols++;
        }
    }
    if (data->ncols == 0) {
        da_data_free(data);
        cJSON_Delete(root);
        return NULL;
    }

    for (size_t r = 0; r < nrec; r++) {
        for (size_t c = 0; c < data->ncols; c++) {
            cJSON *val =
                cJSON_GetObjectItemCaseSensitive(recs[r],
                                                 data->cols[c].name);
            if (!val)
                continue;
            data->cols[c].present_count++;
            if (cJSON_IsNumber(val))
                da_col_add_value(&data->cols[c], val->valuedouble);
        }
    }
    data->nrows = nrec;
    cJSON_Delete(root);
    return data;
}

static da_data_t *da_parse_csv(const char *raw)
{
    char *buf = da_strdup(raw);
    if (!buf)
        return NULL;
    da_data_t *data = (da_data_t *)calloc(1, sizeof(da_data_t));
    if (!data) {
        free(buf);
        return NULL;
    }

    int first = 1;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        da_trim(line);
        if (!*line)
            continue; /* 跳过空行 */

        if (first) {
            /* 表头行 */
            char *hsv = NULL;
            for (char *h = strtok_r(line, ",", &hsv); h;
                 h = strtok_r(NULL, ",", &hsv)) {
                da_trim(h);
                if (data->ncols >= DA_MAX_FIELDS)
                    break;
                snprintf(data->cols[data->ncols].name, DA_MAX_FIELDLEN, "%s",
                         h);
                data->ncols++;
            }
            first = 0;
            if (data->ncols == 0)
                break;
        } else {
            /* 数据行：按逗号拆分 */
            char *vals[DA_MAX_FIELDS];
            size_t nv = 0;
            char *vsv = NULL;
            for (char *v = strtok_r(line, ",", &vsv); v;
                 v = strtok_r(NULL, ",", &vsv)) {
                if (nv >= DA_MAX_FIELDS)
                    break;
                vals[nv++] = v;
            }
            if (nv != data->ncols)
                continue; /* 列数不匹配跳过 */

            data->nrows++;
            for (size_t i = 0; i < nv; i++) {
                da_trim(vals[i]);
                da_column_t *col = &data->cols[i];
                col->present_count++;
                int numeric = 0;
                double d = 0.0;
                if (strchr(vals[i], '.')) {
                    /* 含小数点 → double */
                    char *end = NULL;
                    d = strtod(vals[i], &end);
                    if (end != vals[i] && *end == '\0')
                        numeric = 1;
                } else {
                    /* 否则尝试 long */
                    char *end = NULL;
                    long lv = strtol(vals[i], &end, 10);
                    if (end != vals[i] && *end == '\0') {
                        d = (double)lv;
                        numeric = 1;
                    }
                }
                if (numeric)
                    da_col_add_value(col, d);
            }
        }
    }

    if (data->ncols == 0 || data->nrows == 0) {
        da_data_free(data);
        free(buf);
        return NULL;
    }
    free(buf);
    return data;
}

/** 解析入口：format 支持 json/csv/auto */
da_data_t *da_parse(const char *raw, const char *fmt)
{
    const char *start = raw;
    size_t len = strlen(raw);
    while (len > 0 && isspace((unsigned char)raw[len - 1]))
        len--;
    while (*start && isspace((unsigned char)*start))
        start++;
    if (start >= raw + len)
        return NULL; /* 空白输入 */

    if (strcmp(fmt, "auto") == 0) {
        if (*start == '[' || *start == '{')
            return da_parse_json(start);
        else if (strchr(start, ',') && strchr(start, '\n'))
            return da_parse_csv(start);
        else
            return da_parse_json(start);
    } else if (strcmp(fmt, "json") == 0) {
        return da_parse_json(start);
    } else if (strcmp(fmt, "csv") == 0) {
        return da_parse_csv(start);
    }
    return NULL;
}
