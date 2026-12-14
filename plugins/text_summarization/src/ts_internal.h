// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file ts_internal.h
 * @brief text_summarization 插件内部接口：词频分析与句子评分域共享声明
 *
 * 自 plugin_text_summarization.c 拆出（0.1.21 G24，保持插件 ABI 不变）。
 */

#ifndef TS_INTERNAL_H
#define TS_INTERNAL_H

#include <stddef.h>

#define TS_MAX_WORDS      4096   /**< 最大不同词数 */
#define TS_WORD_LEN       64     /**< 单词最大长度 */
#define TS_MAX_SENTENCES  2048   /**< 最大句子数 */
#define TS_MAX_KEYWORDS   8      /**< 输出关键词数量 */
#define TS_MAX_POINTS     16     /**< 输出关键句数量上限 */
#define TS_SUMMARY_CAP    8192   /**< 摘要缓冲区大小 */

typedef struct {
    char word[TS_WORD_LEN];
    unsigned long freq;
} ts_word_t;

typedef struct {
    ts_word_t entries[TS_MAX_WORDS];
    size_t count;
    unsigned long total_tokens;
} ts_word_table_t;

typedef struct {
    const char *start;           /* 句子起始位置（文本副本内） */
    size_t len;                  /* 句子长度（含结尾标点） */
    unsigned long score;
} ts_sentence_t;

typedef struct {
    unsigned long total_chars;
    unsigned long word_count;
    unsigned long sentence_count;
    unsigned long distinct_words;
    double compression_ratio;
    char summary[TS_SUMMARY_CAP];
    char key_points[TS_MAX_POINTS][256];
    size_t key_point_count;
    char top_keywords[TS_MAX_KEYWORDS][TS_WORD_LEN];
    size_t keyword_count;
} ts_result_t;

void ts_count_words(const char *text, ts_word_table_t *table);
unsigned long ts_sentence_score(const char *start, size_t len,
                                const ts_word_table_t *table);
void ts_top_keywords(const ts_word_table_t *table, ts_result_t *out);

#endif
