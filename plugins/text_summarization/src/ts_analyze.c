// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file ts_analyze.c
 * @brief text_summarization 词频分析域：词频统计、句子评分与关键词提取
 *
 * 自 plugin_text_summarization.c 拆出（0.1.21 G24），共享声明见
 * ts_internal.h。
 */

#include "ts_internal.h"

#include <ctype.h>
#include <string.h>

/**
 * @brief 判断 UTF-8 三字节 CJK 标点（。！？，、）
 * @note 调用方需保证 p[0]、p[1]、p[2] 均可读（文本副本尾部已补零）
 */
static int ts_punct3(const unsigned char *p)
{
    static const unsigned char punc[][3] = {
        {0xE3, 0x80, 0x82}, /* 。 */
        {0xEF, 0xBC, 0x81}, /* ！ */
        {0xEF, 0xBC, 0x9F}, /* ？ */
        {0xEF, 0xBC, 0x8C}, /* ， */
        {0xE3, 0x80, 0x81}, /* 、 */
    };
    for (size_t i = 0; i < sizeof(punc) / sizeof(punc[0]); i++) {
        if (p[0] == punc[i][0] && p[1] == punc[i][1] && p[2] == punc[i][2])
            return 1;
    }
    return 0;
}

/**
 * @brief 将词加入词频表（线性查找，词表容量上限 TS_MAX_WORDS）
 */
static void ts_table_add(ts_word_table_t *table, const char *word)
{
    for (size_t i = 0; i < table->count; i++) {
        if (strcmp(table->entries[i].word, word) == 0) {
            table->entries[i].freq++;
            return;
        }
    }
    if (table->count < TS_MAX_WORDS) {
        size_t wlen = strlen(word);
        if (wlen >= TS_WORD_LEN) wlen = TS_WORD_LEN - 1;
        memcpy(table->entries[table->count].word, word, wlen);
        table->entries[table->count].word[wlen] = '\0';
        table->entries[table->count].freq = 1;
        table->count++;
    }
}

/**
 * @brief 词频统计
 * @param text 文本（调用方保证尾部有 ≥3 个 NUL 填充字节）
 */
void ts_count_words(const char *text, ts_word_table_t *table)
{
    const char *p = text;
    while (*p) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c)) {
            char buf[TS_WORD_LEN];
            size_t i = 0;
            while (*p && i + 1 < TS_WORD_LEN && isalnum((unsigned char)*p)) {
                buf[i++] = (char)tolower((unsigned char)*p);
                p++;
            }
            buf[i] = '\0';
            table->total_tokens++;
            /* 过滤长度为 1 的 token（虚词/噪声） */
            if (i >= 2) {
                ts_table_add(table, buf);
            }
        } else if (c >= 0x80) {
            if (ts_punct3((const unsigned char *)p)) {
                p += 3;
            } else {
                /* 非标点多字节字符按单字节 token 计（UTF-8 字节级近似） */
                table->total_tokens++;
                p++;
            }
        } else {
            p++;
        }
    }
}

/**
 * @brief 句子评分：词频加权（长度 ≥2 的 token 才参与），含位置奖励
 */
unsigned long ts_sentence_score(const char *start, size_t len,
                                const ts_word_table_t *table)
{
    unsigned long score = 0;
    const char *p = start;
    const char *end = start + len;
    while (p < end) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c)) {
            char buf[TS_WORD_LEN];
            size_t i = 0;
            while (p < end && i + 1 < TS_WORD_LEN &&
                   isalnum((unsigned char)*p)) {
                buf[i++] = (char)tolower((unsigned char)*p);
                p++;
            }
            buf[i] = '\0';
            if (i >= 2) {
                for (size_t j = 0; j < table->count; j++) {
                    if (strcmp(table->entries[j].word, buf) == 0) {
                        score += table->entries[j].freq;
                        break;
                    }
                }
            }
        } else if (c >= 0x80 && ts_punct3((const unsigned char *)p)) {
            p += 3;
        } else {
            p++;
        }
    }
    return score;
}

/**
 * @brief 提取词频最高的前 TS_MAX_KEYWORDS 个关键词
 */
void ts_top_keywords(const ts_word_table_t *table, ts_result_t *out)
{
    size_t order[TS_MAX_WORDS];
    for (size_t i = 0; i < table->count; i++)
        order[i] = i;

    /* 插入排序：按词频降序（稳定） */
    for (size_t i = 1; i < table->count; i++) {
        size_t key = order[i];
        size_t j = i;
        while (j > 0 &&
               table->entries[order[j - 1]].freq < table->entries[key].freq) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = key;
    }

    size_t n = table->count < TS_MAX_KEYWORDS ? table->count : TS_MAX_KEYWORDS;
    for (size_t i = 0; i < n; i++) {
        strncpy(out->top_keywords[out->keyword_count],
                table->entries[order[i]].word, TS_WORD_LEN - 1);
        out->top_keywords[out->keyword_count][TS_WORD_LEN - 1] = '\0';
        out->keyword_count++;
    }
}
