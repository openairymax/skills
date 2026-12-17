// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file ws_url.c
 * @brief web_search URL 域：百分号编码/解码与规范化
 *
 * 自 plugin_web_search.c 拆出（0.1.21 G24），共享声明见 ws_internal.h。
 */

#include "ws_internal.h"

#include <ctype.h>
#include <string.h>

/**
 * @brief 真实 URL 百分号编码（UTF-8 逐字节处理）
 * 字母数字与 - _ . ~ 保留，其余字符（空格→%20、&→%26、?→%3F、
 * =→%3D、#→%23、/→%2F 等）编码为大写十六进制 %XX。
 */
int ws_url_encode(const char *src, char *dst, size_t cap)
{
    static const char hexd[] = "0123456789ABCDEF";
    size_t j = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
        unsigned char c = *p;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            if (j + 1 >= cap)
                return -1;
            dst[j++] = (char)c;
        } else {
            if (j + 3 >= cap)
                return -1;
            dst[j++] = '%';
            dst[j++] = hexd[c >> 4];
            dst[j++] = hexd[c & 0x0F];
        }
    }
    dst[j] = '\0';
    return 0;
}

/**
 * @brief URL 百分号解码（%XX → 字节，+ → 空格）
 * @return 0 成功；非法 % 序列跳过原样保留
 */
int ws_url_decode(const char *src, char *dst, size_t cap)
{
    if (!src || !dst || cap == 0)
        return -1;
    size_t j = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
        if (*p == '+' && j + 1 < cap) {
            dst[j++] = ' ';
        } else if (*p == '%' && p[1] && p[2] &&
                   isxdigit(p[1]) && isxdigit(p[2])) {
            if (j + 1 >= cap)
                return -1;
            unsigned int hi = (unsigned int)((p[1] <= '9') ? p[1] - '0'
                        : (tolower(p[1]) - 'a' + 10));
            unsigned int lo = (unsigned int)((p[2] <= '9') ? p[2] - '0'
                        : (tolower(p[2]) - 'a' + 10));
            dst[j++] = (char)((hi << 4) | lo);
            p += 2;
        } else {
            if (j + 1 >= cap)
                return -1;
            dst[j++] = (char)*p;
        }
    }
    dst[j] = '\0';
    return 0;
}

/**
 * @brief URL 规范化（去重用）：lowercase、去尾部 /、去 https?://www.
 * 前缀、去 utm_*、ref、source 参数（对齐 Python re.sub 语义）
 */
void ws_normalize_url(const char *url, char *out, size_t cap)
{
    char buf[WS_URL_LEN * 2];
    size_t i = 0, j = 0;
    while (url[i] && j + 1 < sizeof(buf)) {
        buf[j++] = (char)tolower((unsigned char)url[i++]);
    }
    buf[j] = '\0';

    /* 去尾部 '/' */
    while (j > 0 && buf[j - 1] == '/')
        buf[--j] = '\0';

    /* 去 ^https?://(www\.)? 前缀 */
    if (strncmp(buf, "https://", 8) == 0)
        memmove(buf, buf + 8, strlen(buf + 8) + 1);
    else if (strncmp(buf, "http://", 7) == 0)
        memmove(buf, buf + 7, strlen(buf + 7) + 1);
    if (strncmp(buf, "www.", 4) == 0)
        memmove(buf, buf + 4, strlen(buf + 4) + 1);

    /* 去参数：'?' 或 '&' 后参数名为 utm_* / ref / source 时整段删除 */
    size_t o = 0;
    i = 0;
    while (buf[i]) {
        if (buf[i] == '?' || buf[i] == '&') {
            size_t name_start = i + 1;
            size_t p = name_start;
            while (buf[p] && buf[p] != '=' && buf[p] != '&')
                p++;
            size_t name_len = p - name_start;
            int drop = 0;
            if (name_len >= 4 && strncmp(buf + name_start, "utm_", 4) == 0)
                drop = 1;
            else if (name_len == 3 && strncmp(buf + name_start, "ref", 3) == 0)
                drop = 1;
            else if (name_len == 6 &&
                     strncmp(buf + name_start, "source", 6) == 0)
                drop = 1;
            if (drop) {
                i = p; /* 跳过参数名 */
                if (buf[i] == '=') {
                    i++;
                    while (buf[i] && buf[i] != '&')
                        i++;
                }
                continue; /* 不复制 '?'/'&' 与参数 */
            }
        }
        if (o + 1 < cap)
            out[o++] = buf[i];
        i++;
    }
    out[o] = '\0';
}
