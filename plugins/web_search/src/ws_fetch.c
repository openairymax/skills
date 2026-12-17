// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file ws_fetch.c
 * @brief web_search 抓取域：curl 子进程抓取与 DuckDuckGo HTML 解析
 *
 * 自 plugin_web_search.c 拆出（0.1.21 G24），共享声明见 ws_internal.h。
 */

#include "ws_internal.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/**
 * @brief 经 fork+exec curl 抓取 URL（POSIX only）
 *
 * 非阻塞读取 + 总超时；成功返回 0 且 out 为 null 结尾的响应体
 * （截断到 WS_HTTP_MAX_BYTES）。curl 缺失/超时/非零退出均返回 -1。
 */
int ws_http_get(const char *url, char *out, size_t cap)
{
    if (!url || !out || cap < 64)
        return -1;

    int fds[2];
    if (pipe(fds) != 0)
        return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        /* 子进程：stdout 接管道，exec curl */
        dup2(fds[1], STDOUT_FILENO);
        close(fds[0]);
        close(fds[1]);
        execlp("curl", "curl", "-sL", "--max-time", "7", "-A",
               "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
               url, (char *)NULL);
        _exit(127); /* exec 失败 */
    }

    close(fds[1]);

    /* 父进程：poll 非阻塞读直到超时/EOF */
    size_t used = 0;
    int timed_out = 0;
    long elapsed = 0;
    for (;;) {
        struct pollfd pfd = {.fd = fds[0], .events = POLLIN};
        int pr = poll(&pfd, 1, 200);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0) {
            elapsed += 200;
            if (elapsed >= WS_HTTP_TIMEOUT_MS) {
                timed_out = 1;
                break;
            }
            continue;
        }
        ssize_t n = read(fds[0], out + used, cap - used - 1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        used += (size_t)n;
        if (used >= cap - 1) {
            out[used] = '\0';
            break;
        }
    }
    close(fds[0]);
    out[used] = '\0';

    int status = 0;
    if (!timed_out)
        waitpid(pid, &status, 0);
    else
        waitpid(pid, &status, WNOHANG);

    if (timed_out || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return (used > 0) ? 0 : -1;
}

/** HTML 实体解码（&amp; &lt; &gt; &quot; &#39; 等常见实体） */
static void ws_html_unescape(char *s)
{
    const char *src = s;
    char *dst = s;
    while (*src) {
        if (src[0] == '&') {
            if (strncmp(src, "&amp;", 5) == 0) {
                *dst++ = '&';
                src += 5;
                continue;
            }
            if (strncmp(src, "&lt;", 4) == 0) {
                *dst++ = '<';
                src += 4;
                continue;
            }
            if (strncmp(src, "&gt;", 4) == 0) {
                *dst++ = '>';
                src += 4;
                continue;
            }
            if (strncmp(src, "&quot;", 6) == 0) {
                *dst++ = '"';
                src += 6;
                continue;
            }
            if (strncmp(src, "&#39;", 5) == 0) {
                *dst++ = '\'';
                src += 5;
                continue;
            }
        }
        *dst++ = *src++;
    }
    *dst = '\0';
}

/** 提取首个 class 属性中带指定类的 a 标签：返回 href 与文本（剥离标签） */
static int ws_extract_anchor(const char *html, const char *class_name,
                             char *href, size_t href_cap,
                             char *text, size_t text_cap)
{
    const char *needle = class_name;
    size_t nlen = strlen(needle);
    const char *p = strstr(html, needle);
    if (!p)
        return -1;

    /* 回退到最近的前一个 '<a ' 找 href */
    const char *tag = p;
    while (tag > html && tag[-1] != '<')
        tag--;
    const char *h = strstr(tag, "href=");
    if (h) {
        h += 5;
        if (*h == '"' || *h == '\'') {
            char q = *h++;
            size_t k = 0;
            while (*h && *h != q && k + 1 < href_cap)
                href[k++] = *h++;
            href[k] = '\0';
        }
    }

    /* 提取标签文本：跳到 '>' 后，直到 '<' */
    const char *gt = strchr(p, '>');
    if (gt) {
        const char *t = gt + 1;
        size_t k = 0;
        while (*t && *t != '<' && k + 1 < text_cap)
            text[k++] = *t++;
        text[k] = '\0';
        ws_html_unescape(text);
    }
    return (href[0] && text[0]) ? 0 : -1;
}

/**
 * @brief 解析 DuckDuckGo HTML 结果页（result__a / result__snippet 结构）
 *
 * 逐个提取 ``<a class="result__a" ...>title</a>`` 与
 * ``<a class="result__snippet" ...>snippet</a>``；``result__a`` 的
 * href 经 DDG 重定向去除（uddg/uddg 参数）。解析不足 1 条返回 -1。
 */
int ws_parse_ddg_html(const char *html, const char *query,
                      ws_result_set_t *set, size_t max_results)
{
    if (!html || !query || !set)
        return -1;

    const char *cursor = html;
    size_t added = 0;
    while (added < max_results && added < WS_MAX_RESULTS) {
        char href[WS_URL_LEN];
        char title[WS_TITLE_LEN];
        char snip[WS_SNIPPET_LEN];
        href[0] = title[0] = snip[0] = '\0';

        const char *next = strstr(cursor, "result__a");
        if (!next)
            break;
        if (ws_extract_anchor(cursor, "result__a", href, sizeof(href),
                              title, sizeof(title)) != 0)
            break;

        /* 截取 snippet 段（在本次 result__a 之后寻找最近的 result__snippet） */
        snip[0] = '\0';
        const char *snip_seg = strstr(next, "result__snippet");
        const char *next_result = strstr(next + 1, "result__a");
        if (snip_seg && (!next_result || snip_seg < next_result)) {
            char shref[64];
            shref[0] = '\0';
            ws_extract_anchor(snip_seg, "result__snippet", shref,
                              sizeof(shref), snip, sizeof(snip));
        }

        /* 去除 DDG 跳转参数（uddg=<编码URL>） */
        char real_url[WS_URL_LEN];
        real_url[0] = '\0';
        const char *uddg = strstr(href, "uddg=");
        if (uddg) {
            uddg += 5;
            size_t k = 0;
            while (*uddg && *uddg != '&' && k + 1 < sizeof(real_url))
                real_url[k++] = *uddg++;
            real_url[k] = '\0';
            ws_url_decode(real_url, href, sizeof(href));
        }

        ws_add_result(set, query, href[0] ? href : "https://duckduckgo.com/",
                      snip[0] ? snip : "DuckDuckGo result", "duckduckgo", 1.0);
        added++;
        cursor = next + 1;
    }
    return (added > 0) ? 0 : -1;
}
