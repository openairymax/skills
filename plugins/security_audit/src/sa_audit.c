// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file sa_audit.c
 * @brief security_audit 逐行静态审计域：依赖 / 配置 / 权限 / 网络
 *
 * 自 plugin_security_audit.c 拆出（0.1.21 G24），共享声明见 sa_internal.h。
 */

#include "sa_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* ==================== 静态审计（逐行） ==================== */

/* 版本解析：分段数字（最多 8 段），返回段数 */
static size_t sa_parse_version(const char *v, unsigned *out)
{
    size_t n = 0;
    const char *p = v;
    while (*p && n < 8) {
        while (*p == '.' || *p == ' ') p++;
        unsigned val = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10u + (unsigned)(*p - '0');
            if (val > 1000000u) val = 1000000u;
            p++;
            digits++;
        }
        if (digits == 0) break;
        out[n++] = val;
        if (*p != '.' && *p != ' ') break;
    }
    return n;
}

/* 版本比较 v1 <= v2（按数字分段） */
static int sa_version_le(const char *v1, const char *v2)
{
    unsigned a[8] = {0}, b[8] = {0};
    size_t na = sa_parse_version(v1, a);
    size_t nb = sa_parse_version(v2, b);
    size_t n = na > nb ? na : nb;
    for (size_t i = 0; i < n; i++) {
        unsigned va = i < na ? a[i] : 0;
        unsigned vb = i < nb ? b[i] : 0;
        if (va < vb) return 1;
        if (va > vb) return 0;
    }
    return 1; /* 相等 → <= */
}

/* 依赖审计：已知漏洞库映射 */
static void sa_audit_dependencies(const char *target, sa_list_t *list)
{
    static const struct {
        const char *pkg;
        const char *ver;    /* 受影响最高版本（<= 判定） */
        const char *cve;
        const char *sev;
        const char *fix;
    } vulns[] = {
        {"requests", "2.31.0", "CVE-2024-35195", "medium",
         "Upgrade requests to >= 2.32.0"},
        {"urllib3", "2.0.7", "CVE-2024-37891", "medium",
         "Upgrade urllib3 to >= 2.2.0"},
        {"certifi", "2023.7.22", "CVE-2024-39689", "low",
         "Upgrade certifi to >= 2024.7.4"},
        {"cryptography", "42.0.0", "CVE-2024-26130", "high",
         "Upgrade cryptography to >= 42.0.4"},
        {"jinja2", "3.1.2", "CVE-2024-34064", "medium",
         "Upgrade Jinja2 to >= 3.1.4"},
        {"pyyaml", "6.0", "CVE-2020-14343", "high",
         "Upgrade PyYAML to >= 6.0.1"},
    };
    size_t dep_no = 0;
    char id[16];

    /* 逐行扫描，每行每包最多一条 */
    const char *p = target;
    while (1) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024];
        size_t take = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
        memcpy(line, p, take);
        line[take] = '\0';

        for (size_t v = 0; v < sizeof(vulns) / sizeof(vulns[0]); v++) {
            char ver[32];
            if (!sa_pkg_version(line, vulns[v].pkg, ver, sizeof(ver)))
                continue;
            if (!sa_version_le(ver, vulns[v].ver))
                continue;
            char title[SA_TITLE_LEN], desc[SA_DESC_LEN];
            snprintf(id, sizeof(id), "dep-%zu", ++dep_no);
            snprintf(title, sizeof(title), "Vulnerable dependency: %s %s",
                     vulns[v].pkg, ver);
            snprintf(desc, sizeof(desc), "%s %s is affected by %s",
                     vulns[v].pkg, ver, vulns[v].cve);
            sa_add(list, id, vulns[v].sev, "dependencies", title, desc,
                   vulns[v].fix, vulns[v].cve);
        }

        if (!eol) break;
        p = eol + 1;
    }
}

/* 配置静态审计（逐行） */
static void sa_audit_config(const char *target, sa_list_t *list)
{
    size_t cfg_no = 0;
    char id[16];
    const char *p = target;
    int lineno = 1;

    while (1) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);

        /* 非 localhost 的 http:// URL */
        if (sa_ifind(p, "http://") &&
            !sa_ifind(p, "localhost") && !sa_ifind(p, "127.0.0.1")) {
            char desc[SA_DESC_LEN];
            snprintf(id, sizeof(id), "cfg-%zu", ++cfg_no);
            snprintf(desc, sizeof(desc),
                     "Line %d: Non-localhost HTTP URL detected", lineno);
            sa_add(list, id, "medium", "config",
                   "HTTP used instead of HTTPS", desc,
                   "Use HTTPS for all production endpoints", NULL);
        }

        /* MD5 / SHA-1 过期哈希 */
        if (sa_ifind(p, "md5") || sa_ifind(p, "sha1")) {
            char desc[SA_DESC_LEN];
            snprintf(id, sizeof(id), "cfg-%zu", ++cfg_no);
            snprintf(desc, sizeof(desc),
                     "Line %d: MD5 or SHA-1 detected", lineno);
            sa_add(list, id, "high", "config",
                   "Deprecated hash algorithm", desc,
                   "Use SHA-256 or stronger hashing algorithm", NULL);
        }

        /* 宽松 CORS：Access-Control-Allow-Origin: * */
        if (sa_ifind(p, "access-control-allow-origin")) {
            const char *q = sa_ifind(p, "access-control-allow-origin");
            const char *r = q + strlen("access-control-allow-origin");
            while (*r && sa_isspace_c(*r)) r++;
            if (*r == ':') {
                r++;
                while (*r && sa_isspace_c(*r)) r++;
                if (*r == '*') {
                    char desc[SA_DESC_LEN];
                    snprintf(id, sizeof(id), "cfg-%zu", ++cfg_no);
                    snprintf(desc, sizeof(desc),
                             "Line %d: Access-Control-Allow-Origin set to "
                             "wildcard", lineno);
                    sa_add(list, id, "medium", "config",
                           "Overly permissive CORS policy", desc,
                           "Restrict CORS to specific trusted origins", NULL);
                }
            }
        }

        if (!eol) break;
        p = eol + 1;
        lineno++;
    }
}

/* 权限静态审计（逐行） */
static void sa_audit_permissions(const char *target, sa_list_t *list)
{
    size_t perm_no = 0;
    char id[16];
    const char *p = target;
    int lineno = 1;

    while (1) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024];
        size_t take = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
        memcpy(line, p, take);
        line[take] = '\0';

        if (sa_chmod_777(line)) {
            char desc[SA_DESC_LEN];
            snprintf(id, sizeof(id), "perm-%zu", ++perm_no);
            snprintf(desc, sizeof(desc), "Line %d: chmod 777 detected",
                     lineno);
            sa_add(list, id, "high", "permissions",
                   "World-writable file permissions (777)", desc,
                   "Use restrictive permissions (e.g., 644 for files, 755 "
                   "for dirs)", NULL);
        }
        if (sa_chmod_ow(line)) {
            char desc[SA_DESC_LEN];
            snprintf(id, sizeof(id), "perm-%zu", ++perm_no);
            snprintf(desc, sizeof(desc), "Line %d: chmod o+w detected",
                     lineno);
            sa_add(list, id, "medium", "permissions",
                   "World-writable permission added", desc,
                   "Consider using group permissions instead", NULL);
        }
        if (sa_user_root(line)) {
            char desc[SA_DESC_LEN];
            snprintf(id, sizeof(id), "perm-%zu", ++perm_no);
            snprintf(desc, sizeof(desc),
                     "Line %d: USER root in Dockerfile", lineno);
            sa_add(list, id, "high", "permissions",
                   "Container running as root", desc,
                   "Create and use a non-root user for the container", NULL);
        }
        if (sa_ifind(line, "--privileged")) {
            char desc[SA_DESC_LEN];
            snprintf(id, sizeof(id), "perm-%zu", ++perm_no);
            snprintf(desc, sizeof(desc),
                     "Line %d: --privileged flag detected", lineno);
            sa_add(list, id, "critical", "permissions",
                   "Privileged container mode", desc,
                   "Remove --privileged; use --cap-add for specific "
                   "capabilities", NULL);
        }

        if (!eol) break;
        p = eol + 1;
        lineno++;
    }
}

/* 网络静态审计（逐行） */
static void sa_audit_network(const char *target, sa_list_t *list)
{
    size_t net_no = 0;
    char id[16];
    const char *p = target;
    int lineno = 1;

    while (1) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024];
        size_t take = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
        memcpy(line, p, take);
        line[take] = '\0';

        if (sa_ssl_tls(line)) {
            char desc[SA_DESC_LEN];
            snprintf(id, sizeof(id), "net-%zu", ++net_no);
            snprintf(desc, sizeof(desc),
                     "Line %d: SSLv3 or TLS 1.0/1.1 detected", lineno);
            sa_add(list, id, "high", "network",
                   "Deprecated SSL/TLS protocol", desc,
                   "Use TLS 1.2 or TLS 1.3 minimum", NULL);
        }
        if (sa_ifind(line, "telnet")) {
            char desc[SA_DESC_LEN];
            snprintf(id, sizeof(id), "net-%zu", ++net_no);
            snprintf(desc, sizeof(desc), "Line %d: telnet detected", lineno);
            sa_add(list, id, "critical", "network",
                   "Telnet protocol detected",
                   "Telnet transmits data in plaintext",
                   "Replace telnet with SSH", NULL);
        }
        /* ftp（词边界且后不跟 s，排除 ftps） */
        {
            const char *f = line;
            int ftp_found = 0;
            while ((f = sa_ifind(f, "ftp")) != NULL) {
                int prev_ok = (f == line) ||
                              !isalnum((unsigned char)f[-1]) &&
                                  f[-1] != '_';
                int next_c = (unsigned char)f[3];
                int next_ok = !isalnum(next_c) && next_c != '_' &&
                              tolower(next_c) != 's';
                if (prev_ok && next_ok) { ftp_found = 1; break; }
                f += 3;
            }
            if (ftp_found) {
                char desc[SA_DESC_LEN];
                snprintf(id, sizeof(id), "net-%zu", ++net_no);
                snprintf(desc, sizeof(desc),
                         "Line %d: FTP transmits credentials in plaintext",
                         lineno);
                sa_add(list, id, "high", "network",
                       "Unencrypted FTP detected", desc,
                       "Use SFTP or FTPS instead", NULL);
            }
        }

        if (!eol) break;
        p = eol + 1;
        lineno++;
    }
}

/* 静态审计分发：auto 时全类型执行 */
void sa_static_audit(const char *target, const char *audit_type,
                            sa_list_t *list)
{
    int is_auto = strcmp(audit_type, "auto") == 0;
    if (is_auto || strcmp(audit_type, "config") == 0)
        sa_audit_config(target, list);
    if (is_auto || strcmp(audit_type, "dependencies") == 0)
        sa_audit_dependencies(target, list);
    if (is_auto || strcmp(audit_type, "permissions") == 0)
        sa_audit_permissions(target, list);
    if (is_auto || strcmp(audit_type, "network") == 0)
        sa_audit_network(target, list);
}
