// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file sa_pattern.c
 * @brief security_audit 快速扫描域：审计类型检测、模式谓词与正则式扫描
 *
 * 自 plugin_security_audit.c 拆出（0.1.21 G24），共享声明见 sa_internal.h。
 */

#include "sa_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* ==================== 审计类型自动检测 ==================== */

const char *sa_detect_type(const char *target)
{
    static const char *cfg_kw[] = {"dockerfile", "docker-compose", "nginx",
                                   "apache", "toml", "yaml", "json", "ini",
                                   "conf"};
    static const char *dep_kw[] = {"requirements.txt", "package.json",
                                   "cargo.toml", "go.mod", "pom.xml",
                                   "gemfile", "dependency"};
    static const char *perm_kw[] = {"chmod", "permission", "rwx", "owner",
                                    "acl", "sudo", "setuid"};
    static const char *net_kw[] = {"port", "firewall", "tls", "ssl",
                                   "certificate", "dns", "subnet",
                                   "open port"};
    static const char *comp_kw[] = {"owasp", "nist", "iso", "gdpr", "hipaa",
                                    "pci", "soc2", "compliance"};

    for (size_t i = 0; i < sizeof(cfg_kw) / sizeof(cfg_kw[0]); i++)
        if (sa_ifind(target, cfg_kw[i])) return "config";
    for (size_t i = 0; i < sizeof(dep_kw) / sizeof(dep_kw[0]); i++)
        if (sa_ifind(target, dep_kw[i])) return "dependencies";
    for (size_t i = 0; i < sizeof(perm_kw) / sizeof(perm_kw[0]); i++)
        if (sa_ifind(target, perm_kw[i])) return "permissions";
    for (size_t i = 0; i < sizeof(net_kw) / sizeof(net_kw[0]); i++)
        if (sa_ifind(target, net_kw[i])) return "network";
    for (size_t i = 0; i < sizeof(comp_kw) / sizeof(comp_kw[0]); i++)
        if (sa_ifind(target, comp_kw[i])) return "compliance";
    return "config";
}

/* ==================== 快速扫描（正则式，大小写不敏感，按类型过滤） ==================== */

/* key 空白 [=:] 空白 "..."（引号内 1..30 字符） */
static int sa_key_value(const char *text, const char *key, int quote_lo,
                        int quote_hi)
{
    const char *p = text;
    while ((p = sa_ifind(p, key)) != NULL) {
        const char *q = p + strlen(key);
        while (*q && sa_isspace_c(*q)) q++;
        if (*q == '=' || *q == ':') {
            q++;
            while (*q && sa_isspace_c(*q)) q++;
            if (*q == '"' || *q == '\'') {
                char quote = *q;
                const char *r = q + 1;
                size_t cnt = 0;
                while (*r && *r != quote && cnt < (size_t)quote_hi + 1) {
                    cnt++;
                    r++;
                }
                if (cnt >= (size_t)quote_lo && cnt <= (size_t)quote_hi &&
                    *r == quote)
                    return 1;
            }
        }
        p = q;
    }
    return 0;
}

/* key 空白 [=:] 空白 true */
static int sa_bool_true(const char *text, const char *key)
{
    const char *p = text;
    while ((p = sa_ifind(p, key)) != NULL) {
        const char *q = p + strlen(key);
        while (*q && sa_isspace_c(*q)) q++;
        if (*q == '=' || *q == ':') {
            q++;
            while (*q && sa_isspace_c(*q)) q++;
            if (sa_incmp(q, "true", 4) == 0 &&
                !isalnum((unsigned char)q[4]))
                return 1;
        }
        p = q;
    }
    return 0;
}

/* ALLOWED_HOSTS = ['*'] */
static int sa_allowed_hosts(const char *text)
{
    const char *p = text;
    while ((p = sa_ifind(p, "allowed_hosts")) != NULL) {
        const char *q = p + strlen("allowed_hosts");
        while (*q && sa_isspace_c(*q)) q++;
        if (*q != '=') { p = q; continue; }
        q++;
        while (*q && sa_isspace_c(*q)) q++;
        if (*q != '[') { p = q; continue; }
        q++;
        while (*q && sa_isspace_c(*q)) q++;
        if (*q != '"' && *q != '\'') { p = q; continue; }
        if (q[1] != '*') { p = q; continue; }
        if (q[2] != q[0]) { p = q; continue; }
        q += 3;
        while (*q && sa_isspace_c(*q)) q++;
        if (*q == ']') return 1;
        p = q;
    }
    return 0;
}

/* pkg 空白 分隔符(=,<,> 可选 =) 空白 可选引号 版本号 2.N（返回版本数字位置） */
const char *sa_pkg_version(const char *text, const char *pkg,
                                  char *ver, size_t ver_sz)
{
    const char *p = text;
    while ((p = sa_ifind(p, pkg)) != NULL) {
        const char *q = p + strlen(pkg);
        while (*q && sa_isspace_c(*q)) q++;
        if (*q != '=' && *q != '<' && *q != '>') { p = q; continue; }
        q++;
        if (*q == '=') q++;   /* <= >= == */
        while (*q && sa_isspace_c(*q)) q++;
        if (*q == '"' || *q == '\'') q++;
        /* 解析版本号：数字 + ('.' 数字)* */
        const char *vstart = q;
        while (*q && (isdigit((unsigned char)*q) || *q == '.')) q++;
        if (q > vstart && *vstart >= '0' && *vstart <= '9') {
            size_t len = (size_t)(q - vstart);
            if (len >= ver_sz) len = ver_sz - 1;
            memcpy(ver, vstart, len);
            ver[len] = '\0';
            return q;
        }
        p = q;
    }
    return NULL;
}

/* chmod 空白 777 */
int sa_chmod_777(const char *text)
{
    const char *p = text;
    while ((p = sa_ifind(p, "chmod")) != NULL) {
        const char *q = p + 5;
        while (*q && sa_isspace_c(*q)) q++;
        if (sa_incmp(q, "777", 3) == 0 &&
            !isdigit((unsigned char)q[3]))
            return 1;
        p = q;
    }
    return 0;
}

/* chmod 空白 o+w */
int sa_chmod_ow(const char *text)
{
    const char *p = text;
    while ((p = sa_ifind(p, "chmod")) != NULL) {
        const char *q = p + 5;
        while (*q && sa_isspace_c(*q)) q++;
        if (sa_incmp(q, "o+w", 3) == 0) return 1;
        p = q;
    }
    return 0;
}

/* USER 空白 root 或 RUN 空白 useradd */
int sa_user_root(const char *text)
{
    const char *p = text;
    while ((p = sa_ifind(p, "user")) != NULL) {
        const char *q = p + 4;
        while (*q && sa_isspace_c(*q)) q++;
        if (sa_incmp(q, "root", 4) == 0 &&
            !isalnum((unsigned char)q[4]))
            return 1;
        p = q;
    }
    p = text;
    while ((p = sa_ifind(p, "run")) != NULL) {
        const char *q = p + 3;
        while (*q && sa_isspace_c(*q)) q++;
        if (sa_incmp(q, "useradd", 7) == 0 &&
            !isalnum((unsigned char)q[7]))
            return 1;
        p = q;
    }
    return 0;
}

/* SSLv2/SSLv3 / TLSv1.0 / TLSv1.1 / 裸 TLSv1（不含 TLSv1.2/1.3） */
int sa_ssl_tls(const char *text)
{
    const char *p = text;
    while ((p = sa_ifind(p, "sslv")) != NULL) {
        char c = tolower((unsigned char)p[4]);
        if ((c == '2' || c == '3') &&
            !isalnum((unsigned char)p[5]) && p[5] != '.')
            return 1;
        p = p + 4;
    }
    p = text;
    while ((p = sa_ifind(p, "tlsv1")) != NULL) {
        const char *q = p + 5;
        if (*q == '.') {
            if (q[1] == '0' || q[1] == '1') return 1;  /* TLSv1.0 / TLSv1.1 */
        } else if (!isalnum((unsigned char)*q)) {
            return 1;                                   /* 裸 TLSv1 */
        }
        p = q;
    }
    return 0;
}

/* 快速扫描：仅在 audit_type 为该 category（或 auto 全量）时启用 */
void sa_quick_scan(const char *target, const char *audit_type,
                          sa_list_t *list)
{
    static const char *T_CONFIG = "config";
    static const char *T_DEPS = "dependencies";
    static const char *T_PERM = "permissions";
    static const char *T_NET = "network";
    int is_auto = strcmp(audit_type, "auto") == 0;
    size_t qs = 0;
    char id[16];

#define SA_QS(cat, cond, sev, title, remed)                               \
    do {                                                                  \
        if ((is_auto || strcmp(audit_type, cat) == 0) && (cond)) {        \
            snprintf(id, sizeof(id), "qs-%zu", ++qs);                     \
            char d[SA_DESC_LEN];                                          \
            snprintf(d, sizeof(d), "Pattern detected: %s", title);        \
            sa_add(list, id, sev, cat, title, d, remed, NULL);            \
        }                                                                 \
    } while (0)

    SA_QS(T_CONFIG, sa_key_value(target, "password", 1, 30), "critical",
          "Hardcoded password in configuration",
          "Review and remediate the identified issue");
    SA_QS(T_CONFIG, sa_key_value(target, "api_key", 10, 128) ||
                    sa_key_value(target, "apikey", 10, 128) ||
                    sa_key_value(target, "api-key", 10, 128), "high",
          "Hardcoded API key detected",
          "Review and remediate the identified issue");
    SA_QS(T_CONFIG, sa_key_value(target, "secret", 1, 128), "high",
          "Hardcoded secret in configuration",
          "Review and remediate the identified issue");
    SA_QS(T_CONFIG, sa_bool_true(target, "debug"), "medium",
          "Debug mode enabled in production config",
          "Review and remediate the identified issue");
    SA_QS(T_CONFIG, sa_allowed_hosts(target), "high",
          "Wildcard ALLOWED_HOSTS — potential host header injection",
          "Review and remediate the identified issue");

    {
        char ver[32];
        if (is_auto || strcmp(audit_type, T_DEPS) == 0) {
            if (sa_pkg_version(target, "requests", ver, sizeof(ver)) &&
                ver[0] == '2' && ver[1] == '.') {
                /* 快速扫描：2.x 一律提示（静态审计再按版本精确判定） */
                snprintf(id, sizeof(id), "qs-%zu", ++qs);
                sa_add(list, id, "high", T_DEPS,
                       "Outdated requests library — potential CVE",
                       "Pattern detected: Outdated requests library — "
                       "potential CVE",
                       "Review and remediate the identified issue", NULL);
            }
            if (sa_pkg_version(target, "django", ver, sizeof(ver)) &&
                (ver[0] == '1' || ver[0] == '2') && ver[1] == '.') {
                snprintf(id, sizeof(id), "qs-%zu", ++qs);
                sa_add(list, id, "medium", T_DEPS,
                       "Older Django version — check for security patches",
                       "Pattern detected: Older Django version — check for "
                       "security patches",
                       "Review and remediate the identified issue", NULL);
            }
        }
    }

    SA_QS(T_PERM, sa_chmod_777(target), "high",
          "World-writable permissions (777) detected",
          "Review and remediate the identified issue");
    SA_QS(T_PERM, sa_chmod_ow(target), "medium",
          "World-writable permission added",
          "Review and remediate the identified issue");
    SA_QS(T_PERM, sa_user_root(target), "high",
          "Container running as root",
          "Review and remediate the identified issue");

    SA_QS(T_NET, sa_ifind(target, "0.0.0.0") != NULL, "medium",
          "Binding to all interfaces (0.0.0.0)",
          "Review and remediate the identified issue");
    SA_QS(T_NET, sa_ssl_tls(target), "high",
          "Deprecated SSL/TLS version detected",
          "Review and remediate the identified issue");
#undef SA_QS
}
