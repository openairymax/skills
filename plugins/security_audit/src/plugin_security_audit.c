// SPDX-FileCopyrightText: 2025-2026 SPHARX Ltd.
// SPDX-License-Identifier: AGPL-3.0-or-later OR Apache-2.0
/**
 * @file plugin_security_audit.c
 * @brief security_audit 技能插件（C 实现，真实逻辑）
 *
 * 对目标内容做安全审计（移植自 ecosystem/skills/src/security_audit.py）：
 *   1. 审计类型自动检测（config/dependencies/permissions/network/compliance）
 *   2. 正则式快速扫描（按类型过滤）：硬编码密钥、危险配置、权限、
 *      网络暴露、依赖版本等
 *   3. 逐行静态审计：HTTP/MD5/CORS/chmod/USER root/--privileged/TLS/telnet/ftp
 *   4. 已知漏洞依赖库映射（requests/urllib3/certifi/cryptography/jinja2/pyyaml
 *      + CVE），版本按数字分段比较
 *   5. 风险评分：critical×10+high×6+medium×3+low×1+info×0.5，×2 后 clamp [0,100]
 *   6. 去重、severity 排序、severity_threshold 过滤
 *   7. 输出 JSON：audit_type / framework / risk_score / risk_level /
 *      findings[] / summary / recommendations[]
 *
 * 按职责拆分为五件（0.1.21 G24）：本文件保留插件 ABI 与执行编排，
 * 扫描原语在 sa_util.c，快速扫描与模式谓词在 sa_pattern.c，逐行静态
 * 审计在 sa_audit.c，评分与摘要组装在 sa_report.c，共享声明在
 * sa_internal.h。
 *
 * 插件 ABI（遵循 agentrt/daemons/tool_d 插件域约定，见 plugin_service.h）：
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
#include "sa_internal.h"

#include <cjson/cJSON.h>

#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 插件 user_data：生命周期状态 */
typedef struct {
    char config_path[256];
    char loaded_at[32];
    unsigned long execute_count;
    int running;
} sa_user_data_t;

/* ==================== 元数据 ==================== */

static const plugin_metadata_t g_metadata = {
    .name = "security_audit",
    .version = "1.0.0",
    .author = "SPHARX",
    .description =
        "Security audit of configs, code and dependencies: pattern scanning, "
        "known-CVE mapping and risk scoring",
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
    if (!user_data) return -1;

    sa_user_data_t *ud = (sa_user_data_t *)calloc(1, sizeof(sa_user_data_t));
    if (!ud) return -1;

    if (config_path) {
        strncpy(ud->config_path, config_path, sizeof(ud->config_path) - 1);
    }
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
    sa_user_data_t *ud = (sa_user_data_t *)user_data;
    if (!ud) return -1;

    /* 自检：对内置样例执行一次真实审计，验证核心逻辑可用 */
    static const char sample[] =
        "USER root\n"
        "RUN chmod 777 /app/data\n"
        "requests==2.30.0\n";

    sa_list_t list;
    memset(&list, 0, sizeof(list));
    sa_quick_scan(sample, "auto", &list);
    sa_static_audit(sample, "auto", &list);
    if (list.count == 0) return -1;

    ud->running = 1;
    return 0;
}

int plugin_stop(void *user_data)
{
    sa_user_data_t *ud = (sa_user_data_t *)user_data;
    if (!ud) return -1;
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
 * 输入 JSON：{"target": "...", "audit_type": "auto",
 *             "framework": "owasp", "severity_threshold": "low"}
 * 输出 JSON：{"audit_type": "...", "framework": "...",
 *             "risk_score": N, "risk_level": "...",
 *             "findings": [...], "summary": "...",
 *             "recommendations": [...]}
 *
 * @param[in]  json_input  输入 JSON 字符串
 * @param[out] json_output 输出 JSON 字符串（cJSON malloc，由 tool_d
 *                         通过 AIRY_FREE 释放；POSIX 下即 free）
 * @return 0 成功，非 0 失败
 */
int plugin_execute(const char *json_input, char **json_output)
{
    if (!json_input || !json_output) return -1;
    *json_output = NULL;

    cJSON *root = cJSON_Parse(json_input);
    if (!root) return -1;

    cJSON *target_item = cJSON_GetObjectItem(root, "target");
    if (!cJSON_IsString(target_item)) {
        cJSON_Delete(root);
        return -1;
    }
    const char *target = target_item->valuestring;
    const char *s = target;
    while (*s && sa_isspace_c(*s)) s++;
    if (!*s) { /* 空白目标视为空输入 */
        cJSON_Delete(root);
        return -1;
    }

    cJSON *type_item = cJSON_GetObjectItem(root, "audit_type");
    const char *audit_type =
        cJSON_IsString(type_item) ? type_item->valuestring : "auto";
    static const char *valid_types[] = {"config", "dependencies",
                                        "permissions", "network",
                                        "compliance", "auto"};
    int type_ok = 0;
    for (size_t i = 0; i < sizeof(valid_types) / sizeof(valid_types[0]); i++) {
        if (sa_icmp(audit_type, valid_types[i]) == 0) { type_ok = 1; break; }
    }
    if (!type_ok) {
        cJSON_Delete(root);
        return -1;
    }

    cJSON *fw_item = cJSON_GetObjectItem(root, "framework");
    const char *framework =
        cJSON_IsString(fw_item) && fw_item->valuestring[0]
            ? fw_item->valuestring
            : "owasp";

    cJSON *thr_item = cJSON_GetObjectItem(root, "severity_threshold");
    const char *threshold = cJSON_IsString(thr_item) &&
                                    thr_item->valuestring[0]
                                ? thr_item->valuestring
                                : "low";

    /* auto → 自动检测审计类型 */
    if (strcmp(audit_type, "auto") == 0)
        audit_type = sa_detect_type(target);

    /* 1) 收集全部 findings */
    sa_list_t list;
    memset(&list, 0, sizeof(list));
    sa_quick_scan(target, audit_type, &list);
    sa_static_audit(target, audit_type, &list);

    /* 2) 去重 → 排序 → 阈值过滤 */
    sa_dedup(&list);
    sa_sort(&list);
    sa_filter(&list, threshold);

    /* 3) 评分与摘要 */
    double risk = sa_compute_risk(&list);
    const char *level = sa_risk_level(risk);
    char summary[512];
    sa_make_summary(summary, sizeof(summary), audit_type, &list, risk);

    /* 4) recommendations：去重的 remediation 列表 */
    char recs[SA_MAX_FINDINGS][SA_REMED_LEN];
    size_t nrecs = 0;
    for (size_t i = 0; i < list.count; i++) {
        const char *r = list.items[i].remediation;
        if (!r[0]) continue;
        int seen = 0;
        for (size_t j = 0; j < nrecs; j++) {
            if (strcmp(recs[j], r) == 0) { seen = 1; break; }
        }
        if (!seen) {
            strncpy(recs[nrecs++], r, SA_REMED_LEN - 1);
            if (nrecs >= SA_MAX_FINDINGS) break;
        }
    }

    /* 5) 输出 JSON */
    cJSON *out = cJSON_CreateObject();
    if (!out) {
        cJSON_Delete(root);
        return -1;
    }
    cJSON_AddStringToObject(out, "audit_type", audit_type);
    cJSON_AddStringToObject(out, "framework", framework);
    cJSON_AddNumberToObject(out, "risk_score", risk);
    cJSON_AddStringToObject(out, "risk_level", level);
    cJSON_AddStringToObject(out, "summary", summary);

    cJSON *arr = cJSON_AddArrayToObject(out, "findings");
    for (size_t i = 0; i < list.count; i++) {
        sa_finding_t *f = &list.items[i];
        cJSON *fj = cJSON_CreateObject();
        if (!fj) continue;
        cJSON_AddStringToObject(fj, "id", f->id);
        cJSON_AddStringToObject(fj, "severity", f->severity);
        cJSON_AddStringToObject(fj, "category", f->category);
        cJSON_AddStringToObject(fj, "title", f->title);
        cJSON_AddStringToObject(fj, "description", f->description);
        cJSON_AddStringToObject(fj, "remediation", f->remediation);
        if (f->cve_ref[0])
            cJSON_AddStringToObject(fj, "cve_ref", f->cve_ref);
        cJSON_AddItemToArray(arr, fj);
    }

    cJSON *rec_arr = cJSON_AddArrayToObject(out, "recommendations");
    for (size_t i = 0; i < nrecs; i++) {
        cJSON_AddItemToArray(rec_arr, cJSON_CreateString(recs[i]));
    }

    char *serialized = cJSON_PrintUnformatted(out);
    cJSON_Delete(out);
    cJSON_Delete(root);
    if (!serialized) return -1;

    *json_output = serialized;
    return 0;
}
