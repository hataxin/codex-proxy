#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <initializer_list>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "PolicyEngine.hpp"
#include "RuntimeLog.hpp"

namespace codex_proxy {

struct UpstreamEndpoint {
    std::string host = "127.0.0.1";
    int port = 7890;
    std::string protocol = "socks5";
    std::string username;
    std::string password;

    bool HasCredentials() const {
        return !username.empty() || !password.empty();
    }
};

struct VirtualIpSettings {
    bool enabled = true;
    std::string cidr = "198.18.0.0/15";
};

struct IoTimeouts {
    int connectMs = 5000;
    int sendMs = 5000;
    int recvMs = 5000;

    int BudgetMs() const {
        const int64_t total = int64_t(connectMs) + sendMs + recvMs;
        return static_cast<int>((std::min)(total, int64_t((std::numeric_limits<int>::max)())));
    }
};

struct DesktopIntegration {
    bool chromiumProxyArgs = true;
};

class RuntimeConfig {
public:
    UpstreamEndpoint proxy;
    VirtualIpSettings fakeIp;
    IoTimeouts timeouts;
    PolicyEngine policy;
    DesktopIntegration desktop;

    bool trafficLogging = false;
    bool diagnosticsIpProbe = false;
    std::string uiLoadNotify = "once";
    std::string buildVersion = "1.0.0";

    bool childInjection = true;
    std::string childInjectionMode = "filtered";
    std::vector<std::string> childInjectionExclude;
    std::vector<std::string> targetProcesses;

    static RuntimeConfig& Instance() {
        static RuntimeConfig s_instance;
        return s_instance;
    }

    bool MatchesTargetProcess(std::string_view processName) const {
        return targetProcesses.empty() || ContainsPattern(processName, targetProcesses);
    }

    bool IsChildExcluded(std::string_view processName) const {
        return ContainsPattern(processName, childInjectionExclude);
    }

    bool ShouldInjectChild(std::string_view processName) const {
        if (IsChildExcluded(processName)) return false;
        if (PolicyEngine::Lowercase(childInjectionMode) == "inherit") return true;
        return MatchesTargetProcess(processName);
    }

    bool Load(const std::string& fileName = "config.json") {
        const auto priorLevel = RuntimeLog::CurrentLevel();
        try {
            const std::vector<std::string> searchList = BuildSearchPaths(fileName);
            std::ifstream stream;
            std::string chosenPath;
            for (const auto& path : searchList) {
                stream.open(path);
                if (stream.is_open()) {
                    chosenPath = path;
                    break;
                }
                stream.clear();
            }
            if (!stream.is_open()) {
                RuntimeLog::Error("配置文件打开失败: " + fileName);
                return false;
            }

            const nlohmann::json doc = nlohmann::json::parse(stream);
            RuntimeConfig next;
            next.ApplyJson(doc, chosenPath);
            *this = std::move(next);
            return true;
        } catch (const std::exception& ex) {
            RuntimeLog::SetLevel(priorLevel);
            RuntimeLog::Error(std::string("配置解析异常: ") + ex.what());
            return false;
        }
    }

private:
    using Json = nlohmann::json;

    static bool ContainsPattern(std::string_view name, const std::vector<std::string>& patterns) {
        if (patterns.empty()) return false;
        const auto lower = PolicyEngine::Lowercase(name);
        return std::any_of(patterns.begin(), patterns.end(), [&](const auto& pattern) {
            return !pattern.empty() && lower.find(PolicyEngine::Lowercase(pattern)) != lower.npos;
        });
    }

    static const Json& Section(const Json& obj, const char* key) {
        static const auto empty = Json::object();
        const auto it = obj.find(key);
        return it != obj.end() && it->is_object() ? *it : empty;
    }

    static std::string Choice(const Json& obj, const char* key, std::initializer_list<const char*> options) {
        const auto raw = CleanLower(obj.value(key, ""), *options.begin());
        return std::find(options.begin(), options.end(), raw) != options.end() ? raw : *options.begin();
    }

    static bool IsAbsoluteWindowsPath(std::string_view path) {
        if (path.size() >= 2 && std::isalpha(static_cast<unsigned char>(path[0])) && path[1] == ':') {
            return true;
        }
        return path.size() >= 2 &&
               ((path[0] == '\\' && path[1] == '\\') || (path[0] == '/' && path[1] == '/'));
    }

    static std::vector<std::string> BuildSearchPaths(const std::string& fileName) {
        std::vector<std::string> paths;
        if (IsAbsoluteWindowsPath(fileName)) return {fileName};
        char envBuf[MAX_PATH] = {};
        const DWORD envLen = GetEnvironmentVariableA("CODEX_PROXY_CONFIG", envBuf, MAX_PATH);
        if (envLen > 0 && envLen < MAX_PATH) {
            paths.emplace_back(envBuf, envLen);
        }
        const std::string dllDir = RuntimeLog::CurrentDllDirectory();
        if (!dllDir.empty()) {
            paths.push_back(dllDir + "\\" + fileName);
        }
        paths.push_back(fileName);
        return paths;
    }

    static std::string CleanLower(std::string_view raw, std::string_view fallback) {
        const std::string s = PolicyEngine::Lowercase(PolicyEngine::Trim(raw));
        return s.empty() ? std::string(fallback) : s;
    }

    static std::vector<std::string> Strings(const Json& obj, const char* key) {
        std::vector<std::string> values;
        const auto it = obj.find(key);
        if (it != obj.end() && it->is_array()) {
            for (const auto& value : *it) if (value.is_string()) values.push_back(value.get<std::string>());
        }
        return values;
    }

    static int ReadNumber(const Json& obj, const char* key, int min, int max, int fallback) {
        const auto it = obj.find(key);
        if (it == obj.end()) return fallback;
        if (it->is_number_integer() && *it >= min && *it <= max) return it->get<int>();
        RuntimeLog::Warn(std::string("配置: ") + key + " 无效，回退为 " + std::to_string(fallback));
        return fallback;
    }

    void ReadPolicy(const Json& pr) {
        const auto ports = pr.find("allowed_ports");
        if (ports != pr.end() && ports->is_array()) {
            std::vector<uint16_t> valid;
            for (const auto& item : *ports) {
                if (item.is_number_integer() && item >= 1 && item <= 65535) valid.push_back(item.get<uint16_t>());
            }
            // Only a genuinely empty list means "allow all".
            if (ports->empty() || !valid.empty()) policy.allowedPorts = std::move(valid);
            else RuntimeLog::Warn("配置: allowed_ports 无有效端口，保留默认值");
        }
        policy.dnsMode = Choice(pr, "dns_mode", {"direct", "proxy"});
        policy.ipv6Mode = Choice(pr, "ipv6_mode", {"proxy", "direct", "block"});
        policy.udpMode = Choice(pr, "udp_mode", {"auto", "block", "direct", "proxy"});
        policy.udpFallback = Choice(pr, "udp_fallback", {"block", "direct"});

        const auto& rt = Section(pr, "routing");
        auto& routing = policy.routing;
        routing.enabled = rt.value("enabled", true);
        routing.priorityMode = Choice(rt, "priority_mode", {"order", "number"});
        routing.defaultAction = Choice(rt, "default_action", {"proxy", "direct"});
        routing.bypassPrivateNetworks = rt.value("use_default_private", true);
        const auto rules = rt.find("rules");
        if (rules == rt.end() || !rules->is_array()) return;
        for (const auto& rawRule : *rules) {
            if (!rawRule.is_object()) continue;
            RouteRuleSpec spec;
            spec.name = rawRule.value("name", std::string{});
            spec.enabled = rawRule.value("enabled", true);
            spec.action = rawRule.value("action", std::string("proxy"));
            spec.priority = rawRule.value("priority", 0);
            spec.cidrsV4 = Strings(rawRule, "ip_cidrs_v4");
            spec.cidrsV6 = Strings(rawRule, "ip_cidrs_v6");
            spec.domains = Strings(rawRule, "domains");
            spec.ports = Strings(rawRule, "ports");
            spec.protocols = Strings(rawRule, "protocols");
            auto invalid = [&](const char* key, const auto& values) {
                auto it = rawRule.find(key);
                return it != rawRule.end() && (!it->is_array() || (!it->empty() && values.empty()));
            };
            if (invalid("ports", spec.ports) || invalid("protocols", spec.protocols)) {
                RuntimeLog::Warn("路由策略: 忽略无有效端口或协议的规则 " + spec.name);
                continue;
            }
            routing.entries.push_back(std::move(spec));
        }
    }

    void ApplyJson(const Json& doc, const std::string& resolvedPath) {
        buildVersion = std::string(PolicyEngine::Trim(doc.value("_version", std::string("1.0.0"))));
        if (buildVersion.empty()) buildVersion = "1.0.0";

        const std::string levelRaw = doc.value("log_level", std::string("info"));
        if (!RuntimeLog::ConfigureLevel(levelRaw)) {
            RuntimeLog::SetLevel(LogSeverity::Info);
            RuntimeLog::Warn("配置: log_level 无效(" + levelRaw + ")，回退为 info");
        }
        if (!resolvedPath.empty()) {
            RuntimeLog::Info("配置来源: " + resolvedPath);
        }

        const auto& p = Section(doc, "proxy");
        proxy.host = PolicyEngine::Trim(p.value("host", "127.0.0.1"));
        proxy.port = ReadNumber(p, "port", 0, 65535, 7890);
        proxy.protocol = CleanLower(p.value("type", "socks5"), "socks5");
        proxy.username = p.value(p.contains("username") ? "username" : "user", "");
        proxy.password = p.value(p.contains("password") ? "password" : "pass", "");
        if (proxy.protocol == "https") {
            RuntimeLog::Warn("配置: proxy.type=https 按 HTTP CONNECT 处理，建议直接写 http");
            proxy.protocol = "http";
        }
        if (proxy.protocol != "socks5" && proxy.protocol != "http") {
            RuntimeLog::Warn("配置: proxy.type 无效(" + proxy.protocol + ")，回退为 socks5");
            proxy.protocol = "socks5";
        }
        if (proxy.host.empty()) {
            proxy.host = "127.0.0.1";
        }

        const auto& fake = Section(doc, "fake_ip");
        fakeIp.enabled = fake.value("enabled", true);
        fakeIp.cidr = fake.value("cidr", "198.18.0.0/15");
        const auto& t = Section(doc, "timeout");
        timeouts.connectMs = ReadNumber(t, "connect", 1, INT_MAX, 5000);
        timeouts.sendMs = ReadNumber(t, "send", 1, INT_MAX, 5000);
        timeouts.recvMs = ReadNumber(t, "recv", 1, INT_MAX, 5000);

        const auto& d = Section(doc, "diagnostics");
        diagnosticsIpProbe = d.value("ip_probe", d.value("agent_ip_probe", false));
        uiLoadNotify = Choice(Section(doc, "ui"), "load_notify", {"once", "none", "messagebox", "message_box"});
        if (uiLoadNotify == "message_box") uiLoadNotify = "messagebox";
        desktop.chromiumProxyArgs = Section(doc, "desktop").value("chromium_proxy_args", true);

        ReadPolicy(Section(doc, "proxy_rules"));
        policy.Compile();

        trafficLogging = doc.value("traffic_logging", false);
        childInjection = doc.value("child_injection", true);
        childInjectionMode = Choice(doc, "child_injection_mode", {"filtered", "inherit"});
        childInjectionExclude = Strings(doc, "child_injection_exclude");
        targetProcesses = Strings(doc, "target_processes");

        const auto effUdp = ResolveUdpDisposition(policy.udpMode, proxy.protocol, policy.udpFallback);
        RuntimeLog::Info(
            "配置就绪: upstream=" + proxy.protocol + "://" + proxy.host + ":" + std::to_string(proxy.port) +
            (proxy.HasCredentials() ? " (auth)" : "") +
            ", fake_ip=" + std::string(fakeIp.enabled ? "on" : "off") +
            ", udp=" + policy.udpMode + "->" + UdpDispositionLabel(effUdp) +
            ", child_inject=" + std::string(childInjection ? childInjectionMode : "off") +
            ", targets=" + std::to_string(targetProcesses.size()) +
            ", rules_compiled(v4=" + std::to_string(policy.stats.validV4) +
            ",v6=" + std::to_string(policy.stats.validV6) +
            ",ports=" + std::to_string(policy.stats.validPorts) +
            ",skipped=" + std::to_string(policy.stats.TotalSkipped()) + ")");
    }
};

} // namespace codex_proxy
