#include "AgentConfig.h"
#include <algorithm>
#include <fstream>
#include <sstream>

SOURCE_FILE("DaemonConfig.cpp");

namespace market {

using blood::u32;

static std::wstring trim(const std::wstring& s) {
    size_t b = s.find_first_not_of(L" \t\r\n");
    if (b == std::wstring::npos) return L"";
    size_t e = s.find_last_not_of(L" \t\r\n");
    return s.substr(b, e - b + 1);
}

// Windows paths in the XML use plain backslashes; only XML character entities are decoded.
static std::wstring unescape(const std::wstring& s) {
    std::wstring out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'&') {
            size_t semi = s.find(L';', i);
            if (semi != std::wstring::npos) {
                std::wstring entity = s.substr(i + 1, semi - i - 1);
                if (entity == L"amp") out.push_back(L'&');
                else if (entity == L"lt") out.push_back(L'<');
                else if (entity == L"gt") out.push_back(L'>');
                else if (entity == L"quot") out.push_back(L'"');
                else if (entity == L"apos") out.push_back(L'\'');
                else { out.append(s, i, semi - i + 1); }
                i = semi;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

static bool attr(const std::wstring& tag, const wchar_t* name, std::wstring* value) {
    std::wstring key = std::wstring(name) + L"=";
    size_t p = tag.find(key);
    if (p == std::wstring::npos) return false;
    size_t q = p + key.size();
    if (q >= tag.size() || (tag[q] != L'\'' && tag[q] != L'"')) return false;
    wchar_t quote = tag[q++];
    size_t e = tag.find(quote, q);
    if (e == std::wstring::npos) return false;
    *value = unescape(tag.substr(q, e - q));
    return true;
}

AgentConfig::AgentConfig() {}

bool AgentConfig::Load(const wchar_t* path) {
    if (path && path[0]) {
        file_ = path;
        std::wstring lower = file_;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
        if (lower.size() < 4 || lower.compare(lower.size() - 4, 4, L".xml") != 0) {
            file_ += L"\\marketagent.config.xml";
        }
    } else {
        file_ = L"marketagent.config.xml";
    }
    std::wifstream in(file_.c_str());
    if (!in.good()) return false;
    std::wstring line;
    while (std::getline(in, line)) {
        size_t p = line.find(L"<option");
        if (p == std::wstring::npos) continue;
        size_t e = line.find(L'>', p);
        if (e == std::wstring::npos) continue;
        std::wstring tag = line.substr(p, e - p + 1), name, value;
        if (attr(tag, L"name", &name) && attr(tag, L"value", &value)) {
            options_.push_back({name, value});
        }
    }
    in.close();
    if (options_.empty()) return false;

#define CFG(n) Get(L##n)
    rootPath_ = CFG("root-path");
    logPath_ = CFG("log-path");
    configPath_ = CFG("config-path");
    transactionLogPath_ = CFG("transaction-log-path");
    workerThread_ = _wtoi(CFG("worker-thread").c_str());
    maxWorldSessionCount_ = _wtoi(CFG("max-world-session-count").c_str());
    maxProxySessionCount_ = _wtoi(CFG("max-proxy-session-count").c_str());
    transactionTimeout_ = _wtoi(CFG("transaction-timeout").c_str());
    transactionHashCount_ = _wtoi(CFG("transaction-hash-count").c_str());
    dumpType_ = _wtoi(CFG("dump-type").c_str());
    serviceMode_ = _wtoi(CFG("service-mode").c_str());
    internalPort_ = _wtoi(CFG("internal-port").c_str());
    managePort_ = _wtoi(CFG("manage-port").c_str());
    worldPort_ = _wtoi(CFG("world-port").c_str());
    std::wstring pe = CFG("proxy-enable");
    proxyEnable_ = !pe.empty() && (pe[0] == L'y' || pe[0] == L'Y' || pe[0] == L'1' || pe[0] == L't' || pe[0] == L'T');
    proxyPort_ = _wtoi(CFG("proxy-port").c_str());
    postOfficeWid_ = _wtoi(CFG("postoffice-wid").c_str());
    postOfficeAddress_ = CFG("postoffice-address");
    postOfficePort_ = _wtoi(CFG("postoffice-port").c_str());
    cacheGateWid_ = _wtoi(CFG("cachegate-wid").c_str());
    cacheGateAddress_ = CFG("cachegate-address");
    cacheGatePort_ = _wtoi(CFG("cachegate-port").c_str());
    marketDealerWid_ = _wtoi(CFG("marketdealer-wid").c_str());
    marketDealerAddress_ = CFG("marketdealer-address");
    marketDealerPort_ = _wtoi(CFG("marketdealer-port").c_str());
    marketReaderWid_ = _wtoi(CFG("marketreader-wid").c_str());
    marketReaderAddress_ = CFG("marketreader-address");
    marketReaderPort_ = _wtoi(CFG("marketreader-port").c_str());
    agentId_ = _wtoi(CFG("agent-id").c_str());
#undef CFG
    return true;
}

std::wstring AgentConfig::Get(const wchar_t* name) const {
    for (const auto& o : options_) {
        if (_wcsicmp(o.name.c_str(), name) == 0) return o.value;
    }
    return L"";
}

void AgentConfig::PrintAll() const {
    // The original iterates a definition table; every section is logged at line 132,
    // integers at 141, booleans at 144, addresses at 148 and paths at 156.
    static const wchar_t* tag = L"marketagent config";
    struct Def { const wchar_t* name; int line; int kind; };  // kind: 0 section, 1 int, 2 bool, 3 address, 4 path
    static const Def defs[] = {
        {L"path", 132, 0}, {L"root-path", 156, 4}, {L"log-path", 156, 4},
        {L"config-path", 156, 4}, {L"transaction-log-path", 156, 4},
        {L"system configuration", 132, 0},
        {L"worker-thread", 141, 1}, {L"max-world-session-count", 141, 1},
        {L"max-proxy-session-count", 141, 1}, {L"transaction-timeout", 141, 1},
        {L"transaction-hash-count", 141, 1}, {L"dump-type", 141, 1},
        {L"service-mode", 141, 1},
        {L"marketagent network configuration", 132, 0},
        {L"internal-port", 141, 1}, {L"manage-port", 141, 1}, {L"world-port", 141, 1},
        {L"proxy-enable", 144, 2}, {L"proxy-port", 141, 1},
        {L"postoffice network configuration", 132, 0},
        {L"postoffice-wid", 141, 1}, {L"postoffice-address", 148, 3}, {L"postoffice-port", 141, 1},
        {L"cachegate network configuration", 132, 0},
        {L"cachegate-wid", 141, 1}, {L"cachegate-address", 148, 3}, {L"cachegate-port", 141, 1},
        {L"marketdealer network configuration", 132, 0},
        {L"marketdealer-wid", 141, 1}, {L"marketdealer-address", 148, 3}, {L"marketdealer-port", 141, 1},
        {L"marketreader network configuration", 132, 0},
        {L"marketreader-wid", 141, 1}, {L"marketreader-address", 148, 3}, {L"marketreader-port", 141, 1},
        {L"agent configuration", 132, 0}, {L"agent-id", 141, 1},
    };
    for (const Def& d : defs) {
        if (d.kind == 0) {
            blood::LogWrite(1, L"DaemonConfig.cpp", d.line, L"[%s], ==== %s ====", tag, d.name);
        } else if (d.kind == 1) {
            blood::LogWrite(1, L"DaemonConfig.cpp", d.line, L"[%s], %s : %d", tag, d.name,
                            static_cast<int>(_wtoi(Get(d.name).c_str())));
        } else {
            blood::LogWrite(1, L"DaemonConfig.cpp", d.line, L"[%s], %s : %s", tag, d.name,
                            Get(d.name).c_str());
        }
    }
}

} // namespace market
