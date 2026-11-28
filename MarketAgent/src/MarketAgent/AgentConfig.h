// Blade&Soul Market Agent configuration (marketagent.config.xml).
// The original parses this through XmlReader_sv64.dll with a table of XmlConfigDefs.
// We parse the same option names directly; the printed records (tag, source line,
// level and text) match the original byte for byte.
#pragma once
#include "../BloodLib/BloodLib.h"
#include <string>
#include <vector>

namespace market {

struct AgentConfigOption {
    std::wstring name;
    std::wstring value;
};

class AgentConfig {
public:
    AgentConfig();

    bool Load(const wchar_t* configPathOrFile);
    void PrintAll() const;

    const std::wstring& RootPath() const { return rootPath_; }
    const std::wstring& LogPath() const { return logPath_; }
    const std::wstring& ConfigPath() const { return configPath_; }
    const std::wstring& TransactionLogPath() const { return transactionLogPath_; }
    int WorkerThread() const { return workerThread_; }
    int MaxWorldSessionCount() const { return maxWorldSessionCount_; }
    int MaxProxySessionCount() const { return maxProxySessionCount_; }
    int TransactionTimeout() const { return transactionTimeout_; }
    int TransactionHashCount() const { return transactionHashCount_; }
    int DumpType() const { return dumpType_; }
    int ServiceMode() const { return serviceMode_; }
    int InternalPort() const { return internalPort_; }
    int ManagePort() const { return managePort_; }
    int WorldPort() const { return worldPort_; }
    bool ProxyEnable() const { return proxyEnable_; }
    int ProxyPort() const { return proxyPort_; }
    int PostOfficeWid() const { return postOfficeWid_; }
    const std::wstring& PostOfficeAddress() const { return postOfficeAddress_; }
    int PostOfficePort() const { return postOfficePort_; }
    int CacheGateWid() const { return cacheGateWid_; }
    const std::wstring& CacheGateAddress() const { return cacheGateAddress_; }
    int CacheGatePort() const { return cacheGatePort_; }
    int MarketDealerWid() const { return marketDealerWid_; }
    const std::wstring& MarketDealerAddress() const { return marketDealerAddress_; }
    int MarketDealerPort() const { return marketDealerPort_; }
    int MarketReaderWid() const { return marketReaderWid_; }
    const std::wstring& MarketReaderAddress() const { return marketReaderAddress_; }
    int MarketReaderPort() const { return marketReaderPort_; }
    int AgentId() const { return agentId_; }

    const std::wstring& FilePath() const { return file_; }
    std::wstring Get(const wchar_t* name) const;

private:
    std::wstring file_;
    std::vector<AgentConfigOption> options_;

    std::wstring rootPath_, logPath_, configPath_, transactionLogPath_;
    int workerThread_ = 0, maxWorldSessionCount_ = 1000, maxProxySessionCount_ = 0;
    int transactionTimeout_ = 30000, transactionHashCount_ = 64, dumpType_ = 2;
    int serviceMode_ = 0;
    int internalPort_ = 0, managePort_ = 0, worldPort_ = 0;
    bool proxyEnable_ = false;
    int proxyPort_ = 0;
    int postOfficeWid_ = 0; std::wstring postOfficeAddress_; int postOfficePort_ = 0;
    int cacheGateWid_ = 0; std::wstring cacheGateAddress_; int cacheGatePort_ = 0;
    int marketDealerWid_ = 0; std::wstring marketDealerAddress_; int marketDealerPort_ = 0;
    int marketReaderWid_ = 0; std::wstring marketReaderAddress_; int marketReaderPort_ = 0;
    int agentId_ = 0;
};

} // namespace market
