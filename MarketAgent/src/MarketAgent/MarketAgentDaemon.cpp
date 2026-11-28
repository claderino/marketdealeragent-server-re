// Blade&Soul Market Agent - process entry point and life cycle.
// Original: MarketAgent\MarketAgent.cpp + source\Daemon.cpp (version 0.0.210.380).
#include "../BloodLib/Daemon.h"
#include "../BloodLib/Log.h"
#include "../BloodLib/Network.h"
#include "../BloodLib/XmlReader.h"
#include "AgentConfig.h"
#include "AgentApp.h"

SOURCE_FILE("MarketAgent.cpp");

namespace market {

using blood::u16;

class MarketAgentDaemon : public blood::Daemon {
public:
    MarketAgentDaemon() : logFile_(NULL), app_(NULL) {}
    ~MarketAgentDaemon() override { shutdown(); }

    const wchar_t* GetServiceName() override { return L"BnS MarketA"; }
    const wchar_t* GetLogTag() override { return L"marketA"; }
    const wchar_t* GetName() override { return L"MarketAgent"; }
    const wchar_t* GetDescription() override { return L"Blade&Soul Market Agent"; }
    int GetTimerInterval() override { return 1000; }
    int GetTimerMaxTime() override { return 30; }
    int GetWorkerThreadCount() override { return 0; }

    bool initLog() override;
    bool initialize() override;
    bool initNetwork() override;
    bool onStart() override;
    void shutdown() override;
    bool reload(const wchar_t* what, int kind) override;
    bool cooldown() override;
    void setStatus(int status) override;

private:
    AgentConfig config_;
    blood::LogFile* logFile_;
    AgentApp* app_;
};

void MarketAgentDaemon::setStatus(int status) {
    blood::Console* console = GetConsole();
    if (console) console->SetState(status);
}

bool MarketAgentDaemon::initLog() {
    if (!config_.Load(ConfigPath())) {
        blood::LogWrite(0, L"MarketAgent.cpp", 0xC0,
                        L"[agent], failed to load config", L"agent", L"MarketAgent::initLog");
        return false;
    }
    if (!config_.RootPath().empty()) SetCurrentDirectoryW(config_.RootPath().c_str());
    logFile_ = new blood::LogFile(GetLogTag(), config_.LogPath().c_str(),
                                 StartTime(), GetCurrentProcessId());
    blood::Log* log = GetLog();
    // The transaction log is set up before the window console becomes a log medium,
    // so its notice record is in the file but not in the window (as in the original).
    if (log && !log->AddMedia(logFile_)) return false;
    blood::LogWrite(3, L"TransactionJob.cpp", 434, L"[tranjob],setup transaction log",
                    L"tranjob", L"TransactionJob::SetupTransactionLog");
    blood::LogMedia* consoleMedia = dynamic_cast<blood::LogMedia*>(GetConsole());
    if (log && consoleMedia && !log->AddMedia(consoleMedia)) return false;
    blood::CrashHandler_Init(config_.LogPath().c_str(), config_.DumpType());
    return true;
}

bool MarketAgentDaemon::initialize() {
    config_.PrintAll();
    if (config_.ServiceMode() != 1 && config_.ServiceMode() != 2) {
        blood::LogWrite(0, L"MarketAgent.cpp", 0x137,
                        L"[agent], initialize service mode fail, servicemode:%d",
                        L"agent", L"MarketAgent::initialize", config_.ServiceMode());
        return false;
    }
    app_ = new AgentApp(&config_, this);
    return app_->Initialize();
}

bool MarketAgentDaemon::initNetwork() {
    return app_ && app_->InitNetwork();
}

bool MarketAgentDaemon::onStart() {
    // MarketAgent.cpp:0x236-0x244 chooses the console title from service-mode.
    wchar_t title[128];
    switch (config_.ServiceMode()) {
    case 1: swprintf_s(title, 128, L"Blade&Soul Market Dealer Agent %s", Version()); break;
    case 2: swprintf_s(title, 128, L"Blade&Soul Market Reader Agent %s", Version()); break;
    default: swprintf_s(title, 128, L"Blade&Soul Market Agent %s", Version()); break;
    }
    if (GetConsole()) GetConsole()->SetTitle(title);
    blood::LogWrite(1, L"MarketAgent.cpp", 582, L"[agent], ready",
                    L"agent", L"MarketAgent::onStart");
    return true;
}

void MarketAgentDaemon::shutdown() {
    if (app_) {
        blood::LogWrite(3, L"MarketAgent.cpp", 0x248, L"[agent], shutdown",
                        L"agent", L"MarketAgent::shutdown");
        app_->Shutdown();
        delete app_;
        app_ = NULL;
    }
    blood::Network* network = blood::Network::Instance();
    if (network) network->Finalize();
    delete logFile_;
    logFile_ = NULL;
}

bool MarketAgentDaemon::reload(const wchar_t* what, int kind) {
    return app_ && app_->Reload();
}

bool MarketAgentDaemon::cooldown() {
    return app_ && app_->Cooldown();
}

} // namespace market

int wmain(int argc, wchar_t** argv) {
    market::MarketAgentDaemon* daemon = new market::MarketAgentDaemon();
    for (int i = 1; i < argc; ++i) {
        if (argv[i] && _wcsicmp(argv[i], L"--version") == 0) {
            wprintf(L"%s\n", L"Blade&Soul Market Agent");
            // The original prints its own agent service version first and the
            // fixed PlatformBinary version second (verified against the
            // byte-identical production EXE's --version output).
            wprintf(L"MarketAgent service %s / PlatformBinary server %s\n",
                    L"0.0.210.380", L"0.0.210.359");
            wprintf(L"packet economycommon %d.0\n", 10);
            wprintf(L"packet postoffice %d.0\n", 15);
            wprintf(L"packet marketdealer %d.0\n", 14);
            wprintf(L"packet marketreader %d.0\n", 11);
            wprintf(L"packet marketagent %d.0\n", 8);
            wprintf(L"packet marketservice %d.0\n", 20);
            wprintf(L"packet cachegate %d.0\n", 4);
            wprintf(L"packet cacheeconomy %d.0\n", 15);
            wprintf(L"packet marketsearchservice %d.0\n", 8);
            wprintf(L"packet proxyservice %d.0\n", 1);
            wprintf(L"lib xmlreader %s.0\n", L"13");
            return 0;
        }
    }
    return blood::DaemonMain(daemon, argc, argv);
}
