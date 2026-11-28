// Blade&Soul Market Agent application logic (original: Source\MarketAgent.cpp,
// WorldChannel.cpp, the peer channels, ProxyTransaction and the transaction jobs).
#pragma once
#include "../BloodLib/BloodLib.h"
#include "../BloodLib/Channel.h"
#include "../BloodLib/Network.h"
#include "../BloodLib/Timer.h"
#include "AgentConfig.h"
#include <map>
#include <string>
#include <vector>

namespace blood { class Daemon; }

namespace market {

using blood::u8;
using blood::u16;
using blood::u32;
using blood::u64;

class AgentApp;
struct AgentWorld;

class WorldChannel : public blood::Channel {
public:
    explicit WorldChannel(AgentWorld* world) : world_(world) {}
    u64 GetChannelValue() override { return 0; }
    AgentWorld* world() const { return world_; }
private:
    AgentWorld* world_;
};

struct AgentWorld {
    u16 wid = 0;
    u32 ip = 0;                 // network byte order
    std::wstring ipText;
    u16 port = 0;
    WorldChannel* channel = NULL;
};

// Port handler of the world-facing port (port id 1).
class WorldChannelMgr : public blood::ChannelManager {
public:
    explicit WorldChannelMgr(AgentApp* app) : app_(app) {}
    bool OnAccept(blood::Session* session) override;
    void OnClose(blood::Session* session) override;
    bool PacketHandler(blood::Session* session, blood::Packet* packet) override;
private:
    AgentApp* app_;
};

// Port handler of an outgoing peer channel.
class PeerChannelMgr : public blood::ChannelManager {
public:
    PeerChannelMgr(AgentApp* app, int kind) : app_(app), kind_(kind) {}
    bool OnConnect(blood::Session* session) override;
    void OnClose(blood::Session* session) override;
    bool PacketHandler(blood::Session* session, blood::Packet* packet) override;
private:
    AgentApp* app_;
    int kind_;   // 2 cachegate, 3 postoffice, 4 marketdealer, 5 marketreader
};

// A pending transaction: job-id -> requesting world session.
struct PendingJob {
    u64 jobId = 0;
    u16 cmd = 0;
    u16 worldWid = 0;
    blood::Session* session = NULL;
    u64 deadline = 0;
    int kind = 0;   // 1 search, 2 lowest, 3.. dealer jobs
    u64 gameTid = 0;
    u64 dealerExtra = 0;   // job-specific field echoed in the world reply (e.g. sale-id)
    u32 itemDataId = 0;
    u8 account[16] = { 0 };
};

class AgentApp {
public:
    AgentApp(AgentConfig* config, blood::Daemon* daemon);
    ~AgentApp();

    bool Initialize();
    bool InitNetwork();
    void Shutdown();
    bool Reload();
    bool Cooldown();

    AgentConfig* config() const { return config_; }
    blood::Daemon* daemon() const { return daemon_; }
    const std::vector<AgentWorld*>& worlds() const { return worlds_; }
    AgentWorld* FindWorld(u16 wid);
    bool LoadWorldList();

    // Called by WorldChannelMgr.
    bool HandleWorldHello(blood::Session* session, blood::Packet* packet);
    bool HandleWorldRequest(blood::Session* session, blood::Packet* packet);

    // Called by PeerChannelMgr.
    void HandlePeerPacket(int kind, blood::Session* session, blood::Packet* packet);

    void RegisterJob(u64 jobId, u16 cmd, u16 wid, blood::Session* session, int kind);
    PendingJob* FindJob(u64 jobId);
    void CompleteJob(u64 jobId, bool success);

    blood::Port* PortById(u32 id) { return blood::Network::Instance()->FindPort(id); }
    void SetPeerSession(int kind, blood::Session* session) { peerSessions_[kind] = session; }
    blood::Session* PeerSession(int kind) const { return peerSessions_[kind]; }
    void SetPeerHelloAck(int kind) { peerHelloAck_[kind] = true; }
    bool PeerHelloAck(int kind) const { return peerHelloAck_[kind] != 0; }
    u64 NextJobId();

private:
    AgentConfig* config_;
    blood::Daemon* daemon_;
    std::vector<AgentWorld*> worlds_;
    WorldChannelMgr* worldMgr_;
    PeerChannelMgr* peerMgr_[6];
    blood::Session* peerSessions_[6];
    volatile long peerHelloAck_[6];
    u64 jobSeed_;
    u64 nextJobId_;
    std::map<u64, PendingJob> jobs_;
    CRITICAL_SECTION jobsLock_;
};

} // namespace market
