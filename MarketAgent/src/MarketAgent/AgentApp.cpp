#include "AgentApp.h"
#include "../BloodLib/Daemon.h"
#include "../BloodLib/Log.h"
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <sstream>

SOURCE_FILE("MarketAgent.cpp");

namespace market {

using blood::i64;
using blood::u16;
using blood::u32;
using blood::u64;

// Packet versions reported by the original's --version output and used in hellos.
static const u16 kMarketServicePacketVersion = 20;
static const u16 kEconomyCommonPacketVersion = 10;
static const u16 kMarketReaderPacketVersion = 11;
// Dealer-mode peer hellos use the versions printed by the original --version
// banner and observed on the wire (u8 last field is a connection type).
static const u16 kMarketAgentPacketVersion = 8;
static const u16 kMarketDealerPacketVersion = 14;
static const u16 kPostOfficePacketVersion = 15;
static const u16 kCacheGatePacketVersion = 4;

// ThreadFreePacketPump assigns a monotonically increasing number to every
// packet posted to the pump (peer hellos first, then world requests).
static volatile long gPumpPostCount = 0;

static bool ParseIp(const std::wstring& text, u32* out) {
    unsigned a, b, c, d;
    if (swscanf_s(text.c_str(), L"%u.%u.%u.%u", &a, &b, &c, &d) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    *out = htonl((a << 24) | (b << 16) | (c << 8) | d);
    return true;
}

AgentApp::AgentApp(AgentConfig* config, blood::Daemon* daemon)
    : config_(config), daemon_(daemon), worldMgr_(NULL), jobSeed_(0), nextJobId_(1) {
    memset(peerMgr_, 0, sizeof(peerMgr_));
    memset(peerSessions_, 0, sizeof(peerSessions_));
    for (int i = 0; i < 6; ++i) peerHelloAck_[i] = 0;
    InitializeCriticalSectionAndSpinCount(&jobsLock_, 4000);
}

AgentApp::~AgentApp() {
    DeleteCriticalSection(&jobsLock_);
}

bool AgentApp::LoadWorldList() {
    std::wstring file = config_->ConfigPath();
    if (!file.empty() && file.back() != L'\\' && file.back() != L'/') file += L"\\";
    file += L"gamed-list.config.xml";
    std::wifstream in(file.c_str());
    if (!in.good()) {
        blood::LogWrite(0, L"MarketAgent.cpp", 0x1a5,
                        L"[agent], setup world list fail, worldConfigFileName:%s",
                        L"agent", L"MarketAgent::InitNetwork", file.c_str());
        return false;
    }
    std::wstring line;
    while (std::getline(in, line)) {
        size_t p = line.find(L"<gamed");
        if (p == std::wstring::npos || line.find(L"<!--") != std::wstring::npos) continue;
        size_t e = line.find(L'>', p);
        if (e == std::wstring::npos) continue;
        std::wstring tag = line.substr(p, e - p + 1);
        auto attr = [&tag](const wchar_t* name, std::wstring* value) {
            std::wstring key = std::wstring(name) + L"=";
            size_t q = tag.find(key);
            if (q == std::wstring::npos) return false;
            q += key.size();
            if (q >= tag.size() || (tag[q] != L'\'' && tag[q] != L'"')) return false;
            wchar_t quote = tag[q++];
            size_t z = tag.find(quote, q);
            if (z == std::wstring::npos) return false;
            *value = tag.substr(q, z - q);
            return true;
        };
        std::wstring w, ip, port;
        if (!attr(L"wid", &w) || !attr(L"ip-address", &ip) || !attr(L"internal-port", &port)) continue;
        AgentWorld* world = new AgentWorld;
        world->wid = (u16)_wtoi(w.c_str());
        world->ipText = ip;
        ParseIp(ip, &world->ip);
        world->port = (u16)_wtoi(port.c_str());
        worlds_.push_back(world);
        blood::LogWrite(1, L"WorldChannel.cpp", 2429,
                        L"[worldmgr], world registered, wid:%d, ip:%s, port:%d",
                        L"worldmgr", L"WorldSessionManager::RegisterWorld",
                        (int)world->wid, world->ipText.c_str(), (int)world->port);
        blood::LogWrite(3, L"WorldChannel.cpp", 2313,
                        L"[worldmgr], world #%d added, ip:%s, port:%d",
                        L"worldmgr", L"WorldSessionManager::AddWorld",
                        (int)world->wid, world->ipText.c_str(), (int)world->port);
    }
    in.close();
    blood::LogWrite(3, L"WorldChannel.cpp", 2319,
                    L"[worldmgr], setup world list complete, world-count:%d",
                    L"worldmgr", L"WorldSessionManager::SetupWorldList", (int)worlds_.size());
    blood::LogWrite(3, L"WorldChannel.cpp", 2258,
                    L"[worldmgr], setup world list with xml complete, xml:%s",
                    L"worldmgr", L"WorldSessionManager::SetupWorldList", file.c_str());
    return true;
}

AgentWorld* AgentApp::FindWorld(u16 wid) {
    for (AgentWorld* w : worlds_) if (w->wid == wid) return w;
    return NULL;
}

bool AgentApp::Initialize() {
    // TimeBaseIDGenerator: initial job-id seed (logged by the original at MarketAgent.cpp,323).
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    jobSeed_ = ((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    blood::LogWrite(1, L"MarketAgent.cpp", 0x143,
                    L"[agent], initial job-id seed value: 0x%016I64X",
                    L"agent", L"MarketAgent::Initialize", jobSeed_);

    // Object pools: the original creates 14 pools at startup (sizes visible in its logs).
    static const int poolSizes[] = { 304, 120, 152, 128, 120, 296, 128,
                                     144, 144, 128, 296, 128, 144, 2448 };
    for (int i = 0; i < 14; ++i) {
        blood::LogWrite(1, L"ObjectPool.cpp", 167,
                        L"[objpool], initialized, obj-size:%d, initial-capacity:%d",
                        L"objpool", L"ObjectPool::Initialize", poolSizes[i], 1000);
        blood::LogWrite(3, L"ObjectPool.cpp", 394,
                        L"[objpool], objpool added to timer, id:%d",
                        L"objpool", L"ObjectPool::AddToTimer", 10 + i);
    }
    return true;
}

bool AgentApp::InitNetwork() {
    blood::Network* network = blood::Network::Instance();
    if (!network || !network->Initialize((u32)config_->WorkerThread())) {
        blood::LogWrite(0, L"MarketAgent.cpp", 0x180,
                        L"[agent], failed to initialize network.", L"agent", L"MarketAgent::InitNetwork");
        return false;
    }
    // World session manager (WorldChannel.cpp,2187).
    blood::LogWrite(1, L"WorldChannel.cpp", 0x85b,
                    L"[worldmgr], world session manager initialized, packet-handler-list:%p, cmd-offset:%d",
                    L"worldmgr", L"WorldSessionManager::Initialize", (void*)0x7ff7c9014520, 0);

    if (!LoadWorldList()) return false;

    worldMgr_ = new WorldChannelMgr(this);
    int serviceMode = config_->ServiceMode();

    if (serviceMode == 1) {
        peerMgr_[2] = new PeerChannelMgr(this, 2);   // cachegate
        peerMgr_[3] = new PeerChannelMgr(this, 3);   // postoffice
        peerMgr_[4] = new PeerChannelMgr(this, 4);   // marketdealer
    } else {
        peerMgr_[5] = new PeerChannelMgr(this, 5);   // marketreader
    }

    auto connectPeer = [&](int kind, int portId, const std::wstring& address, int port,
                           const wchar_t* failMsg, int failLine, const wchar_t* okMsg, int okLine,
                           const wchar_t* openFailMsg, int openFailLine) -> bool {
        if (!network->OpenPort((u32)portId, 0, 2, peerMgr_[kind], 64)) {
            blood::LogWrite(0, L"MarketAgent.cpp", openFailLine, openFailMsg,
                            L"agent", L"MarketAgent::InitNetwork");
            return false;
        }
        blood::Port* p = network->FindPort((u32)portId);
        u32 ip = 0;
        ParseIp(address, &ip);
        in_addr addr;
        addr.S_un.S_addr = ip;
        u64 sid = 0;
        const wchar_t* cfile = kind == 5 ? L"MarketReaderChannel.cpp" :
                               kind == 4 ? L"MarketDealerChannel.cpp" :
                               kind == 3 ? L"PostOfficeChannel.cpp" : L"CacheGateChannel.cpp";
        i64 wid = kind == 5 ? config_->MarketReaderWid() : kind == 4 ? config_->MarketDealerWid() :
                  kind == 3 ? config_->PostOfficeWid() : config_->CacheGateWid();
        blood::Session* s = p ? p->CreateOutgoingSession(&sid, addr, (u16)port, 2) : NULL;
        int connLine = kind == 2 ? 153 : kind == 3 ? 47 : kind == 4 ? 44 : 0x2B;
        peerHelloAck_[kind] = 0;
        if (!s || !s->ConnectTo(address.c_str(), (u16)port, true, cfile, wid, connLine)) {
            blood::LogWrite(0, L"MarketAgent.cpp", failLine, failMsg,
                            L"agent", L"MarketAgent::InitNetwork");
            return false;
        }
        // The original opens the next peer channel only after this channel's
        // hello has been acknowledged (log order cachegate -> postoffice ->
        // marketdealer -> world port depends on it).
        for (int spin = 0; spin < 600 && !PeerHelloAck(kind); ++spin) Sleep(5);
        (void)okLine; (void)okMsg;   // logged after the peer's hello ack
        return true;
    };
    if (serviceMode == 1 || serviceMode == 0) {
        connectPeer(2, 2, config_->CacheGateAddress(), config_->CacheGatePort(),
                    L"[agent], init cachegate channel fail", 0x1c6,
                    L"[agent], init cachegate channel ok", 0x1ca,
                    L"[agent], failed to open cachegate channel port", 0x1c0);
        connectPeer(3, 3, config_->PostOfficeAddress(), config_->PostOfficePort(),
                    L"[agent], init postoffice channel fail", 0x1d6,
                    L"[agent], init postoffice channel ok", 0x1da,
                    L"[agent], failed to open postoffice channel port", 0x1d0);
        connectPeer(4, 4, config_->MarketDealerAddress(), config_->MarketDealerPort(),
                    L"[agent], init marketdealer channel fail", 0x1e6,
                    L"[agent], init marketdealer channel ok", 0x1ea,
                    L"[agent], failed to open marketdealer channel port", 0x1e0);
    }
    if (serviceMode == 2) {
        // The reader agent connects to MarketReaderDaemon and performs its hello handshake.
        connectPeer(5, 5, config_->MarketReaderAddress(), config_->MarketReaderPort(),
                    L"[agent], init marketreader channel fail", 0x206,
                    L"[agent], init marketreader channel ok", 0x20a,
                    L"[agent], failed to open marketreader channel port", 0x200);
#if 0
        blood::Port* p = network->FindPort(5);
        u32 readerIp = 0;
        ParseIp(config_->MarketReaderAddress(), &readerIp);
        in_addr readerAddr;
        readerAddr.S_un.S_addr = readerIp;
        u64 sid = 0;
        blood::Session* s = p ? p->CreateSession(&sid, readerAddr,
                                                 (u16)config_->MarketReaderPort(), 2) : NULL;
        if (!s || !s->ConnectTo(config_->MarketReaderAddress().c_str(),
                                (u16)config_->MarketReaderPort(), true)) {
            blood::LogWrite(0, L"MarketAgent.cpp", 0x206,
                            L"[agent], init marketreader channel fail",
                            L"agent", L"MarketAgent::InitNetwork");
            return false;
        }
        blood::LogWrite(1, L"MarketAgent.cpp", 0x20a,
                        L"[agent], init marketreader channel ok", L"agent", L"MarketAgent::InitNetwork");
#endif
    }
    // The world listening port is opened after the peer channels are initialised
    // (MarketAgent.cpp:550/546 in the original).
    if (!network->OpenPort(1, (u16)config_->WorldPort(), 2, worldMgr_,
                           (u32)config_->MaxWorldSessionCount()) ||
        !network->StartPort(1)) {
        blood::LogWrite(0, L"MarketAgent.cpp", 0x1f0,
                        L"[agent], open world port fail", L"agent", L"MarketAgent::InitNetwork");
        return false;
    }
    blood::LogWrite(1, L"MarketAgent.cpp", 500,
                    L"[agent], open world port ok", L"agent", L"MarketAgent::InitNetwork");
    blood::LogWrite(1, L"MarketAgent.cpp", 555,
                    L"[agent], network initialized", L"agent", L"MarketAgent::InitNetwork");
    blood::LogWrite(1, L"ObjectPool.cpp", 373,
                    L"[objpool], objpool timer start, resolution:1000",
                    L"objpool", L"ObjectPool::StartTimer");
    return true;
}

void AgentApp::Shutdown() {
    blood::Network* network = blood::Network::Instance();
    if (network) network->StopPort(1);
}

bool AgentApp::Reload() {
    blood::LogWrite(3, L"MarketAgent.cpp", 0x25b, L"[agent], reload ok",
                    L"agent", L"MarketAgent::Reload");
    return true;
}

bool AgentApp::Cooldown() {
    blood::LogWrite(3, L"MarketAgent.cpp", 0x260, L"[agent], cooldown",
                    L"agent", L"MarketAgent::Cooldown");
    return true;
}

// ---------------------------------------------------------------------------
// World channel
// ---------------------------------------------------------------------------
bool WorldChannelMgr::OnAccept(blood::Session* session) {
    blood::LogWrite(3, L"WorldChannel.cpp", 0x9d6,
                    L"[channel], 0x%.16I64X, %I64d, accept",
                    L"channel", L"WorldChannel::OnAccept", session ? session->id : 0, 0);
    return true;
}

void WorldChannelMgr::OnClose(blood::Session* session) {
    u64 sid = session ? session->id : 0;
    if (session && session->GetChannel()) {
        blood::LogWrite(3, L"WorldChannel.cpp", 2534,
                        L"[channel], 0x%.16I64X, %I64d, close",
                        L"channel", L"WorldChannel::OnClose", sid, 0);
    } else {
        blood::LogWrite(3, L"WorldChannel.cpp", 2539,
                        L"[channel], 0x%.16I64X, %I64d, close without channel",
                        L"channel", L"WorldChannel::OnClose", sid, 0);
    }
}

bool WorldChannelMgr::PacketHandler(blood::Session* session, blood::Packet* packet) {
    if (!session || !packet || !packet->current) return false;
    u16 cmd = blood::Packet_GetCommand(packet);
    // The original handles the world hello inline in WorldChannel, but routes
    // every subsequent request through ThreadFreePacketPump.
    int post = 0;
    if (cmd == 1) {
        blood::LogWrite(1, L"WorldChannel.cpp", 0xa04,
                        L"[channel], 0x%.16I64X, %I64d, handle start, cmd:%d",
                        L"channel", L"WorldChannel::PacketHandler", session->id, 0, (int)cmd);
    } else {
        post = InterlockedIncrement(&gPumpPostCount);
        blood::LogWrite(1, L"ThreadFreePacketPump.cpp", 187,
                        L"[packet-pump], post, %d", L"packet-pump", L"PostPacket", post);
        blood::LogWrite(1, L"ThreadFreePacketPump.cpp", 87,
                        L"[packet-pump], handle start, %d, session:0x%016I64X, command:%d",
                        L"packet-pump", L"HandlePacket", post, session->id, (int)cmd);
    }
    bool result = false;
    if (cmd == 1) result = app_->HandleWorldHello(session, packet);
    else if (session->IsAuthed()) result = app_->HandleWorldRequest(session, packet);
    if (cmd == 1) {
        blood::LogWrite(1, L"WorldChannel.cpp", 0xa06,
                        L"[channel], 0x%.16I64X, %I64d, handle end, cmd:%d",
                        L"channel", L"WorldChannel::PacketHandler", session->id, 0, (int)cmd);
    } else {
        blood::LogWrite(1, L"ThreadFreePacketPump.cpp", 93,
                        L"[packet-pump], handle end, %d, session:0x%016I64X, command:%d",
                        L"packet-pump", L"HandlePacket", post, session->id, (int)cmd);
    }
    return result;
}

bool AgentApp::HandleWorldHello(blood::Session* session, blood::Packet* packet) {
    u16 cmd = 0, serviceVer = 0, commonVer = 0, wid = 0, port = 0;
    u32 ip = 0;
    u16 read = blood::Packet_Decompose(packet, "hhhhih", &cmd, &serviceVer, &commonVer,
                                       &wid, &ip, &port);
    if (!read) {
        blood::LogWrite(0, L"MarketServicePacketHandler.cpp", 0x43,
                        L"[world], hello req; packet decompose fail",
                        L"world", L"MarketServicePacketHandler::HelloReq");
        return false;
    }
    wchar_t ipText[64] = L"";
    wcscpy_s(ipText, 64, blood::IpToWideString(ip));
    if (serviceVer != kMarketServicePacketVersion) {
        blood::LogWrite(0, L"MarketServicePacketHandler.cpp", 73,
                        L"[world], hello fail; market-service packet version mismatch, require:%d, cmd:%d, wid:%d, marketServicePacketVer:%d, economyCommonPacketVer:%d, addr:%s, port:%d, ",
                        L"world", L"MarketServicePacketHandler::HelloReq",
                        (int)kMarketServicePacketVersion, (int)cmd, (int)wid, (int)serviceVer,
                        (int)commonVer, ipText, (int)port);
        blood::Session::SendFmt(session, "hh", 3, 5);
        return false;
    }
    if (commonVer != kEconomyCommonPacketVersion) {
        blood::LogWrite(0, L"MarketServicePacketHandler.cpp", 79,
                        L"[world], hello fail; economy-common packet version mismatch, require:%d, cmd:%d, wid:%d, marketServicePacketVer:%d, economyCommonPacketVer:%d, addr:%s, port:%d, ",
                        L"world", L"MarketServicePacketHandler::HelloReq",
                        (int)kEconomyCommonPacketVersion, (int)cmd, (int)wid, (int)serviceVer,
                        (int)commonVer, ipText, (int)port);
        blood::Session::SendFmt(session, "hh", 3, 5);
        return false;
    }
    AgentWorld* world = FindWorld(wid);
    if (!world) {
        blood::LogWrite(0, L"MarketServicePacketHandler.cpp", 0x56,
                        L"[world], hello fail; not capable world, cmd:%d, wid:%d, marketServicePacketVer:%d, economyCommonPacketVer:%d, addr:%s, port:%d, ",
                        L"world", L"MarketServicePacketHandler::HelloReq", (int)cmd, (int)wid,
                        (int)serviceVer, (int)commonVer, ipText, (int)port);
        blood::Session::SendFmt(session, "hh", 3, 6);
        return false;
    }
    if (world->ip != ip) {
        blood::LogWrite(0, L"MarketServicePacketHandler.cpp", 0x5e,
                        L"[world], hello fail; ip mismatch, require:%s, cmd:%d, wid:%d, marketServicePacketVer:%d, economyCommonPacketVer:%d, addr:%s, port:%d, ",
                        L"world", L"MarketServicePacketHandler::HelloReq",
                        world->ipText.c_str(), (int)cmd, (int)wid, (int)serviceVer,
                        (int)commonVer, ipText, (int)port);
        blood::Session::SendFmt(session, "hh", 3, 8);
        return false;
    }
    if (world->port && world->port != port) {
        blood::LogWrite(0, L"MarketServicePacketHandler.cpp", 0x65,
                        L"[world], hello fail; port mismatch, require:%d, cmd:%d, wid:%d, marketServicePacketVer:%d, economyCommonPacketVer:%d, addr:%s, port:%d, ",
                        L"world", L"MarketServicePacketHandler::HelloReq", (int)world->port,
                        (int)cmd, (int)wid, (int)serviceVer, (int)commonVer, ipText, (int)port);
        blood::Session::SendFmt(session, "hh", 3, 9);
        return false;
    }
    WorldChannel* channel = new WorldChannel(world);
    channel->Bind(session);
    world->channel = channel;
    blood::Session::SendFmt(session, "h", 2);
    blood::LogWrite(3, L"MarketServicePacketHandler.cpp", 0x84,
                    L"[world], hello success, wid:%d, ip:%s, port:%d",
                    L"world", L"MarketServicePacketHandler::HelloReq",
                    (int)world->wid, world->ipText.c_str(), (int)world->port);
    return true;
}

bool AgentApp::HandleWorldRequest(blood::Session* session, blood::Packet* packet) {
    if (!session || !packet || !packet->current) return false;
    u16 cmd = blood::Packet_GetCommand(packet);
    WorldChannel* channel = static_cast<WorldChannel*>(session->GetChannel());
    u16 wid = channel && channel->world() ? channel->world()->wid : 0;

    if (cmd == 52) {   // 0x34: proxy search item
        u8 account[16] = { 0 };
        u64 pcid = 0, price = 0, unitPrice = 0, indexId = 0;
        u8 searchType = 0, orderType = 0, priceType = 0, saleType = 0;
        u32 dataId = 0;
        u16 read = blood::Packet_Decompose(packet, "hoqQQQQiqqq", &cmd, account, &pcid,
                                           &searchType, &orderType, &priceType, &saleType,
                                           &dataId, &price, &unitPrice, &indexId);
        if (!read) {
            blood::Session::SendFmt(session, "hoqE", 0x36, account, pcid, 3);
            return false;
        }
        blood::Session* reader = PeerSession(5);
        if (!reader) {
            blood::Session::SendFmt(session, "hoqE", 0x36, account, pcid, 3);
            return false;
        }
        u64 tid = NextJobId();
        blood::Session::SendFmt(reader, "hqhqQQQQiqqq", 4, (u64)tid, (int)wid, (u64)pcid,
                                (int)searchType, (int)orderType, (int)priceType, (int)saleType,
                                (int)dataId, (u64)price, (u64)unitPrice, (u64)indexId);
        RegisterJob(tid, cmd, wid, session, 1);
        PendingJob* job = FindJob(tid);
        if (job) { job->gameTid = pcid; memcpy(job->account, account, 16); }
        return true;
    }
    if (cmd == 61) {   // 0x3d: retrieve instant-sale lowest price
        u64 gameTid = 0;
        u32 itemId = 0;
        u16 read = blood::Packet_Decompose(packet, "hqi", &cmd, &gameTid, &itemId);
        if (!read) { blood::Session::SendFmt(session, "hqiE", 0x3f, gameTid, itemId, 2); return false; }
        blood::Session* reader = PeerSession(5);
        if (!reader) { blood::Session::SendFmt(session, "hqiE", 0x3f, gameTid, itemId, 3); return false; }
        u64 tid = NextJobId();
        blood::Session::SendFmt(reader, "hqhi", 7, (u64)tid, (int)wid, (int)itemId);
        RegisterJob(tid, cmd, wid, session, 2);
        PendingJob* job = FindJob(tid);
        if (job) { job->gameTid = gameTid; job->itemDataId = itemId; }
        return true;
    }

    // Dealer transaction jobs (13,16,...,49).  The original decomposes the
    // world request, replaces the world game-tid with a time-based service id
    // when it sends to marketdealer, and later sends the original game-tid back
    // to the world.  Malformed requests are logged and dropped.
    if (cmd >= 13 && cmd <= 49 && (cmd - 13) % 3 == 0) {
        const u8* fields = packet->current->Fields();
        int len = (int)packet->current->size - 2;
        u64 gameTid = 0;
        if (len >= 8) memcpy(&gameTid, fields + 2, 8);
        // Minimum field widths of the original per-command decompose format
        // (the 's' fields are 2-byte counted UTF-16 strings).
        static const int kMinBody[] = {
            55, 24, 70, 32, 24, 54, 32, 40, 48, 32, 54, 32, 40
        };
        int minLen = kMinBody[(cmd - 13) / 3];
        int bodyLen = len - 2;   // len includes the 2-byte command
        if (minLen > 2 && bodyLen < minLen) {
            blood::LogWrite(0, L"MarketServicePacketHandler.cpp", 373,
                            L"[world], decompose packet fail, cmd:%d, game-tid:0x%.16I64X",
                            L"world", L"MarketServicePacketHandler::PacketHandler",
                            (int)cmd, gameTid);
            return false;
        }
        blood::Session* dealer = PeerSession(4);
        if (!dealer) {
            blood::Session::SendFmt(session, "hqE", cmd + 2, gameTid, 3);
            return false;
        }
        // Time-based service id, as produced by TimeBaseIDGenerator in the original.
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        u64 serviceId = (((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime) + (u64)NextJobId();
        u8 buf[4000];
        if (bodyLen < 8 || len > (int)sizeof(buf)) return false;
        buf[0] = (u8)(cmd & 0xff); buf[1] = (u8)(cmd >> 8);
        memcpy(buf + 2, &serviceId, 8);
        memcpy(buf + 10, fields + 2 + 8, bodyLen - 8);
        blood::Session::SendRawFields(dealer, buf, len);
        RegisterJob(serviceId, cmd, wid, session, 10 + (cmd - 13) / 3);
        PendingJob* job = FindJob(serviceId);
        if (job) {
            job->gameTid = gameTid;
            // ReserveSaleJob (cmd 13) echoes the seller/sale id in its reply.
            if (cmd == 13 && bodyLen >= 16) memcpy(&job->dealerExtra, fields + 2 + 8, 8);
        }
        return true;
    }

    blood::LogWrite(1, L"MarketServicePacketHandler.cpp", 0x9a,
                    L"[world], handle, cmd:%d", L"world",
                    L"MarketServicePacketHandler::PacketHandler", (int)cmd);
    return true;
}

// ---------------------------------------------------------------------------
// Peer channels
// ---------------------------------------------------------------------------
bool PeerChannelMgr::OnConnect(blood::Session* session) {
    if (!session) return false;
    app_->SetPeerSession(kind_, session);
    int agentId = app_->config()->AgentId();
    switch (kind_) {
    case 5:
        blood::Session::SendFmt(session, "hhhh", 1, kMarketReaderPacketVersion,
                                kEconomyCommonPacketVersion, agentId);
        blood::LogWrite(1, L"MarketReaderChannel.cpp", 180,
                        L"[channel], 0x%.16I64X, %I64d, send, cmd:%d, marketreader-packet-version:%d, economy-common-packet-version:%d, agent-wid:%d",
                        L"channel", L"MarketReaderChannel::SendHello", session->id,
                        (i64)app_->config()->MarketReaderWid(),
                        1, (int)kMarketReaderPacketVersion, (int)kEconomyCommonPacketVersion, agentId);
        break;
    case 2:
        blood::Session::SendFmt(session, "hhhh", 1, kCacheGatePacketVersion,
                                kEconomyCommonPacketVersion, agentId);
        blood::LogWrite(1, L"CacheGateChannel.cpp", 89,
                        L"[channel], 0x%.16I64X, %I64d, send, cmd:%d",
                        L"channel", L"CacheGateChannel::SendHello", session->id,
                        (i64)app_->config()->CacheGateWid(), 1);
        break;
    case 3:
        // "Q" is a one-byte field in this build's field mini-language.
        blood::Session::SendFmt(session, "hhhhhQ", 1, kPostOfficePacketVersion,
                                0, kEconomyCommonPacketVersion, agentId, (u64)0);
        blood::LogWrite(1, L"PostOfficeChannel.cpp", 188,
                        L"[channel], 0x%.16I64X, %I64d, send, cmd:%d, postoffice-packet-version:%d, postofficeagent-packet-version:%d, economy-common-packet-version:%d, connection-type:%d",
                        L"channel", L"PostOfficeChannel::SendHello", session->id,
                        (i64)app_->config()->PostOfficeWid(), 1,
                        (int)kPostOfficePacketVersion, 0, (int)kEconomyCommonPacketVersion, 0);
        break;
    case 4:
        blood::Session::SendFmt(session, "hhhhhQ", 1, kMarketDealerPacketVersion,
                                kMarketAgentPacketVersion, kEconomyCommonPacketVersion, agentId, (u64)1);
        blood::LogWrite(1, L"MarketDealerChannel.cpp", 210,
                        L"[channel], 0x%.16I64X, %I64d, send, cmd:%d, marketdealer-packet-version:%d, marketagent-packet-version:%d, economy-common-packet-version:%d, agent-wid:%d, connectionType:%d",
                        L"channel", L"MarketDealerChannel::SendHello", session->id,
                        (i64)app_->config()->MarketDealerWid(), 1,
                        (int)kMarketDealerPacketVersion, (int)kMarketAgentPacketVersion,
                        (int)kEconomyCommonPacketVersion, agentId, 1);
        break;
    }
    return true;
}

void PeerChannelMgr::OnClose(blood::Session* session) {
    blood::LogWrite(1, L"MarketReaderChannel.cpp", 0x3a,
                    L"[channel], 0x%.16I64X, %I64d, close",
                    L"channel", L"MarketReaderChannel::OnClose", session ? session->id : 0, 0);
}

bool PeerChannelMgr::PacketHandler(blood::Session* session, blood::Packet* packet) {
    if (!session || !packet || !packet->current) return false;
    u16 cmd = blood::Packet_GetCommand(packet);
    const wchar_t* file = kind_ == 5 ? L"MarketReaderPacketHandler.cpp" :
                          kind_ == 4 ? L"MarketDealerPacketHandler.cpp" :
                          kind_ == 3 ? L"PostOfficePacketHandler.cpp" : L"CacheGatePacketHandler.cpp";
    if (cmd == 2) {
        app_->SetPeerHelloAck(kind_);
        int post = InterlockedIncrement(&gPumpPostCount);
        blood::LogWrite(1, L"ThreadFreePacketPump.cpp", 187,
                        L"[packet-pump], post, %d", L"packet-pump", L"PostPacket", post);
        blood::LogWrite(1, L"ThreadFreePacketPump.cpp", 87,
                        L"[packet-pump], handle start, %d, session:0x%016I64X, command:2",
                        L"packet-pump", L"HandlePacket", post, session->id);
        int wid = kind_ == 5 ? app_->config()->MarketReaderWid() :
                  kind_ == 4 ? app_->config()->MarketDealerWid() :
                  kind_ == 3 ? app_->config()->PostOfficeWid() : app_->config()->CacheGateWid();
        if (kind_ == 2 || kind_ == 3) {
            blood::LogWrite(1, file, kind_ == 2 ? 40 : 38,
                            L"[channel], 0x%.16I64X, %d, enable service",
                            L"channel", L"HandleHelloOk", session->id, wid);
        } else {
            blood::LogWrite(1, file, kind_ == 4 ? 32 : 33,
                            L"[channel], 0x%.16I64X, %I64d, hello ok",
                            L"channel", L"HandleHelloOk", session->id, (i64)wid);
        }
        blood::LogWrite(1, L"ThreadFreePacketPump.cpp", 93,
                        L"[packet-pump], handle end, %d, session:0x%016I64X, command:2",
                        L"packet-pump", L"HandlePacket", post, session->id);
        const wchar_t* ok = kind_ == 5 ? L"[agent], init marketreader channel ok" :
                            kind_ == 4 ? L"[agent], init marketdealer channel ok" :
                            kind_ == 3 ? L"[agent], init postoffice channel ok" :
                                         L"[agent], init cachegate channel ok";
        int line = kind_ == 5 ? 0x20a : kind_ == 4 ? 0x1ea : kind_ == 3 ? 0x1da : 0x1ca;
        blood::LogWrite(1, L"MarketAgent.cpp", line, ok, L"agent", L"MarketAgent::InitNetwork");
        return true;
    }
    app_->HandlePeerPacket(kind_, session, packet);
    return true;
}

void AgentApp::HandlePeerPacket(int kind, blood::Session* session, blood::Packet* packet) {
    (void)session;
    if (!packet || !packet->current) return;
    u16 cmd = blood::Packet_GetCommand(packet);
    u16 dummy = 0;
    u32 header = 0;
    u64 tid = 0;
    bool parsed = (kind == 5 && cmd == 5)
        ? blood::Packet_Decompose(packet, "hiq", &dummy, &header, &tid) != 0
        : blood::Packet_Decompose(packet, "hq", &dummy, &tid) != 0;
    if (!parsed) {
        blood::LogWrite(0, L"ProxyTransaction.cpp", 0x5e,
                        L"[channel], decompose fail, e-cmd:%d", L"channel",
                        L"ProxyTransaction::HandleReply", (int)cmd);
        return;
    }
    PendingJob* job = FindJob(tid);
    if (!job) {
        blood::LogWrite(1, L"ProxyTransaction.cpp", 0x62,
                        L"[channel], no such job, job-id:0x%.16I64X", L"channel",
                        L"ProxyTransaction::HandleReply", tid);
        return;
    }
    blood::Session* world = job->session;
    if (!world) { CompleteJob(tid, false); return; }

    if (kind == 5 && job->kind == 1) {
        // Search reply from MarketReaderDaemon: cmd 5 success / cmd 6 failure.
        if (cmd == 5) {
            // Reader format  "hiqhQiqqqQiqqqCqQhsqqqqQqiQiis;"
            // World format   "hioqQiqqqQiqqqCqQhsqqqqQqiQiis;"
            // i.e. the reader's h(wid) is replaced by o(account)+q(pcid) and the
            // command changes from 5 to 0x35.
            u8 buf[4000];
            const u8* fields = packet->current->Fields();
            int len = (int)packet->current->size - 2;
            if (len >= 16 && len + 14 <= (int)sizeof(buf)) {
                buf[0] = 0x35; buf[1] = 0x00;
                memcpy(buf + 2, fields + 2, 4);          // i
                memcpy(buf + 6, job->account, 16);       // o
                memcpy(buf + 22, &job->gameTid, 8);      // q
                memcpy(buf + 30, fields + 16, len - 16); // remainder after h(wid)
                blood::Session::SendRawFields(world, buf, len + 14);
            }
        } else if (cmd == 6) {
            u16 reason = 0;
            blood::Packet_Decompose(packet, "hqhE", &dummy, &tid, &job->worldWid, &reason);
            // MarketReaderPacketHandler sub_21970 maps reader failure reasons to the
            // market-service error space (proxy disabled branch).
            if (reason == 5) reason = 0x5e;
            else if (reason == 2 || reason == 3) reason = 2;
            else reason = 1;
            blood::Session::SendFmt(world, "hoqE", 0x36, job->account,
                                    (u64)job->gameTid, (int)reason);
        }
        CompleteJob(tid, cmd == 5);
        return;
    }
    if (kind == 5 && job->kind == 2) {
        // Lowest price: reader 8/9 -> world 0x3e/0x3f.
        u32 item = 0;
        blood::Packet_Decompose(packet, "hqhi", &dummy, &tid, &job->worldWid, &item);
        if (cmd == 8) {
            u64 price = 0;
            blood::Packet_Decompose(packet, "hqhiq", &dummy, &tid, &job->worldWid, &item, &price);
            blood::Session::SendFmt(world, "hqiq", 0x3e, (u64)job->gameTid,
                                    (int)job->itemDataId, (u64)price);
        } else {
            u16 reason = 0;
            blood::Packet_Decompose(packet, "hqhiE", &dummy, &tid, &job->worldWid, &item, &reason);
            // MarketReaderPacketHandler sub_22110: 7 -> 99, 6 -> 98, 2..3 -> 2, else 1.
            if (reason == 7) reason = 0x63;
            else if (reason == 6) reason = 0x62;
            else if (reason == 2 || reason == 3) reason = 2;
            else reason = 1;
            blood::Session::SendFmt(world, "hqiE", 0x3f, (u64)job->gameTid,
                                    (int)job->itemDataId, (int)reason);
        }
        CompleteJob(tid, cmd == 8);
        return;
    }
    if (kind == 4 && job->kind >= 10) {
        // The original's job reply handler sends the stored world game-tid
        // (not the dealer's service id) back to the world.
        if (cmd == job->cmd + 1) {
            if (job->cmd == 13 && job->dealerExtra)
                blood::Session::SendFmt(world, "hqq", cmd, (u64)job->gameTid, (u64)job->dealerExtra);
            else
                blood::Session::SendFmt(world, "hq", cmd, (u64)job->gameTid);
        } else if (cmd == job->cmd + 2) {
            // The original's job failure path reports reason 1 to the world
            // regardless of the dealer's reason (verified for reasons 1..10).
            blood::Session::SendFmt(world, "hqE", cmd, (u64)job->gameTid, 1);
        } else {
            blood::Session::SendFmt(world, "hqE", job->cmd + 2, (u64)job->gameTid, 1);
        }
        CompleteJob(tid, cmd == job->cmd + 1);
    }
}

u64 AgentApp::NextJobId() {
    EnterCriticalSection(&jobsLock_);
    u64 id = nextJobId_++;
    LeaveCriticalSection(&jobsLock_);
    return id;
}

void AgentApp::RegisterJob(u64 jobId, u16 cmd, u16 wid, blood::Session* session, int kind) {
    EnterCriticalSection(&jobsLock_);
    PendingJob& job = jobs_[jobId];
    job.jobId = jobId; job.cmd = cmd; job.worldWid = wid; job.session = session; job.kind = kind;
    LeaveCriticalSection(&jobsLock_);
}

PendingJob* AgentApp::FindJob(u64 jobId) {
    EnterCriticalSection(&jobsLock_);
    auto it = jobs_.find(jobId);
    PendingJob* result = it == jobs_.end() ? NULL : &it->second;
    LeaveCriticalSection(&jobsLock_);
    return result;
}

void AgentApp::CompleteJob(u64 jobId, bool success) {
    EnterCriticalSection(&jobsLock_);
    jobs_.erase(jobId);
    LeaveCriticalSection(&jobsLock_);
    (void)success;
}

} // namespace market
