// BloodLib - load and print market_readerd.config.xml.
#include "BloodLib.h"
#include "Daemon.h"
#include <stdio.h>
#include <stddef.h>

SOURCE_FILE("DaemonConfig.cpp");

namespace blood {

static_assert(sizeof(DaemonConfigData) == 0x34, "packed config size");
static_assert(offsetof(DaemonConfigData, logPath) == 0x00, "packed config offset");
static_assert(offsetof(DaemonConfigData, rootPath) == 0x08, "packed config offset");
static_assert(offsetof(DaemonConfigData, certFile) == 0x10, "packed config offset");
static_assert(offsetof(DaemonConfigData, workerThread) == 0x18, "packed config offset");
static_assert(offsetof(DaemonConfigData, dumpType) == 0x20, "packed config offset");
static_assert(offsetof(DaemonConfigData, listenPort) == 0x24, "packed config offset");
static_assert(offsetof(DaemonConfigData, serviceWorldId) == 0x2c, "packed config offset");

namespace {
void* ConfigAlloc(size_t bytes) { return malloc(bytes); }
bool IsXmlFile(const wchar_t* path) {
    if (!path) return false;
    size_t n = wcslen(path);
    return n >= 4 && _wcsicmp(path + n - 4, L".xml") == 0;
}
}

DaemonConfig::DaemonConfig() : buffer_(NULL), data_(NULL) {}
DaemonConfig::~DaemonConfig() { free(buffer_); buffer_ = NULL; data_ = NULL; }

bool DaemonConfig::Load(const wchar_t* configPathOrFile, XmlReaderApi* xml) {
    wchar_t file[MAX_PATH];
    if (!configPathOrFile || !configPathOrFile[0]) {
        wcscpy_s(file, MAX_PATH, L"market_readerd.config.xml");
    } else if (IsXmlFile(configPathOrFile)) {
        wcscpy_s(file, MAX_PATH, configPathOrFile);
    } else {
        swprintf_s(file, MAX_PATH, L"%s\\%s", configPathOrFile, L"market_readerd.config.xml");
    }

    XmlReaderApi local;
    memset(&local, 0, sizeof(local));
    if (!xml || !xml->IsOpen()) {
        if (!XmlReader_Open(&local)) {
            LOG0(0, 0x26, L"[config], cannot load xml reader library, file: %s",
                 L"config", L"DaemonConfig::Load", (DWORD)ERROR_MOD_NOT_FOUND, file);
            Sleep(5000);
            return false;
        }
        xml = &local;
    }
    const wchar_t* loaded = L"";
    if (!XmlReader_CheckVersion(*xml, &loaded)) {
        LOG(0, 0x2a, L"[config], xml reader check version failed, file: %s, required: %s, loaded: %s, platform binary:%d",
            L"config", L"DaemonConfig::Load", L"XmlReader_sv64.dll", kXmlReaderRequiredVersion,
            loaded, 0);
        Sleep(5000);
        if (local.IsOpen()) XmlReader_Close(&local);
        return false;
    }
    IXmlReader* reader = xml->CreateXmlReader();
    if (!reader) {
        LOG0(0, 0x30, L"[config], cannot load xml reader library, file: %s",
             L"config", L"DaemonConfig::Load", (DWORD)ERROR_NOT_ENOUGH_MEMORY, file);
        if (local.IsOpen()) XmlReader_Close(&local);
        return false;
    }
    if (!reader->Init(NULL, NULL, 0)) {
        LOG0(0, 0x33, L"[config], xml reader library initialize failed.",
             L"config", L"DaemonConfig::Load", (DWORD)ERROR_INVALID_PARAMETER);
        xml->DestroyXmlReader(reader);
        if (local.IsOpen()) XmlReader_Close(&local);
        return false;
    }
    IXmlConfigReader* cfg = xml->CreateXmlConfigReader(reader);
    if (!cfg) {
        LOG0(0, 0x3a, L"[config], cannot create xml config, file: %s",
             L"config", L"DaemonConfig::Load", (DWORD)ERROR_NOT_ENOUGH_MEMORY, file);
        xml->DestroyXmlReader(reader);
        if (local.IsOpen()) XmlReader_Close(&local);
        return false;
    }
    if (!cfg->SetDefinitions(kDaemonConfigDefs, kDaemonConfigDefCount, ConfigAlloc, kDaemonConfigSize)) {
        const wchar_t* err = cfg->GetError();
        LOG(0, 0x40, L"[config], xml config library initialize failed, file: %s, error: %s",
            L"config", L"DaemonConfig::Load", file, err ? err : L"");
        xml->DestroyXmlConfigReader(cfg);
        xml->DestroyXmlReader(reader);
        if (local.IsOpen()) XmlReader_Close(&local);
        Sleep(5000);
        return false;
    }
    void* packed = cfg->LoadConfig(file, L"market_readerd", 0);
    if (!packed) {
        const wchar_t* err = cfg->GetError();
        LOG(0, 0x49, L"[config], cannot load config, file: %s, error: %s",
            L"config", L"DaemonConfig::Load", file, err ? err : L"");
        xml->DestroyXmlConfigReader(cfg);
        xml->DestroyXmlReader(reader);
        if (local.IsOpen()) XmlReader_Close(&local);
        Sleep(5000);
        return false;
    }

    free(buffer_);
    buffer_ = packed;
    data_ = (DaemonConfigData*)packed;
    CrashHandler_Init(LogPath() ? LogPath() : L".\\log\\", DumpType());
    xml->DestroyXmlConfigReader(cfg);
    xml->DestroyXmlReader(reader);
    if (local.IsOpen()) XmlReader_Close(&local);
    return true;
}

void DaemonConfig::PrintAll() {
    if (!data_) return;
    const char* base = (const char*)data_;
    for (int i = 0; i < kDaemonConfigDefCount; ++i) {
        const XmlConfigDef& def = kDaemonConfigDefs[i];
        if (def.offset < 0) {
            LOG(1, 132, L"[%s], ==== %s ====", L"config",
                def.description ? def.description : L"");
            continue;
        }
        const void* value = base + def.offset;
        if (def.type >= 1 && def.type <= 5) {
            if (def.type == 2 || def.type == 5)
                LOG(1, 141, L"[%s], %s : %I64d", L"config", def.name, *(const unsigned long long*)value);
            else
                LOG(1, 141, L"[%s], %s : %d", L"config", def.name, *(const int*)value);
        } else {
            const wchar_t* text = *(const wchar_t* const*)value;
            const int line = (def.name && _wcsicmp(def.name, L"cert-file") == 0) ? 164 : 156;
            LOG(1, line, L"[%s], %s : %s", L"config", def.name, text ? text : L"");
        }
    }
}

const wchar_t* DaemonConfig::RootPath() const { return data_ ? data_->rootPath : NULL; }
const wchar_t* DaemonConfig::DataPath() const { return NULL; }
const wchar_t* DaemonConfig::CertFile() const { return data_ ? data_->certFile : NULL; }
const wchar_t* DaemonConfig::LogPath() const { return data_ ? data_->logPath : NULL; }
const wchar_t* DaemonConfig::ConfigPath() const { return NULL; }
const wchar_t* DaemonConfig::TransactionLogPath() const { return NULL; }
int DaemonConfig::WorkerThread() const { return data_ ? data_->workerThread : 0; }
int DaemonConfig::MaxAgentSessionCount() const { return data_ ? data_->maxAgentSessionCount : 0; }
int DaemonConfig::DumpType() const { return data_ ? data_->dumpType : 0; }
int DaemonConfig::ListenPort() const { return data_ ? data_->listenPort : 0; }
int DaemonConfig::ManagePort() const { return data_ ? data_->managePort : 0; }
int DaemonConfig::ServiceWorldId() const { return data_ ? data_->serviceWorldId : 0; }
int DaemonConfig::MaxSearchCount() const { return data_ ? data_->maxSearchCount : 0; }

} // namespace blood
