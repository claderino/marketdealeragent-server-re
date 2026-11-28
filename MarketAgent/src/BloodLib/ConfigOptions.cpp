// BloodLib - the configuration definitions of market_readerd (original: the table next to
// DaemonConfig.cpp). Five group headers (offset -1) and ten options; the packed config prefix
// is 0x34 bytes.  Field order is the original XmlConfigDef binary layout.
#include "BloodLib.h"
#include "Daemon.h"
#include <stddef.h>

SOURCE_FILE("ConfigOptions.cpp");

namespace blood {

static_assert(offsetof(XmlConfigDef, offset) == 0x00, "XmlConfigDef ABI");
static_assert(offsetof(XmlConfigDef, name) == 0x08, "XmlConfigDef ABI");
static_assert(offsetof(XmlConfigDef, type) == 0x10, "XmlConfigDef ABI");
static_assert(offsetof(XmlConfigDef, flags) == 0x14, "XmlConfigDef ABI");
static_assert(offsetof(XmlConfigDef, description) == 0x20, "XmlConfigDef ABI");
static_assert(sizeof(XmlConfigDef) == 0x28, "XmlConfigDef ABI");

const XmlConfigDef kDaemonConfigDefs[15] = {
    { -1, L"", 0, 0, NULL, L"path" },
    {  0, L"log-path", 7, 1, NULL, L"full log path" },
    {  8, L"root-path", 7, 1, NULL, L"full root path" },
    { -1, L"", 0, 0, NULL, L"certification" },
    { 0x10, L"cert-file", 6, 1, NULL, L"certification file path" },
    { -1, L"", 0, 0, NULL, L"system configuration" },
    { 0x18, L"worker-thread", 1, 0, NULL, L"0 is system recommend" },
    { 0x1c, L"max-agent-session-count", 1, 0, NULL, L"0 is default" },
    { 0x20, L"dump-type", 1, 0, NULL, L"0: no dump, 1: minimal dump(default), 2: full dump" },
    { -1, L"", 0, 0, NULL, L"network configuration" },
    { 0x24, L"listen-port", 1, 0, NULL, L"daemon listen port" },
    { 0x28, L"manage-port", 1, 0, NULL, L"daemon debug port" },
    { -1, L"", 0, 0, NULL, L"economy service configuration" },
    { 0x2c, L"service-world-id", 1, 1, NULL, L"service world id" },
    { 0x30, L"max-search-count", 1, 0, L"8", L"max search count (default = 8)" },
};

} // namespace blood
