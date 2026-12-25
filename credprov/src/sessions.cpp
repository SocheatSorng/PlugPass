#include "sessions.h"

#include <windows.h>
#include <wtsapi32.h>

#ifdef PLUGPASS_TESTHOOKS
#include <atomic>
#endif

#pragma comment(lib, "wtsapi32.lib")

namespace
{
const USHORT kProtocolRdp = 2;  // WTSClientProtocolType: 0 = the PC's own screen, 2 = Remote Desktop

bool IsRemote(DWORD session, bool& remote)
{
    LPWSTR data = nullptr;
    DWORD bytes = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSClientProtocolType, &data, &bytes))
    {
        return false;
    }
    bool ok = data && bytes >= sizeof(USHORT);
    if (ok)
    {
        remote = *reinterpret_cast<const USHORT*>(data) == kProtocolRdp;
    }
    WTSFreeMemory(data);
    return ok;
}
}  // namespace

Sessions LookAtSessions()
{
#ifdef PLUGPASS_TESTHOOKS
    // Test build only: PLUGPASS_TEST_SESSIONS has one letter per look (the last repeats).
    wchar_t looks[16] = {};
    DWORD n = GetEnvironmentVariableW(L"PLUGPASS_TEST_SESSIONS", looks, 16);
    if (n > 0 && n < 16)
    {
        static std::atomic<DWORD> next(0);
        DWORD i = next++;
        switch (looks[i < n ? i : n - 1])
        {
            case L'n':
                return Sessions::None;
            case L'a':
                return Sessions::Away;
            case L'r':
                return Sessions::Remote;
            default:
                return Sessions::Unknown;
        }
    }
    // With a stand-in drive, tests never depend on who is signed in to this PC.
    if (GetEnvironmentVariableW(L"PLUGPASS_KEY_DIR", nullptr, 0) > 0)
    {
        return Sessions::None;
    }
#endif
    // Only the sign-in screen on the PC's own display may offer the tile. A locked session left behind by
    // a remote connection can have a sign-in screen of its own that nobody sees.
    DWORD console = WTSGetActiveConsoleSessionId();  // 0xFFFFFFFF while the screen changes sessions
    DWORD own = 0;
    if (console == 0xFFFFFFFF || !ProcessIdToSessionId(GetCurrentProcessId(), &own))
    {
        return Sessions::Unknown;
    }
    PWTS_SESSION_INFOW list = nullptr;
    DWORD count = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &list, &count))
    {
        return Sessions::Unknown;
    }
    bool away = false, unknown = own != console, inUse = false;
    for (DWORD i = 0; i < count; i++)
    {
        const WTS_SESSION_INFOW& s = list[i];
        if (s.SessionId == 0)
        {
            continue;  // Windows services: never a person
        }
        if (s.State == WTSDisconnected)
        {
            away = true;
        }
        else if (s.State == WTSActive || s.State == WTSConnected || s.State == WTSConnectQuery || s.State == WTSShadow)
        {
            bool remote = false;
            bool ok = IsRemote(s.SessionId, remote);
            inUse = inUse || remote;
            // In use, not on the PC's display and not (yet) reported as remote: the protocol can read as
            // "local" while a connection is being set up. The next look settles it.
            unknown = unknown || !ok || (!remote && s.SessionId != console);
        }
    }
    WTSFreeMemory(list);
    return inUse ? Sessions::Remote : unknown ? Sessions::Unknown : away ? Sessions::Away : Sessions::None;
}
