using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;

namespace PlugPass
{
    // Saved logins for the extension, over one long-running native messaging port
    // (chrome.runtime.connectNative): the PIN is asked once, then the session stays unlocked until
    // the extension sends logins.lock, the drive goes away, or the port (and this process) closes.
    // Nothing unlocked is ever written to disk.
    //
    // Requests (origin added by the service worker from sender.origin, never by the page):
    //   { type: "logins.list", origin, seq }        -> { status: "ok", seq, accounts: [ { id, username } ] }
    //   { type: "logins.fill", origin, login, seq } -> { status: "ok", seq, username, password }
    //   { type: "logins.lock", seq }                -> { status: "ok", seq }
    // Errors: { status: "error", seq, name, message, fallback: false }.
    internal sealed class LoginSession
    {
        internal const string Prefix = "logins.";

        internal const int WatchMs = 1000;

        private readonly object _sync = new object();
        private byte[] _keyId;   // the unlocked drive key's ID; null = locked
        private int _generation; // bumped by every Lock(), so an unlock that raced with one is dropped
        private Timer _watch;
        private int _checking;

        internal bool IsUnlocked
        {
            get
            {
                lock (_sync)
                {
                    return _keyId != null;
                }
            }
        }

        internal void Lock()
        {
            lock (_sync)
            {
                _keyId = null;
                _generation++;
            }
        }

        // Every second while unlocked: forget the unlock if the key drive is gone (or is another
        // drive), or if Windows is locked. Pulling and re-plugging the same drive therefore asks for
        // the PIN again.
        internal void StartWatching(Func<string> findDrive, Func<bool> isSessionLocked)
        {
            _watch = new Timer(delegate { Check(findDrive, isSessionLocked); }, null, WatchMs, WatchMs);
        }

        private void Check(Func<string> findDrive, Func<bool> isSessionLocked)
        {
            if (Interlocked.Exchange(ref _checking, 1) == 1)
            {
                return;
            }
            try
            {
                byte[] current;
                lock (_sync)
                {
                    current = _keyId;
                }
                if (current == null)
                {
                    return;
                }
                bool keep = false;
                try
                {
                    string root = findDrive();
                    KeyFile kf = root == null ? null : KeyFile.Open(root);
                    keep = kf != null && Bytes.FixedTimeEquals(kf.KeyId, current) && !isSessionLocked();
                }
                catch (Exception)
                {
                    keep = false; // when in doubt, lock
                }
                if (!keep)
                {
                    Lock();
                }
            }
            finally
            {
                Interlocked.Exchange(ref _checking, 0);
            }
        }

        internal Dictionary<string, object> Handle(Dictionary<string, object> req, IPinPrompt prompt, Func<string> findDrive)
        {
            Dictionary<string, object> reply = HandleInner(req, prompt, findDrive);
            object seq;
            if (req.TryGetValue("seq", out seq) && seq is int)
            {
                reply["seq"] = seq;
            }
            return reply;
        }

        private Dictionary<string, object> HandleInner(Dictionary<string, object> req, IPinPrompt prompt, Func<string> findDrive)
        {
            string type = Json.Str(req, "type");
            if (type == "logins.lock")
            {
                Lock();
                return Ok();
            }
            if (type != "logins.list" && type != "logins.fill")
            {
                return Error("NotSupportedError", "Unknown request.");
            }
            string origin = Json.Str(req, "origin");
            if (!IsFillOrigin(origin))
            {
                return Error("SecurityError", "PlugPass fills logins only on secure (https) pages.");
            }
            Dictionary<string, object> error = EnsureUnlocked(origin, prompt, findDrive);
            if (error != null)
            {
                return error;
            }
            List<LoginEntry> logins = SpikeLogins.Load();
            if (logins == null)
            {
                return Error("NotReadableError", "The saved logins can't be read.");
            }
            if (type == "logins.list")
            {
                List<object> accounts = new List<object>();
                foreach (LoginEntry e in logins)
                {
                    if (string.Equals(e.Origin, origin, StringComparison.Ordinal))
                    {
                        Dictionary<string, object> a = new Dictionary<string, object>();
                        a["id"] = e.Id;
                        a["username"] = e.Username;
                        accounts.Add(a);
                    }
                }
                Dictionary<string, object> r = Ok();
                r["accounts"] = accounts;
                return r;
            }
            string id = Json.Str(req, "login");
            foreach (LoginEntry e in logins)
            {
                if (id != null && e.Id == id && string.Equals(e.Origin, origin, StringComparison.Ordinal))
                {
                    Dictionary<string, object> r = Ok();
                    r["username"] = e.Username;
                    r["password"] = e.Password;
                    return r;
                }
            }
            return Error("NotFoundError", "No saved login for this site.");
        }

        // Unlocked and the same drive still there: nothing to ask. Otherwise the PIN, once.
        private Dictionary<string, object> EnsureUnlocked(string origin, IPinPrompt prompt, Func<string> findDrive)
        {
            Dictionary<string, object> error;
            KeyFile kf = Authenticator.FindKey(findDrive, out error);
            if (kf == null)
            {
                Lock();
                return Error("NotAllowedError", (string)error["message"]);
            }
            byte[] current;
            int generation;
            lock (_sync)
            {
                current = _keyId;
                generation = _generation;
            }
            if (current != null && Bytes.FixedTimeEquals(current, kf.KeyId))
            {
                return null;
            }
            Lock();
            generation++;
            using (KeyLock held = KeyLock.Acquire(LockTimeoutMs))
            {
                if (held == null)
                {
                    return Error("NotAllowedError", "Another PlugPass window is still open.");
                }
                string host = new Uri(origin).Host;
                if (!Authenticator.UnlockWithPin(kf, false, host, prompt, out error))
                {
                    return Error("NotAllowedError", (string)error["message"]);
                }
            }
            if (kf.Payload != null && kf.Payload.Master != null)
            {
                Array.Clear(kf.Payload.Master, 0, kf.Payload.Master.Length); // the spike doesn't need it
            }
            lock (_sync)
            {
                if (_generation != generation)
                {
                    return Error("NotAllowedError", "The PlugPass drive was removed or the PC was locked.");
                }
                _keyId = (byte[])kf.KeyId.Clone();
            }
            return null;
        }

        private const int LockTimeoutMs = 3 * 60 * 1000;

        // An exact https origin ("https://host[:port]", lower case, nothing else). The test build also
        // takes http://localhost and http://127.0.0.1 for the local test pages.
        internal static bool IsFillOrigin(string origin)
        {
            if (Authenticator.OriginHost(origin) != null)
            {
                return true;
            }
#if TESTHOOKS
            Uri u;
            if (!string.IsNullOrEmpty(origin) && Uri.TryCreate(origin, UriKind.Absolute, out u) && u.Scheme == Uri.UriSchemeHttp
                && (u.Host == "localhost" || u.Host == "127.0.0.1") && string.IsNullOrEmpty(u.UserInfo)
                && string.Equals(origin, u.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal))
            {
                return true;
            }
#endif
            return false;
        }

        private static Dictionary<string, object> Ok()
        {
            Dictionary<string, object> r = new Dictionary<string, object>();
            r["status"] = "ok";
            return r;
        }

        private static Dictionary<string, object> Error(string name, string message)
        {
            return Authenticator.Error(name, message, false);
        }
    }

    // Is this Windows session locked (lock screen)? WTSQuerySessionInformation(WTSSessionInfoEx):
    // SessionFlags 0 = WTS_SESSIONSTATE_LOCK. Unknown answers count as "not locked"; the drive check
    // still applies.
    internal static class WindowsSession
    {
        private const int WTSSessionInfoEx = 25;
        private const int SessionStateLock = 0;

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSQuerySessionInformationW(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytes);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);

        internal static bool IsLocked()
        {
            IntPtr buffer;
            int bytes;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, -1, WTSSessionInfoEx, out buffer, out bytes))
            {
                return false;
            }
            try
            {
                // WTSINFOEXW: Level (4), padding (4: the union holds LARGE_INTEGERs, so it is 8-byte
                // aligned on 32- and 64-bit), then WTSINFOEX_LEVEL1_W: SessionId (4) at 8, SessionState
                // (4) at 12, SessionFlags (4) at 16. Checked on Windows 10 22H2.
                return bytes >= 20 && Marshal.ReadInt32(buffer, 0) == 1 && Marshal.ReadInt32(buffer, 16) == SessionStateLock;
            }
            finally
            {
                WTSFreeMemory(buffer);
            }
        }
    }
}
