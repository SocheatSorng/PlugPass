using System;
using System.Collections.Generic;
using System.IO;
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
        private readonly Func<string> _findDrive;
        private readonly Func<bool> _isSessionLocked;
        private byte[] _keyId;   // the unlocked drive key's ID; null = locked
        private Timer _watch;
        private SessionEvents _events;
        private int _locks; // how many times Lock() ran; guarded by _sync
        private int _checking;

        internal LoginSession(Func<string> findDrive, Func<bool> isSessionLocked)
        {
            _findDrive = findDrive;
            _isSessionLocked = isSessionLocked;
        }

        // Forgets the unlock, and counts the lock: an unlock that was in progress (PIN window open,
        // PBKDF2 running) when a lock happened is thrown away instead of kept (EnsureUnlocked).
        internal void Lock()
        {
            lock (_sync)
            {
                _keyId = null;
                _locks++;
            }
        }

        private byte[] UnlockedKeyId()
        {
            lock (_sync)
            {
                return _keyId;
            }
        }

        // Windows' own lock / sign-out / disconnect notices forget the unlock the moment they happen
        // (SessionEvents), however short the lock. On top of that, every second while unlocked: forget
        // the unlock if the key drive is gone (or is another drive), or if Windows is locked. Pulling
        // and re-plugging the same drive therefore asks for the PIN again. Every reply also re-checks
        // (StillUnlocked).
        internal void StartWatching()
        {
            _events = SessionEvents.Start(Lock);
            _watch = new Timer(delegate { Check(); }, null, WatchMs, WatchMs);
        }

#if TESTHOOKS
        // Test build only: when this file appears, post the session notice it holds (a number) to the
        // notification window, then delete the file.
        internal void TestSessionEventsFrom(string path)
        {
            _testEvents = new Timer(delegate
            {
                try
                {
                    if (File.Exists(path))
                    {
                        string what = File.ReadAllText(path).Trim();
                        File.Delete(path);
                        _events.TestPost(what);
                    }
                }
                catch (Exception)
                {
                    // retried on the next tick
                }
            }, null, 50, 50);
        }

        private Timer _testEvents;
#endif

        private void Check()
        {
            if (Interlocked.Exchange(ref _checking, 1) == 1)
            {
                return;
            }
            try
            {
                if (UnlockedKeyId() != null && !StillUnlocked())
                {
                    Lock();
                }
            }
            finally
            {
                Interlocked.Exchange(ref _checking, 0);
            }
        }

        // The unlocked key's drive is plugged in and Windows isn't locked. Reads the key file without
        // KeyLock: a half-written file only makes this answer false (locks), never true.
        private bool StillUnlocked()
        {
            byte[] current = UnlockedKeyId();
            // Without Windows' lock notices a short lock could go unseen: then never stay unlocked.
            if (current == null || _events == null || !_events.Registered)
            {
                return false;
            }
            try
            {
                string root = _findDrive();
                KeyFile kf = root == null ? null : KeyFile.Open(root);
                return kf != null && Bytes.FixedTimeEquals(kf.KeyId, current) && !_isSessionLocked();
            }
            catch (Exception)
            {
                return false; // when in doubt, lock
            }
        }

        internal Dictionary<string, object> Handle(Dictionary<string, object> req, IPinPrompt prompt)
        {
            Dictionary<string, object> reply = HandleInner(req, prompt);
            object seq;
            if (req.TryGetValue("seq", out seq) && seq is int)
            {
                reply["seq"] = seq;
            }
            return reply;
        }

        private Dictionary<string, object> HandleInner(Dictionary<string, object> req, IPinPrompt prompt)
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
            List<LoginEntry> logins = SpikeLogins.Load(origin); // this origin's logins only
            if (logins == null)
            {
                return Error("NotReadableError", "The saved logins can't be read.");
            }
            string id = Json.Str(req, "login");
            LoginEntry chosen = null;
            foreach (LoginEntry e in logins)
            {
                if (id != null && e.Id == id)
                {
                    chosen = e;
                }
            }
            // Nothing saved for this site: say so without asking for the PIN, so pages can't make the
            // PIN window pop up where PlugPass has nothing to offer.
            if (type == "logins.list" && logins.Count == 0)
            {
                return Accounts(logins);
            }
            if (type == "logins.fill" && chosen == null)
            {
                return Error("NotFoundError", "No saved login for this site.");
            }
            Dictionary<string, object> error = EnsureUnlocked(origin, prompt);
            if (error != null)
            {
                return error;
            }
            // Re-check right before answering: the drive may have been swapped or Windows locked
            // while the PIN window was open, or since the last tick.
            if (!StillUnlocked())
            {
                Lock();
                return Error("NotAllowedError", "The PlugPass drive was removed or the PC was locked.");
            }
            if (type == "logins.list")
            {
                return Accounts(logins);
            }
            Dictionary<string, object> r = Ok();
            r["username"] = chosen.Username;
            r["password"] = chosen.Password;
            return r;
        }

        private static Dictionary<string, object> Accounts(List<LoginEntry> logins)
        {
            List<object> accounts = new List<object>();
            foreach (LoginEntry e in logins)
            {
                Dictionary<string, object> a = new Dictionary<string, object>();
                a["id"] = e.Id;
                a["username"] = e.Username;
                accounts.Add(a);
            }
            Dictionary<string, object> r = Ok();
            r["accounts"] = accounts;
            return r;
        }

        // Unlocked and the same drive still there: nothing to ask. Otherwise the PIN, once. The key
        // file is read only while holding KeyLock, because unlocking writes it back (wrong-PIN count):
        // a copy read before the lock could undo another window's change (new PIN, new passkey).
        private Dictionary<string, object> EnsureUnlocked(string origin, IPinPrompt prompt)
        {
            if (_isSessionLocked())
            {
                Lock();
                return Error("NotAllowedError", "Unlock Windows first.");
            }
            if (StillUnlocked())
            {
                return null;
            }
            // Without Windows' lock notices PlugPass can't stay unlocked: say so before asking the PIN.
            if (_events == null || !_events.Registered)
            {
                return Error("NotAllowedError",
                    "PlugPass can't watch for Windows locking, so it won't unlock. Close the browser and try again.");
            }
            Lock();
            int locksBefore;
            lock (_sync)
            {
                locksBefore = _locks;
            }
            using (KeyLock held = KeyLock.Acquire(LockTimeoutMs))
            {
                if (held == null)
                {
                    return Error("NotAllowedError", "Another PlugPass window is still open.");
                }
                Dictionary<string, object> error;
                KeyFile kf = Authenticator.FindKey(_findDrive, out error);
                if (kf == null)
                {
                    return Error("NotAllowedError", (string)error["message"]);
                }
                string host = new Uri(origin).Host;
                if (!Authenticator.UnlockWithPin(kf, false, host, prompt, out error))
                {
                    return Error("NotAllowedError", (string)error["message"]);
                }
                if (kf.Payload != null && kf.Payload.Master != null)
                {
                    Array.Clear(kf.Payload.Master, 0, kf.Payload.Master.Length); // the spike doesn't need it
                }
                lock (_sync)
                {
                    if (_locks != locksBefore)
                    {
                        // Windows was locked (or the drive pulled) while the PIN was being checked.
                        return Error("NotAllowedError",
                            "The PC was locked while PlugPass was unlocking. Click the PlugPass icon again.");
                    }
                    _keyId = (byte[])kf.KeyId.Clone();
                }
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
    // SessionFlags 1 = WTS_SESSIONSTATE_UNLOCK (Windows 8 and later). Anything else, or a failed call,
    // counts as locked ("when in doubt, lock").
    internal static class WindowsSession
    {
        private const int WTSSessionInfoEx = 25;
        private const int SessionStateUnlock = 1;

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
                return true; // can't tell: count as locked (costs at most an extra PIN)
            }
            try
            {
                // WTSINFOEXW: Level (4), padding (4: the union holds LARGE_INTEGERs, so it is 8-byte
                // aligned on 32- and 64-bit), then WTSINFOEX_LEVEL1_W: SessionId (4) at 8, SessionState
                // (4) at 12, SessionFlags (4) at 16. Checked on Windows 10 22H2.
                // Only an explicit "unlocked" counts as unlocked; lock (0), unknown (-1) or an
                // unexpected layout count as locked.
                return !(bytes >= 20 && Marshal.ReadInt32(buffer, 0) == 1 && Marshal.ReadInt32(buffer, 16) == SessionStateUnlock);
            }
            finally
            {
                WTSFreeMemory(buffer);
            }
        }
    }
}
