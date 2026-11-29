using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace PlugPass
{
    // Saved logins for the extension, over one long-running native messaging port
    // (chrome.runtime.connectNative), from the vault on the drive (plugpass.ppvault). It is unlocked
    // once: with the PIN on the PC that set the drive up (wrap B), otherwise with the vault passphrase
    // in the helper's own window (wrap A). It stays unlocked until the extension sends logins.lock,
    // the drive goes away, Windows locks, or the port (and this process) closes; the vault key is then
    // cleared. Nothing unlocked is ever written to disk.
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
        private Vault _vault;    // unlocked; null = locked
        private string _root;    // the drive it came from
        private byte[] _keyId;   // the key file on that drive at unlock (null: none)
        private byte[] _tag;     // which vault file it was (Vault.HeaderTag)
        private IPinPrompt _prompt; // the last prompt used, so a lock can close its open window
        private Timer _watch;
        private SessionEvents _events;
        private int _locks; // how many times Lock() ran; guarded by _sync
        private int _checking;
        private readonly VaultUnlock _unlock = new VaultUnlock(); // PIN or passphrase, with the back-off

        internal LoginSession(Func<string> findDrive, Func<bool> isSessionLocked)
        {
            _findDrive = findDrive;
            _isSessionLocked = isSessionLocked;
        }

        // Forgets the unlock (clears the vault key), and counts the lock: an unlock that was in
        // progress (PIN or passphrase window open, PBKDF2 running) when a lock happened is thrown away
        // instead of kept (EnsureUnlocked).
        internal void Lock()
        {
            IPinPrompt prompt;
            lock (_sync)
            {
                if (_vault != null)
                {
                    _vault.Lock();
                }
                _vault = null;
                _root = null;
                _keyId = null;
                _tag = null;
                _locks++;
                prompt = _prompt;
            }
            if (prompt != null)
            {
                prompt.CloseOpenWindow(); // a PIN or passphrase window left open over the lock screen
            }
        }

        private bool IsUnlocked()
        {
            lock (_sync)
            {
                return _vault != null;
            }
        }

        // Windows' own lock / sign-out / disconnect notices forget the unlock the moment they happen
        // (SessionEvents), however short the lock. On top of that, every second while unlocked: forget
        // the unlock if the drive is gone (or is another drive), or if Windows is locked. Pulling and
        // re-plugging the same drive therefore asks again. Every reply also re-checks (StillUnlocked).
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
                if (IsUnlocked() && !StillUnlocked())
                {
                    Lock();
                }
            }
            finally
            {
                Interlocked.Exchange(ref _checking, 0);
            }
        }

        // The unlocked vault's drive is plugged in (same drive, same key file, vault still there) and
        // Windows isn't locked. Reads without KeyLock: a half-written file only makes this answer
        // false (locks), never true.
        private bool StillUnlocked()
        {
            string root;
            byte[] keyId;
            byte[] tag;
            lock (_sync)
            {
                if (_vault == null)
                {
                    return false;
                }
                root = _root;
                keyId = _keyId;
                tag = _tag;
            }
            // Without Windows' lock notices a short lock could go unseen: then never stay unlocked.
            if (_events == null || !_events.Registered)
            {
                return false;
            }
            try
            {
                string now = _findDrive();
                if (now == null || !string.Equals(now, root, StringComparison.OrdinalIgnoreCase) || !Vault.Exists(now))
                {
                    return false;
                }
                KeyFile kf = KeyFile.Open(now);
                bool sameKey = keyId == null ? kf == null : kf != null && Bytes.FixedTimeEquals(kf.KeyId, keyId);
                // The same vault file too (a vault-only drive swapped in at the same letter isn't).
                bool sameVault = tag != null && Bytes.FixedTimeEquals(Vault.HeaderTag(now), tag);
                return sameKey && sameVault && !_isSessionLocked();
            }
            catch (Exception)
            {
                return false; // when in doubt, lock
            }
        }

        internal Dictionary<string, object> Handle(Dictionary<string, object> req, IPinPrompt prompt)
        {
            lock (_sync)
            {
                _prompt = prompt;
            }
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
            string root = _findDrive();
            if (root == null)
            {
                return Error("NotAllowedError", "No PlugPass drive is plugged in.");
            }
            // A drive without saved logins: say so without asking for the PIN, so a click on the
            // PlugPass icon doesn't open a PIN window where PlugPass has nothing to offer. (With a
            // vault, which sites it holds is only known once it is unlocked.)
            if (!Vault.Exists(root))
            {
                return type == "logins.list" ? Accounts(new List<LoginEntry>()) : Error("NotFoundError", "No saved login for this site.");
            }
            Dictionary<string, object> error = EnsureUnlocked(root, origin, prompt);
            if (error != null)
            {
                return error;
            }
            // Re-check right before answering: the drive may have been swapped or Windows locked
            // while a window was open, or since the last tick.
            if (!StillUnlocked())
            {
                Lock();
                return Error("NotAllowedError", "The PlugPass drive was removed or the PC was locked.");
            }
            // The Saved logins window may have changed or deleted logins since the unlock: re-read.
            string stale = Refresh();
            if (stale != null)
            {
                Lock();
                return Error("NotReadableError", stale);
            }
            List<LoginEntry> logins = ForOrigin(origin); // this origin's logins only
            if (logins == null)
            {
                return Error("NotAllowedError", "The PlugPass drive was removed or the PC was locked.");
            }
            if (type == "logins.list")
            {
                return Accounts(logins);
            }
            string id = Json.Str(req, "login");
            foreach (LoginEntry e in logins)
            {
                if (id != null && e.Id == id)
                {
                    Dictionary<string, object> r = Ok();
                    r["username"] = e.Username;
                    r["password"] = e.Password;
                    return r;
                }
            }
            return Error("NotFoundError", "No saved login for this site.");
        }

        // Re-reads the unlocked vault from the drive, holding KeyLock. Null, or why it failed.
        private string Refresh()
        {
            using (KeyLock held = KeyLock.Acquire(RefreshLockMs))
            {
                if (held == null)
                {
                    return "Another PlugPass window is busy with the saved logins. Try again.";
                }
                lock (_sync)
                {
                    if (_vault == null)
                    {
                        return "The PlugPass drive was removed or the PC was locked.";
                    }
                    try
                    {
                        _vault.Refresh();
                        _tag = Vault.HeaderTag(_root);
                        return null;
                    }
                    catch (IOException ex)
                    {
                        return ex.Message;
                    }
                    catch (UnauthorizedAccessException ex)
                    {
                        return ex.Message;
                    }
                }
            }
        }

        private const int RefreshLockMs = 15 * 1000;

        // The unlocked vault's logins for exactly this origin; null when locked meanwhile.
        private List<LoginEntry> ForOrigin(string origin)
        {
            lock (_sync)
            {
                if (_vault == null || _vault.Entries == null)
                {
                    return null;
                }
                List<LoginEntry> mine = new List<LoginEntry>();
                foreach (LoginEntry e in _vault.Entries)
                {
                    if (string.Equals(e.Origin, origin, StringComparison.Ordinal))
                    {
                        mine.Add(e);
                    }
                }
                return mine;
            }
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

        // Unlocked and the same drive still there: nothing to ask. Otherwise, once (VaultUnlock): the
        // PIN when this PC can use the drive's key and the vault is linked to it, else the vault
        // passphrase. Files are read only while holding KeyLock, because unlocking writes the key file
        // back (wrong-PIN count): a copy read before the lock could undo another window's change.
        private Dictionary<string, object> EnsureUnlocked(string root, string origin, IPinPrompt prompt)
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
            // Without Windows' lock notices PlugPass can't stay unlocked: say so before asking.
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
                string host = new Uri(origin).Host;
                KeyFile kf = KeyFile.Open(root);
                byte[] keyId = kf == null ? null : (byte[])kf.KeyId.Clone();
                string errorName;
                string message;
                Vault vault = _unlock.Open(root, host, prompt, out errorName, out message);
                if (vault == null)
                {
                    return Error(errorName, message);
                }
                if (vault.FromBackup)
                {
                    prompt.Tell(Vault.BackupNotice);
                }
                if (vault.RolledBack)
                {
                    prompt.Tell(Vault.RollbackNotice);
                }
                lock (_sync)
                {
                    if (_locks != locksBefore)
                    {
                        // Windows was locked (or the drive pulled) while PlugPass was unlocking.
                        vault.Lock();
                        return Error("NotAllowedError",
                            "The PC was locked while PlugPass was unlocking. Click the PlugPass icon again.");
                    }
                    _vault = vault;
                    _root = root;
                    _keyId = keyId;
                    _tag = Vault.HeaderTag(root);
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
