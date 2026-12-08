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
    //   { type: "logins.save", origin, username, password, inside, seq }
    //        -> { status: "ok", seq, result: "saved" | "updated" | "same" | "declined" | "skipped" }
    //      Save after login (phase 8): asks in the helper's own window first ("Save" / "Not now"), and
    //      only after Save, if locked, for the PIN or passphrase. No drive or no vault: "skipped", no
    //      window. After "Not now" the site isn't asked again until the helper
    //      locks, and a site gets at most MaxOffersPerSite windows between locks.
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
        private readonly HashSet<string> _declined = new HashSet<string>(StringComparer.Ordinal); // origins; guarded by _sync
        private readonly Dictionary<string, int> _offers = new Dictionary<string, int>(StringComparer.Ordinal); // origin -> windows shown; guarded by _sync
        private int _offersTotal; // save windows shown since the last lock, all sites; guarded by _sync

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
            Lock(true);
        }

        // forgetOffers: also forget the declined sites and the save-window counts (a real lock: Windows
        // locked, the drive pulled, logins.lock). Not when only clearing a stale unlock before unlocking.
        private void Lock(bool forgetOffers)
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
                if (forgetOffers)
                {
                    _declined.Clear();
                    _offers.Clear();
                    _offersTotal = 0;
                }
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
                else
                {
                    MaybeStartSiteCheck();
                }
            }
            finally
            {
                Interlocked.Exchange(ref _checking, 0);
            }
        }

        // The weekly site check (phase 11): while unlocked, look right after each unlock and then every
        // hour; when it's on and due (SiteCheck.IsDue), run one check on a background thread. A lock
        // cancels it and nothing from it is kept. No window, no message to the browser.
        internal const int SiteLookMs = 60 * 60 * 1000;
        private DateTime _nextSiteLook = DateTime.MinValue; // guarded by _sync
        private int _siteRunning;

        private void MaybeStartSiteCheck()
        {
            string root;
            int locksAtStart;
            List<string> origins = new List<string>();
            SiteKeys keys;
            lock (_sync)
            {
                if (_vault == null || _vault.Entries == null || DateTime.UtcNow < _nextSiteLook)
                {
                    return;
                }
                if (Interlocked.CompareExchange(ref _siteRunning, 1, 0) != 0)
                {
                    return;
                }
                _nextSiteLook = DateTime.UtcNow.AddMilliseconds(SiteLookMs);
                root = _root;
                locksAtStart = _locks;
                foreach (LoginEntry e in _vault.Entries)
                {
                    origins.Add(e.Origin);
                }
                keys = _vault.SiteKeys();
            }
            if (keys == null)
            {
                Interlocked.Exchange(ref _siteRunning, 0);
                return;
            }
            Thread t = new Thread(delegate()
            {
                try
                {
                    SiteFileStatus status;
                    if (!SiteCheck.IsDue(SiteStore.Load(root, keys, out status), SiteCheck.Now()))
                    {
                        return;
                    }
                    SiteCheck.Run(root, keys, origins, SiteCheck.DefaultProbe(), delegate
                    {
                        lock (_sync)
                        {
                            return _locks != locksAtStart;
                        }
                    }, null);
                }
                catch (IOException)
                {
                    // the drive went away mid-check: the next unlock looks again
                }
                catch (UnauthorizedAccessException)
                {
                }
                finally
                {
                    keys.Clear();
                    Interlocked.Exchange(ref _siteRunning, 0);
                }
            });
            t.IsBackground = true;
            t.Name = "PlugPass weekly site check";
            t.Start();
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
            if (type == "logins.save")
            {
                return SaveLogin(req, prompt);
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

        // Save after login. The password is never logged or kept after this request (the request's
        // entry is removed at once; the string itself stays until the garbage collector reuses it).
        private Dictionary<string, object> SaveLogin(Dictionary<string, object> req, IPinPrompt prompt)
        {
            string origin = Json.Str(req, "origin");
            string username = Json.Str(req, "username");
            string password = Json.Str(req, "password");
            string inside = Json.Str(req, "inside");
            req.Remove("password");
            if (!IsFillOrigin(origin))
            {
                return Error("SecurityError", "PlugPass saves logins only from secure (https) pages.");
            }
            if (string.IsNullOrEmpty(password) || password.Length > Vault.MaxField
                || (username != null && username.Length > Vault.MaxField)
                || (inside != null && inside.Length > 255))
            {
                return Error("DataError", "This login can't be saved.");
            }
            if (username != null && username.Length == 0)
            {
                username = null;
            }
            string root = _findDrive();
            if (root == null || !Vault.Exists(root))
            {
                return Result("skipped"); // nowhere to save: say nothing
            }
            int locksBefore;
            lock (_sync)
            {
                // A site the person said "Not now" to, or that already asked MaxOffersPerSite times
                // since the last lock, gets no more windows: a page can't pop them over and over by
                // changing the username. MaxOffersPerLock caps all sites together, so rotating
                // subdomains doesn't get around it.
                int offers;
                _offers.TryGetValue(origin, out offers);
                if (_declined.Contains(origin) || offers >= MaxOffersPerSite || _offersTotal >= MaxOffersPerLock)
                {
                    return Result("declined");
                }
                locksBefore = _locks;
            }
            // Already unlocked: compare now, so the same login asks nothing and a changed one asks
            // "Update". Locked: PlugPass doesn't know yet, and asks to save first.
            bool knownUpdate = false;
            if (username != null && StillUnlocked() && Refresh() == null)
            {
                LoginEntry saved = Saved(origin, username);
                if (saved != null && saved.Password == password)
                {
                    return Result("same");
                }
                knownUpdate = saved != null;
            }
            lock (_sync)
            {
                int offers;
                _offers.TryGetValue(origin, out offers);
                _offers[origin] = offers + 1;
                _offersTotal++;
            }
            SaveAnswer answer = prompt.AskSave(Question(origin, inside, username, knownUpdate));
            if (answer != null && answer.TimedOut)
            {
                return Result("declined"); // nobody answered: not remembered as a Not now
            }
            if (answer == null || !answer.Save || string.IsNullOrEmpty(answer.Username)
                || answer.Username.Length > Vault.MaxField)
            {
                Decline(origin, username, locksBefore);
                return Result("declined");
            }
            username = answer.Username;
            Dictionary<string, object> error = EnsureUnlocked(root, origin, prompt);
            if (error != null)
            {
                return error;
            }
            if (!StillUnlocked())
            {
                Lock();
                return Error("NotAllowedError", "The PlugPass drive was removed or the PC was locked.");
            }
            string stale = Refresh();
            if (stale != null)
            {
                Lock();
                return Error("NotReadableError", stale);
            }
            LoginEntry existing = Saved(origin, username);
            if (existing != null && existing.Password == password)
            {
                return Result("same");
            }
            if (existing != null && !knownUpdate)
            {
                // The vault was locked when PlugPass asked "Save?": replacing a saved password is asked
                // separately, naming the username.
                lock (_sync)
                {
                    locksBefore = _locks;
                }
                SaveAnswer again = prompt.AskSave(Question(origin, inside, username, true));
                if (again != null && again.TimedOut)
                {
                    return Result("declined");
                }
                if (again == null || !again.Save)
                {
                    Decline(origin, username, locksBefore);
                    return Result("declined");
                }
                // That question may have stayed open for minutes: check the drive and Windows again.
                if (!StillUnlocked())
                {
                    Lock();
                    return Error("NotAllowedError", "The PlugPass drive was removed or the PC was locked.");
                }
            }
            return Write(origin, username, password, existing == null ? null : existing.Id);
        }

        // At most this many save windows per site between two locks.
        internal const int MaxOffersPerSite = 3;
        internal const int MaxOffersPerLock = 10;

        // Remembers "Not now" for the whole site (in memory, until the next lock), unless a lock closed
        // the window.
        private void Decline(string origin, string username, int locksBefore)
        {
            lock (_sync)
            {
                if (_locks == locksBefore)
                {
                    _declined.Add(origin);
                }
            }
        }

        private static SaveQuestion Question(string origin, string inside, string username, bool isUpdate)
        {
            SaveQuestion q = new SaveQuestion();
            Uri u = new Uri(origin);
            q.Site = u.IsDefaultPort ? u.IdnHost : u.IdnHost + ":" + u.Port; // punycode, never a look-alike
            q.Inside = inside;
            q.Username = username;
            q.ShownUsername = SaveLoginForm.Displayed(username);
            q.IsUpdate = isUpdate;
            return q;
        }

        // The saved login for exactly this origin and username, or null.
        private LoginEntry Saved(string origin, string username)
        {
            List<LoginEntry> mine = ForOrigin(origin);
            if (mine == null)
            {
                return null;
            }
            foreach (LoginEntry e in mine)
            {
                if (string.Equals(e.Username, username, StringComparison.Ordinal))
                {
                    return e;
                }
            }
            return null;
        }

        // Adds or updates under KeyLock with the vault's safe write (it re-reads the drive first).
        private Dictionary<string, object> Write(string origin, string username, string password, string id)
        {
            using (KeyLock held = KeyLock.Acquire(RefreshLockMs))
            {
                if (held == null)
                {
                    return Error("NotAllowedError", "Another PlugPass window is busy with the saved logins. Try again.");
                }
                lock (_sync)
                {
                    if (_vault == null)
                    {
                        return Error("NotAllowedError", "The PlugPass drive was removed or the PC was locked.");
                    }
                    try
                    {
                        string result;
                        if (id != null && _vault.Update(id, origin, username, password))
                        {
                            result = "updated";
                        }
                        else
                        {
                            _vault.Add(origin, username, password);
                            result = "saved";
                        }
                        _tag = Vault.HeaderTag(_root);
                        return Result(result);
                    }
                    catch (ArgumentException ex)
                    {
                        return Error("DataError", ex.Message);
                    }
                    catch (IOException ex)
                    {
                        return Error("NotReadableError", ex.Message);
                    }
                    catch (UnauthorizedAccessException ex)
                    {
                        return Error("NotReadableError", ex.Message);
                    }
                }
            }
        }

        private static Dictionary<string, object> Result(string result)
        {
            Dictionary<string, object> r = Ok();
            r["result"] = result;
            return r;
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
            Lock(false); // a stale unlock (another drive, say): forget it, but not the declined sites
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
                string host = new Uri(origin).IdnHost; // punycode in the PIN window, never a look-alike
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
                    _nextSiteLook = DateTime.MinValue; // look for a due weekly site check now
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
