using System;
using System.Collections.Generic;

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

        private byte[] _keyId;   // the unlocked drive key's ID; null = locked

        internal bool IsUnlocked
        {
            get { return _keyId != null; }
        }

        internal void Lock()
        {
            _keyId = null;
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
            if (_keyId != null && Bytes.FixedTimeEquals(_keyId, kf.KeyId))
            {
                return null;
            }
            Lock();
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
            _keyId = (byte[])kf.KeyId.Clone();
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
}
