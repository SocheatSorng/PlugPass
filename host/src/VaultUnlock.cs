using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace PlugPass
{
    // Opens the vault on a drive the way the person expects, for the helper behind the browser and for
    // the Saved logins window alike: the PIN when this PC can use the drive's key and the vault is
    // linked to it (wrap B), otherwise the vault passphrase (wrap A) in PlugPass's own window. After a
    // wrong passphrase the next try waits longer (1, 2, 4 ... 30 s). When the PIN opened a new key
    // that the vault isn't linked to yet (the key was set up again after a wipe), the passphrase
    // opens the vault and PlugPass offers to link the new key.
    internal sealed class VaultUnlock
    {
        internal const int MaxWaitSeconds = 30;

        private int _wrongPassphrases;      // for the back-off, as long as this object lives
        private DateTime _nextPassphraseAt; // no passphrase is tried before this (UTC)

        // Call while holding KeyLock. host names the site in the windows (null: the Saved logins
        // window). Null when it didn't open; errorName ("NotAllowedError" for a refusal or cancel,
        // "NotReadableError" for a vault that can't be read) and error say why.
        internal Vault Open(string root, string host, IPinPrompt prompt, out string errorName, out string error)
        {
            errorName = null;
            error = null;
            KeyFile kf = KeyFile.Open(root);
            byte[] master = null;
            try
            {
                bool thisPc = false;
                if (kf != null)
                {
                    byte[] pcSecret = PcSecrets.Load(kf.KeyId);
                    thisPc = pcSecret != null;
                    if (pcSecret != null)
                    {
                        Array.Clear(pcSecret, 0, pcSecret.Length);
                    }
                }
                if (thisPc)
                {
                    Dictionary<string, object> pinError;
                    if (!Authenticator.UnlockWithPin(kf, false, host, prompt, out pinError))
                    {
                        errorName = "NotAllowedError";
                        error = (string)pinError["message"];
                        return null;
                    }
                    master = kf.Payload.Master;
                    byte[] id = kf.KeyId;
                    byte[] m = master;
                    VaultStatus status;
                    int version;
                    Vault byPin = Vault.Open(root, delegate(Vault x) { return x.UnlockWithMaster(id, m); }, out status, out version);
                    if (byPin != null)
                    {
                        return byPin;
                    }
                    if (status != VaultStatus.NotLinked)
                    {
                        errorName = "NotReadableError";
                        error = Vault.Describe(status, version);
                        return null;
                    }
                }
                Vault byPassphrase = AskPassphrase(root, host, prompt, out errorName, out error);
                if (byPassphrase != null && master != null
                    && prompt.Confirm("The saved logins on this drive aren't linked to its PlugPass key "
                        + Program.Hex(kf.KeyId).Substring(0, 8) + " yet (the key was set up again). "
                        + "Link them to this key now, so its PIN opens them from now on?\n\n"
                        + "Only say yes if you set this key up again yourself."))
                {
                    try
                    {
                        byPassphrase.LinkKey(kf.KeyId, master);
                    }
                    catch (IOException ex)
                    {
                        prompt.Tell("The saved logins couldn't be linked to the key: " + ex.Message);
                    }
                    catch (UnauthorizedAccessException ex)
                    {
                        prompt.Tell("The saved logins couldn't be linked to the key: " + ex.Message);
                    }
                }
                return byPassphrase;
            }
            finally
            {
                if (master != null)
                {
                    Array.Clear(master, 0, master.Length);
                }
            }
        }

        // Asks for the passphrase until it opens the vault or the person gives up.
        private Vault AskPassphrase(string root, string host, IPinPrompt prompt, out string errorName, out string error)
        {
            string problem = null;
            while (true)
            {
                PassphraseQuestion q = new PassphraseQuestion();
                q.Host = host;
                q.Drive = root;
                q.Error = problem;
                q.WaitSeconds = WaitSecondsLeft();
                PassphraseAnswer a = prompt.AskPassphrase(q);
                if (a == null || a.Decision != Decision.Allow || a.Passphrase == null)
                {
                    errorName = "NotAllowedError";
                    error = "The passphrase wasn't entered.";
                    return null;
                }
                // Even if a window answered early, no try happens before its time.
                int left = (int)(_nextPassphraseAt - DateTime.UtcNow).TotalMilliseconds;
                if (left > 0)
                {
                    Thread.Sleep(left);
                }
                string passphrase = a.Passphrase;
                VaultStatus status;
                int version;
                Vault vault = Vault.Open(root, delegate(Vault x) { return x.UnlockWithPassphrase(passphrase); }, out status, out version);
                if (vault != null)
                {
                    _wrongPassphrases = 0;
                    errorName = null;
                    error = null;
                    return vault;
                }
                if (status != VaultStatus.WrongPassphrase)
                {
                    errorName = "NotReadableError";
                    error = Vault.Describe(status, version);
                    return null;
                }
                _wrongPassphrases++;
                _nextPassphraseAt = DateTime.UtcNow.AddMilliseconds(BackoffSeconds(_wrongPassphrases) * (double)SecondMs());
                problem = "That passphrase doesn't open the saved logins on this drive.";
            }
        }

        // 1, 2, 4, 8, 16, then 30 seconds.
        internal static int BackoffSeconds(int wrongTries)
        {
            return wrongTries <= 0 ? 0 : Math.Min(MaxWaitSeconds, 1 << Math.Min(wrongTries - 1, 5));
        }

        private int WaitSecondsLeft()
        {
            double ms = (_nextPassphraseAt - DateTime.UtcNow).TotalMilliseconds;
            return ms <= 0 ? 0 : (int)Math.Ceiling(ms / SecondMs());
        }

        // One second of back-off; the test build can shorten it (PLUGPASS_TEST_BACKOFF_MS).
        private static int SecondMs()
        {
#if TESTHOOKS
            string ms = Environment.GetEnvironmentVariable("PLUGPASS_TEST_BACKOFF_MS");
            if (!string.IsNullOrEmpty(ms))
            {
                return Math.Max(1, int.Parse(ms));
            }
#endif
            return 1000;
        }
    }
}
