using System;
using System.Collections.Generic;
using System.IO;

namespace PlugPass
{
    // What the "Saved logins..." part of PlugPass setup does, apart from its windows, so the tests can
    // drive the same code: create the vault, move the phase 6 test logins into it, search.
    internal static class VaultSetup
    {
        // Creates the vault on a drive whose key this PC opens with the PIN (wrap B needs the master
        // secret). Call while holding KeyLock. Null and the unlocked vault, or a plain-words problem.
        // code: 0, or the exit code the command line uses (3 wrong PIN, 5 another PC, 6 can't read
        // or write, 7 refused).
        internal static string Create(string root, string pin, string passphrase, string again, out Vault vault, out int code)
        {
            vault = null;
            code = 7;
            string problem = Passphrase.Check(passphrase);
            if (problem != null)
            {
                return problem;
            }
            if (passphrase != again)
            {
                return "The two passphrases don't match.";
            }
            if (Vault.Exists(root))
            {
                return "This drive already has saved logins.";
            }
            KeyFile kf = KeyFile.Open(root);
            if (kf == null)
            {
                code = 6;
                return "This drive has no readable PlugPass key. Set it up first.";
            }
            switch (kf.Unlock(pin ?? ""))
            {
                case UnlockResult.Ok:
                    break;
                case UnlockResult.WrongPin:
                    code = 3;
                    return "Wrong PIN. " + kf.TriesLeft + (kf.TriesLeft == 1 ? " try" : " tries") + " left before the key is erased.";
                case UnlockResult.OtherPc:
                    code = 5;
                    return "This drive was set up on another PC. Set up its saved logins on that PC.";
                case UnlockResult.Wiped:
                    code = 4;
                    return "Too many wrong PINs: the PlugPass key on this drive was erased.";
                case UnlockResult.Locked:
                    code = 8;
                    return "This PlugPass drive is locked after too many wrong PINs.";
                default:
                    code = 6;
                    return "The PlugPass key on this drive is damaged.";
            }
            try
            {
                vault = Vault.Create(root, kf.KeyId, kf.Payload.Master, passphrase);
            }
            catch (IOException ex)
            {
                code = 6;
                return "Couldn't save the saved logins on the drive: " + ex.Message;
            }
            catch (UnauthorizedAccessException ex)
            {
                code = 6;
                return "Couldn't save the saved logins on the drive: " + ex.Message;
            }
            finally
            {
                Array.Clear(kf.Payload.Master, 0, kf.Payload.Master.Length);
            }
            code = 0;
            return null;
        }

        // Decision 2 (phase 9): a drive without saved logins starts from a backup. The caller has
        // already opened the backup with its code (so a wrong code creates nothing); this creates the
        // vault with the new passphrase, then merges the backup's logins in. Call while holding
        // KeyLock. When the merge fails, the new (empty) vault stays and the problem says so.
        internal static string CreateFromBackup(string root, string pin, string passphrase, string again,
            BackupContents contents, out Vault vault, out MergeResult result, out int code)
        {
            result = null;
            string problem = Create(root, pin, passphrase, again, out vault, out code);
            if (problem != null)
            {
                return problem;
            }
            try
            {
                result = vault.Merge(contents.Entries, true);
                return null;
            }
            catch (IOException ex)
            {
                code = 6;
                return "The saved logins were set up, but the backup couldn't be restored: " + ex.Message
                    + " Open Saved logins and use Restore... to try again.";
            }
            catch (UnauthorizedAccessException ex)
            {
                code = 6;
                return "The saved logins were set up, but the backup couldn't be restored: " + ex.Message
                    + " Open Saved logins and use Restore... to try again.";
            }
        }

        // How many phase 6 test logins wait in spike-logins.bin; -1 when there is no file, -2 when it
        // can't be read.
        internal static int SpikeCount()
        {
            if (!SpikeImport.Exists)
            {
                return -1;
            }
            List<LoginEntry> list = SpikeImport.Load();
            return list == null ? -2 : list.Count;
        }

        // Moves the phase 6 test logins into the vault (after the owner agreed), then deletes
        // spike-logins.bin. A login the vault refuses (bad site, already saved) is skipped. The file
        // stays when it can't be read or a save fails. Call while holding KeyLock.
        internal static string ImportSpike(Vault vault, out int moved, out int skipped)
        {
            moved = 0;
            skipped = 0;
            List<LoginEntry> list = SpikeImport.Load();
            if (list == null)
            {
                return "The phase 6 test logins on this PC can't be read; nothing was moved.";
            }
            foreach (LoginEntry e in list)
            {
                try
                {
                    vault.Add(e.Origin, e.Username, e.Password);
                    moved++;
                }
                catch (ArgumentException)
                {
                    skipped++;
                }
            }
            SpikeImport.Delete();
            return null;
        }

        // Logins whose site or username contains the query (any case), sorted by site then username.
        internal static List<LoginEntry> Search(IEnumerable<LoginEntry> all, string query)
        {
            string q = (query ?? "").Trim();
            List<LoginEntry> found = new List<LoginEntry>();
            foreach (LoginEntry e in all)
            {
                if (q.Length == 0 || Contains(e.Origin, q) || Contains(e.Username, q))
                {
                    found.Add(e);
                }
            }
            found.Sort(delegate(LoginEntry a, LoginEntry b)
            {
                int c = string.Compare(SiteName(a.Origin), SiteName(b.Origin), StringComparison.OrdinalIgnoreCase);
                return c != 0 ? c : string.Compare(a.Username, b.Username, StringComparison.OrdinalIgnoreCase);
            });
            return found;
        }

        // What the person typed as the site, as the origin the browser reports: "github.com/login" ->
        // "https://github.com". The path, query and a trailing slash go; the host is lower case (and
        // punycode, like the browser's); a port stays. Anything that isn't an address comes back as
        // typed, and Vault.CheckLogin then explains.
        internal static string NormalizeSite(string typed)
        {
            string s = (typed ?? "").Trim();
            if (s.Length == 0)
            {
                return s;
            }
            if (s.IndexOf("://", StringComparison.Ordinal) < 0)
            {
                s = "https://" + s;
            }
            Uri u;
            if (!Uri.TryCreate(s, UriKind.Absolute, out u) || !string.IsNullOrEmpty(u.UserInfo) || string.IsNullOrEmpty(u.Host))
            {
                return s;
            }
            return u.Scheme + "://" + u.IdnHost.ToLowerInvariant() + (u.IsDefaultPort ? "" : ":" + u.Port);
        }

        // "https://www.example.com:8443" -> "www.example.com:8443", for showing and sorting.
        internal static string SiteName(string origin)
        {
            const string https = "https://";
            return origin != null && origin.StartsWith(https, StringComparison.Ordinal) ? origin.Substring(https.Length) : origin ?? "";
        }

        private static bool Contains(string s, string q)
        {
            return s != null && s.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
        }
    }
}
