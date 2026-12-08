using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PlugPass
{
    internal enum SiteFileStatus
    {
        Missing, // no check file: checks off, no history
        Ok,
        Damaged, // unreadable or tampered with: treated as missing, replaced by the next save
        Foreign, // made for another vault (a restored or replaced one): treated as missing
        Newer,   // a newer PlugPass's format: read nothing, never overwritten
    }

    // The keys of the check file, derived from the unlocked vault's key V (Vault.SiteKeys), so the
    // file needs no secret of its own and is unreadable without unlocking the vault.
    internal sealed class SiteKeys
    {
        internal byte[] Enc;
        internal byte[] Mac;
        internal byte[] VaultId; // 16 bytes

        internal void Clear()
        {
            if (Enc != null)
            {
                Array.Clear(Enc, 0, Enc.Length);
            }
            if (Mac != null)
            {
                Array.Clear(Mac, 0, Mac.Length);
            }
        }
    }

    // <drive>\PlugPass\plugpass.ppsites: the site-check setting and history, next to the vault. A
    // separate file, so the vault's own format doesn't change and older PlugPass versions ignore it.
    //
    // Format version 1, encrypt-then-MAC:
    //   0  "PPSITES1" (8)   8  version = 1 (1), reserved = 0 (3)   12  the vault's vaultId (16)
    //   28 IV (16), AES-256-CBC of the UTF-8 JSON, then HMAC-SHA256 (32) over everything before.
    // Keys: HMAC-SHA256(V, "PlugPass site checks enc v1" / "PlugPass site checks mac v1").
    // JSON: { "version": 1, "weekly": bool, "lastValidRun": UTC|null, "lastAttempt": UTC|null,
    //         "lastAttemptValid": bool, "hosts": { "<host>": { "firstFail": UTC, "failDays": ["yyyy-MM-dd"] } } }
    // Host names only: never usernames, passwords or entry IDs.
    internal static class SiteStore
    {
        internal const string FileName = "plugpass.ppsites";
        internal const byte FormatVersion = 1;
        internal const int JsonVersion = 1;
        internal const int MaxFileBytes = 1024 * 1024;
        internal const int MaxHostLength = 260;
        private const int VersionOffset = 8;
        private const int VaultIdOffset = 12;
        private const int HeaderLength = 28;
        private const int IvLength = 16;
        private const int MacLength = 32;
        private const int MinFileBytes = HeaderLength + IvLength + 16 + MacLength;
        private const int LockTimeoutMs = 30 * 1000;
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("PPSITES1");

        internal const string NewerNotice = "Site checks on this drive were set up by a newer PlugPass. Update PlugPass to use them here, "
            + "or delete PlugPass\\plugpass.ppsites on the drive to start them again (your saved logins stay as they are).";

        internal static string PathFor(string root)
        {
            return Path.Combine(Path.Combine(root, KeyFile.FolderName), FileName);
        }

        // The keys for a vault: null while it's locked or has no vault ID yet.
        internal static SiteKeys KeysFrom(byte[] v, string vaultIdHex)
        {
            if (v == null || v.Length != Vault.VaultKeyLength || vaultIdHex == null || vaultIdHex.Length != 32)
            {
                return null;
            }
            SiteKeys k = new SiteKeys();
            k.VaultId = new byte[16];
            for (int i = 0; i < 16; i++)
            {
                k.VaultId[i] = byte.Parse(vaultIdHex.Substring(2 * i, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            }
            using (HMACSHA256 h = new HMACSHA256(v))
            {
                k.Enc = h.ComputeHash(Bytes.Utf8("PlugPass site checks enc v1"));
                k.Mac = h.ComputeHash(Bytes.Utf8("PlugPass site checks mac v1"));
            }
            return k;
        }

        // The state on the drive; a new "off, no history" state for anything but Ok.
        internal static SiteState Load(string root, SiteKeys keys, out SiteFileStatus status)
        {
            SiteState s = Read(root, keys, out status);
            return s ?? new SiteState();
        }

        private static SiteState Read(string root, SiteKeys keys, out SiteFileStatus status)
        {
            string path = PathFor(root);
            byte[] all;
            try
            {
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists)
                {
                    status = SiteFileStatus.Missing;
                    return null;
                }
                if (DriveFile.IsLink(fi.Attributes) || fi.Length > MaxFileBytes || fi.Length < HeaderLength)
                {
                    status = SiteFileStatus.Damaged;
                    return null;
                }
                all = ReadCapped(path);
                if (all == null)
                {
                    status = SiteFileStatus.Damaged; // grew past the limit since it was measured
                    return null;
                }
            }
            catch (IOException)
            {
                status = SiteFileStatus.Damaged;
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                status = SiteFileStatus.Damaged;
                return null;
            }
            return Parse(all, keys, out status);
        }

        // At most MaxFileBytes, read from one open handle; null when the file is larger.
        private static byte[] ReadCapped(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                byte[] buf = new byte[MaxFileBytes + 1];
                int read = 0;
                int n;
                while (read < buf.Length && (n = fs.Read(buf, read, buf.Length - read)) > 0)
                {
                    read += n;
                }
                if (read > MaxFileBytes)
                {
                    return null;
                }
                byte[] all = new byte[read];
                Buffer.BlockCopy(buf, 0, all, 0, read);
                return all;
            }
        }

        // Keys a concurrent Clear() zeroed must never encrypt or check anything.
        private static bool Usable(SiteKeys keys)
        {
            return keys != null && keys.Enc != null && keys.Mac != null && keys.VaultId != null
                && !IsZero(keys.Enc) && !IsZero(keys.Mac);
        }

        private static bool IsZero(byte[] b)
        {
            int any = 0;
            foreach (byte x in b)
            {
                any |= x;
            }
            return any == 0;
        }

        internal static SiteState Parse(byte[] all, SiteKeys keys, out SiteFileStatus status)
        {
            status = SiteFileStatus.Damaged;
            if (all.Length < HeaderLength || all.Length > MaxFileBytes || !Usable(keys))
            {
                return null;
            }
            for (int i = 0; i < Magic.Length; i++)
            {
                if (all[i] != Magic[i])
                {
                    return null;
                }
            }
            if (all[VersionOffset] > FormatVersion)
            {
                status = SiteFileStatus.Newer; // its MAC may work differently: don't judge it
                return null;
            }
            if (all[VersionOffset] != FormatVersion || all.Length < MinFileBytes
                || all[VersionOffset + 1] != 0 || all[VersionOffset + 2] != 0 || all[VersionOffset + 3] != 0)
            {
                return null;
            }
            if (!Bytes.FixedTimeEquals(Slice(all, VaultIdOffset, 16), keys.VaultId))
            {
                status = SiteFileStatus.Foreign;
                return null;
            }
            byte[] signed = Slice(all, 0, all.Length - MacLength);
            using (HMACSHA256 h = new HMACSHA256(keys.Mac))
            {
                if (!Bytes.FixedTimeEquals(h.ComputeHash(signed), Slice(all, all.Length - MacLength, MacLength)))
                {
                    return null;
                }
            }
            try
            {
                byte[] plain;
                using (Aes aes = NewAes(keys.Enc, Slice(all, HeaderLength, IvLength)))
                using (ICryptoTransform t = aes.CreateDecryptor())
                {
                    plain = t.TransformFinalBlock(all, HeaderLength + IvLength, all.Length - HeaderLength - IvLength - MacLength);
                }
                Dictionary<string, object> doc = Json.Parse(new UTF8Encoding(false, true).GetString(plain), MaxFileBytes);
                SiteState s = doc == null ? null : FromJson(doc);
                if (s != null)
                {
                    status = SiteFileStatus.Ok;
                }
                return s;
            }
            catch (CryptographicException)
            {
                return null;
            }
            catch (ArgumentException)
            {
                return null;
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        }

        // Under KeyLock: re-reads the file, applies change and writes it with the safe write. A newer
        // PlugPass's file is never overwritten. When cancelled() says so just before writing, nothing
        // is written and state is null. Returns null, or why nothing could be saved.
        internal static string Update(string root, SiteKeys keys, Func<bool> cancelled, Action<SiteState> change,
            out SiteState state, out SiteFileStatus status)
        {
            state = null;
            status = SiteFileStatus.Missing;
            using (KeyLock held = KeyLock.Acquire(LockTimeoutMs))
            {
                if (held == null)
                {
                    return "Another PlugPass window is busy with this drive. Try again in a moment.";
                }
                SiteState s = Read(root, keys, out status) ?? new SiteState();
                if (status == SiteFileStatus.Newer)
                {
                    return NewerNotice;
                }
                change(s);
                if (cancelled != null && cancelled())
                {
                    return null;
                }
                try
                {
                    Write(root, keys, s);
                }
                catch (IOException ex)
                {
                    return "Couldn't save the site checks on the drive: " + ex.Message;
                }
                catch (UnauthorizedAccessException ex)
                {
                    return "Couldn't save the site checks on the drive: " + ex.Message;
                }
                catch (InvalidOperationException)
                {
                    return "Couldn't save the site checks: too many sites."; // past the JSON limit
                }
                state = s;
                return null;
            }
        }

        // Writes the state (temp file, flushed, renamed in). Call while holding KeyLock.
        internal static void Write(string root, SiteKeys keys, SiteState s)
        {
            if (!Usable(keys))
            {
                throw new IOException("The site-check keys were cleared (the logins were locked); nothing was saved.");
            }
            string json = Json.Write(ToJson(s), MaxFileBytes);
            byte[] plain = Bytes.Utf8(json);
            try
            {
                if (plain.Length > MaxFileBytes - MinFileBytes)
                {
                    throw new IOException("Too many sites in the site checks.");
                }
                byte[] header = new byte[HeaderLength];
                Buffer.BlockCopy(Magic, 0, header, 0, Magic.Length);
                header[VersionOffset] = FormatVersion;
                Buffer.BlockCopy(keys.VaultId, 0, header, VaultIdOffset, 16);
                byte[] iv = KeyFile.Random(IvLength);
                byte[] ct;
                using (Aes aes = NewAes(keys.Enc, iv))
                using (ICryptoTransform t = aes.CreateEncryptor())
                {
                    ct = t.TransformFinalBlock(plain, 0, plain.Length);
                }
                byte[] signed = Bytes.Concat(header, iv, ct);
                byte[] mac;
                using (HMACSHA256 h = new HMACSHA256(keys.Mac))
                {
                    mac = h.ComputeHash(signed);
                }
                string path = PathFor(root);
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                string temp = path + ".tmp";
                DriveFile.WriteNew(temp, Bytes.Concat(signed, mac));
#if TESTHOOKS
                // As if the drive were pulled out between writing the new file and swapping it in.
                if (Environment.GetEnvironmentVariable("PLUGPASS_TEST_CUT_WRITE") == "sites-temp-written")
                {
                    Environment.Exit(99);
                }
#endif
                try
                {
                    DriveFile.Move(temp, path, "the site checks");
                }
                catch (IOException)
                {
                    DriveFile.DeleteQuietly(temp);
                    throw;
                }
            }
            finally
            {
                Array.Clear(plain, 0, plain.Length);
            }
        }

        private static Dictionary<string, object> ToJson(SiteState s)
        {
            Dictionary<string, object> hosts = new Dictionary<string, object>();
            foreach (KeyValuePair<string, HostHistory> kv in s.Hosts)
            {
                List<object> days = new List<object>();
                foreach (DateTime d in kv.Value.FailDays)
                {
                    days.Add(d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
                }
                Dictionary<string, object> h = new Dictionary<string, object>();
                h["firstFail"] = Time(kv.Value.FirstFail);
                h["failDays"] = days;
                hosts[kv.Key] = h;
            }
            Dictionary<string, object> doc = new Dictionary<string, object>();
            doc["version"] = JsonVersion;
            doc["weekly"] = s.Weekly;
            doc["lastValidRun"] = s.LastValidRun.HasValue ? Time(s.LastValidRun.Value) : null;
            doc["lastAttempt"] = s.LastAttempt.HasValue ? Time(s.LastAttempt.Value) : null;
            doc["lastAttemptValid"] = s.LastAttemptValid;
            doc["hosts"] = hosts;
            return doc;
        }

        // Null for anything that isn't exactly what ToJson writes (within the limits).
        private static SiteState FromJson(Dictionary<string, object> doc)
        {
            object version;
            if (!doc.TryGetValue("version", out version) || !(version is int) || (int)version != JsonVersion)
            {
                return null;
            }
            SiteState s = new SiteState();
            object weekly;
            object valid;
            if (!doc.TryGetValue("weekly", out weekly) || !(weekly is bool)
                || !doc.TryGetValue("lastAttemptValid", out valid) || !(valid is bool))
            {
                return null;
            }
            s.Weekly = (bool)weekly;
            s.LastAttemptValid = (bool)valid;
            bool ok;
            s.LastValidRun = OptionalTime(doc, "lastValidRun", out ok);
            if (!ok)
            {
                return null;
            }
            s.LastAttempt = OptionalTime(doc, "lastAttempt", out ok);
            if (!ok)
            {
                return null;
            }
            Dictionary<string, object> hosts = Json.Map(doc, "hosts");
            if (hosts == null || hosts.Count > Vault.MaxEntries)
            {
                return null;
            }
            foreach (KeyValuePair<string, object> kv in hosts)
            {
                Dictionary<string, object> h = kv.Value as Dictionary<string, object>;
                if (kv.Key.Length == 0 || kv.Key.Length > MaxHostLength || h == null)
                {
                    return null;
                }
                HostHistory hist = new HostHistory();
                DateTime first;
                if (!ParseTime(Json.Str(h, "firstFail"), out first))
                {
                    return null;
                }
                hist.FirstFail = first;
                object[] days = Json.Arr(h, "failDays");
                if (days == null || days.Length == 0 || days.Length > SiteCheck.MaxFailDays)
                {
                    return null;
                }
                foreach (object d in days)
                {
                    DateTime day;
                    if (!DateTime.TryParseExact(d as string, "yyyy-MM-dd", CultureInfo.InvariantCulture,
                        DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out day))
                    {
                        return null;
                    }
                    if (!hist.FailDays.Contains(day.Date))
                    {
                        hist.FailDays.Add(day.Date);
                    }
                }
                hist.FailDays.Sort();
                s.Hosts[kv.Key] = hist;
            }
            return s;
        }

        private static DateTime? OptionalTime(Dictionary<string, object> doc, string key, out bool ok)
        {
            object o;
            ok = true;
            if (!doc.TryGetValue(key, out o) || o == null)
            {
                return null;
            }
            DateTime t;
            ok = ParseTime(o as string, out t);
            return ok ? (DateTime?)t : null;
        }

        private static bool ParseTime(string s, out DateTime t)
        {
            return DateTime.TryParseExact(s, "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out t);
        }

        private static string Time(DateTime utc)
        {
            return utc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        }

        private static Aes NewAes(byte[] key, byte[] iv)
        {
            Aes aes = new AesCryptoServiceProvider();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
            aes.IV = iv;
            return aes;
        }

        private static byte[] Slice(byte[] a, int offset, int count)
        {
            byte[] r = new byte[count];
            Buffer.BlockCopy(a, offset, r, 0, count);
            return r;
        }
    }
}
