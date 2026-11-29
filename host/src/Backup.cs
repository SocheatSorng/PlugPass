using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PlugPass
{
    // The recovery code that opens one backup file: 24 random characters from Crockford's base32
    // alphabet (120 bits) and one check character, shown as five groups of five ("7QK2M-9XDA4-...").
    // Typing is forgiving: case, spaces and dashes are ignored, O reads as 0, I and L as 1. The code is
    // never written to disk, a log or a command line; Copy (RecoveryCodeForm) clears it after 60 s.
    internal static class RecoveryCode
    {
        internal const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        internal const int DataLength = 24;
        internal const int Length = DataLength + 1;
        internal const string TypoMessage = "That recovery code has a typo: check each character against what you wrote down.";
        internal const string LengthMessage = "A recovery code has 25 letters and digits (five groups of five).";

        // A new code, normalised (25 characters, no dashes).
        internal static string New()
        {
            byte[] random = KeyFile.Random(DataLength * 5 / 8); // 15 bytes = 120 bits
            char[] c = new char[Length];
            int bits = 0;
            int acc = 0;
            int n = 0;
            foreach (byte b in random)
            {
                acc = (acc << 8) | b;
                bits += 8;
                while (bits >= 5)
                {
                    bits -= 5;
                    c[n++] = Alphabet[(acc >> bits) & 31];
                }
            }
            Array.Clear(random, 0, random.Length);
            c[DataLength] = Alphabet[Check(c)];
            string code = new string(c);
            Array.Clear(c, 0, c.Length);
            return code;
        }

        // "7QK2M9XDA4..." -> "7QK2M-9XDA4-...".
        internal static string Format(string code)
        {
            StringBuilder sb = new StringBuilder(Length + 4);
            for (int i = 0; i < code.Length; i++)
            {
                if (i > 0 && i % 5 == 0)
                {
                    sb.Append('-');
                }
                sb.Append(code[i]);
            }
            return sb.ToString();
        }

        // The typed code as 25 canonical characters, or null with what's wrong (a typo the check
        // character caught, or the wrong length). Cheap: runs before any key derivation.
        internal static string Normalize(string typed, out string problem)
        {
            problem = LengthMessage;
            if (typed == null || typed.Length > 200)
            {
                return null;
            }
            char[] c = new char[Length];
            int n = 0;
            bool bad = false;
            foreach (char raw in typed)
            {
                if (raw == ' ' || raw == '-' || raw == '\t')
                {
                    continue;
                }
                char x = char.ToUpperInvariant(raw);
                if (x == 'O')
                {
                    x = '0';
                }
                else if (x == 'I' || x == 'L')
                {
                    x = '1';
                }
                if (Alphabet.IndexOf(x) < 0)
                {
                    bad = true;
                }
                if (n < Length)
                {
                    c[n] = x;
                }
                n++;
            }
            if (n != Length)
            {
                Array.Clear(c, 0, c.Length);
                return null;
            }
            if (bad || Alphabet[Check(c)] != c[DataLength])
            {
                Array.Clear(c, 0, c.Length);
                problem = TypoMessage;
                return null;
            }
            problem = null;
            string code = new string(c);
            Array.Clear(c, 0, c.Length);
            return code;
        }

        // Weighted sum of the 24 data characters mod 32 with odd weights 1, 3, 5, ...: odd weights
        // are invertible mod 32, so any single wrong character changes the sum.
        private static int Check(char[] c)
        {
            int sum = 0;
            for (int i = 0; i < DataLength; i++)
            {
                sum += (2 * i + 1) * Alphabet.IndexOf(c[i]);
            }
            return sum % 32;
        }
    }

    internal enum BackupStatus
    {
        Ok,
        NotBackup,     // not a PlugPass backup file
        NewerVersion,  // made by a newer PlugPass
        Damaged,       // a PlugPass backup, but cut off, tampered with or with impossible fields
        BadCode,       // the typed code has a typo or the wrong length (caught before decrypting)
        WrongCode,     // a valid code that doesn't open this file (or the file was changed)
    }

    // What a restore or an import did (Vault.Merge).
    internal sealed class MergeResult
    {
        internal int Added;
        internal int Updated;
        internal int Same;    // already on the drive (restore: up to date; import: already saved)
        internal int Skipped; // invalid: not https, empty, too long
        internal int Full;    // not added: the vault is full
        internal readonly List<string> AddedLogins = new List<string>(); // "github.com (alice)"
        internal readonly List<string> UpdatedLogins = new List<string>();

        internal bool Changed
        {
            get { return Added + Updated > 0; }
        }

        // "Added 12, updated 3, already up to date 40, skipped 1."
        internal string RestoreSummary()
        {
            string s = "Added " + Added + ", updated " + Updated + ", already up to date " + Same + ", skipped " + Skipped + ".";
            if (Full > 0)
            {
                s += " The saved logins are full (" + Vault.MaxEntries + "), so " + Full + " more weren't added.";
            }
            return s;
        }
    }

    // The saved logins of one backup file.
    internal sealed class BackupContents
    {
        internal string Created;
        internal List<LoginEntry> Entries; // fields may be null or invalid: a restore skips those
    }

    // A backup of the saved logins: PlugPass-backup-<date>.ppbackup, in a folder the person chooses.
    //
    // Format version 1 (all integers little-endian), encrypt-then-MAC:
    //   0  "PPBK" (4)   4  version = 1 (2)   6  PBKDF2 iterations (4)   10  salt (16)   26  IV (16)
    //   42 ciphertext length (4)   46 AES-256-CBC (PKCS#7) of the UTF-8 JSON   then HMAC-SHA256 (32)
    //   over everything before it.
    // Keys: PBKDF2-SHA256(normalised recovery code (ASCII), salt, iterations, 64): the first 32 bytes
    // encrypt, the last 32 MAC. The MAC is checked (fixed time) before anything is decrypted. JSON:
    //   { "format": "plugpass-backup", "version": 1, "created": UTC,
    //     "entries": [ { origin, username, password, created, updated } ] }
    // Entry ids are not kept: a restore makes new ones. Unknown versions are refused, never repaired.
    internal static class Backup
    {
        internal const string Extension = ".ppbackup";
        internal const ushort FormatVersion = 1;
        internal const string FormatName = "plugpass-backup";
        internal const int Iterations = 600000;
        internal const int MaxIterations = 5000000; // a planted file can't make the restore take hours
        internal const int MaxJsonBytes = Vault.MaxFileBytes; // any vault the drive holds can be backed up
        private const int SaltLength = 16;
        private const int IvLength = 16;
        private const int MacLength = 32;
        private const int HeaderLength = 4 + 2 + 4 + SaltLength + IvLength + 4; // 46
        internal const int MaxFileBytes = HeaderLength + MaxJsonBytes + 16 + MacLength;
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("PPBK");

        internal static string Describe(BackupStatus status, string codeProblem)
        {
            switch (status)
            {
                case BackupStatus.NotBackup:
                    return "This isn't a PlugPass backup file.";
                case BackupStatus.NewerVersion:
                    return "This backup was made by a newer PlugPass. Update PlugPass to restore it; the file was left as it is.";
                case BackupStatus.BadCode:
                    return codeProblem ?? RecoveryCode.TypoMessage;
                case BackupStatus.WrongCode:
                    return "That recovery code doesn't open this backup. Check that it's the code written down for this file (the date in its name).";
                case BackupStatus.Damaged:
                    return "This backup file is damaged or cut off, so it can't be restored.";
                default:
                    return "";
            }
        }

        // The file name for a backup made today (local date), before any "-2", "-3" ...
        internal static string BaseName(DateTime local)
        {
            return "PlugPass-backup-" + local.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        }

        // Encrypts the logins under the code (normalised) into a v1 file.
        internal static byte[] Encode(IEnumerable<LoginEntry> entries, string code, string created)
        {
            List<object> items = new List<object>();
            foreach (LoginEntry e in entries)
            {
                Dictionary<string, object> m = new Dictionary<string, object>();
                m["origin"] = e.Origin;
                m["username"] = e.Username;
                m["password"] = e.Password;
                m["created"] = e.Created;
                m["updated"] = e.Updated;
                items.Add(m);
            }
            if (items.Count > Vault.MaxEntries)
            {
                throw new ArgumentException("Too many logins for one backup.");
            }
            Dictionary<string, object> doc = new Dictionary<string, object>();
            doc["format"] = FormatName;
            doc["version"] = (int)FormatVersion;
            doc["created"] = created;
            doc["entries"] = items;
            string json;
            try
            {
                json = Json.Write(doc, MaxJsonBytes);
            }
            catch (InvalidOperationException)
            {
                throw new ArgumentException("The saved logins are too large for a backup."); // over MaxJsonLength
            }
            byte[] plain = Bytes.Utf8(json);
            byte[] enc = null;
            byte[] mac = null;
            try
            {
                if (plain.Length > MaxJsonBytes)
                {
                    throw new ArgumentException("The saved logins are too large for a backup.");
                }
                byte[] salt = KeyFile.Random(SaltLength);
                byte[] iv = KeyFile.Random(IvLength);
                DeriveKeys(code, salt, Iterations, out enc, out mac);
                byte[] ct;
                using (Aes aes = NewAes(enc, iv))
                using (ICryptoTransform t = aes.CreateEncryptor())
                {
                    ct = t.TransformFinalBlock(plain, 0, plain.Length);
                }
                byte[] signed = Bytes.Concat(Magic, BitConverter.GetBytes(FormatVersion), BitConverter.GetBytes(Iterations),
                    salt, iv, BitConverter.GetBytes(ct.Length), ct);
                using (HMACSHA256 h = new HMACSHA256(mac))
                {
                    return Bytes.Concat(signed, h.ComputeHash(signed));
                }
            }
            finally
            {
                Clear(plain);
                Clear(enc);
                Clear(mac);
            }
        }

        // The file's structure, without a code: Ok when it looks like a v1 backup this PlugPass can
        // try to open.
        internal static BackupStatus Inspect(byte[] all)
        {
            if (all == null || all.Length < Magic.Length + 2)
            {
                return BackupStatus.NotBackup;
            }
            for (int i = 0; i < Magic.Length; i++)
            {
                if (all[i] != Magic[i])
                {
                    return BackupStatus.NotBackup;
                }
            }
            ushort version = BitConverter.ToUInt16(all, 4);
            if (version > FormatVersion)
            {
                return BackupStatus.NewerVersion;
            }
            if (version != FormatVersion || all.Length > MaxFileBytes || all.Length < HeaderLength + 16 + MacLength)
            {
                return BackupStatus.Damaged;
            }
            int iterations = BitConverter.ToInt32(all, 6);
            int ctLength = BitConverter.ToInt32(all, HeaderLength - 4);
            if (iterations < Iterations || iterations > MaxIterations
                || ctLength <= 0 || ctLength % 16 != 0 || ctLength != all.Length - HeaderLength - MacLength)
            {
                return BackupStatus.Damaged;
            }
            return BackupStatus.Ok;
        }

        // Checks the structure, the code (check character), then the MAC, and only then decrypts and
        // parses. contents is null unless the status is Ok. Never changes anything.
        internal static BackupStatus Decode(byte[] all, string typedCode, out BackupContents contents, out string codeProblem)
        {
            contents = null;
            codeProblem = null;
            BackupStatus status = Inspect(all);
            if (status != BackupStatus.Ok)
            {
                return status;
            }
            string code = RecoveryCode.Normalize(typedCode, out codeProblem);
            if (code == null)
            {
                return BackupStatus.BadCode;
            }
            byte[] enc;
            byte[] mac;
            byte[] salt = Slice(all, 10, SaltLength);
            DeriveKeys(code, salt, BitConverter.ToInt32(all, 6), out enc, out mac);
            byte[] plain = null;
            try
            {
                using (HMACSHA256 h = new HMACSHA256(mac))
                {
                    byte[] expected = h.ComputeHash(all, 0, all.Length - MacLength);
                    if (!Bytes.FixedTimeEquals(expected, Slice(all, all.Length - MacLength, MacLength)))
                    {
                        return BackupStatus.WrongCode;
                    }
                }
                using (Aes aes = NewAes(enc, Slice(all, 26, IvLength)))
                using (ICryptoTransform t = aes.CreateDecryptor())
                {
                    plain = t.TransformFinalBlock(all, HeaderLength, all.Length - HeaderLength - MacLength);
                }
                if (plain.Length > MaxJsonBytes)
                {
                    return BackupStatus.Damaged;
                }
                Dictionary<string, object> doc = Json.Parse(new UTF8Encoding(false, true).GetString(plain), MaxJsonBytes);
                return FromJson(doc, out contents);
            }
            catch (CryptographicException)
            {
                return BackupStatus.Damaged;
            }
            catch (ArgumentException)
            {
                return BackupStatus.Damaged; // bad UTF-8 or JSON
            }
            catch (InvalidOperationException)
            {
                return BackupStatus.Damaged;
            }
            finally
            {
                Clear(plain);
                Clear(enc);
                Clear(mac);
            }
        }

        // Reads a backup file (read-only, at most MaxFileBytes) and decodes it. IOException when it
        // can't be read at all.
        internal static BackupStatus Read(string path, string typedCode, out BackupContents contents, out string codeProblem)
        {
            byte[] all = ReadFile(path);
            if (all == null)
            {
                contents = null;
                codeProblem = null;
                return BackupStatus.Damaged; // over the size limit
            }
            return Decode(all, typedCode, out contents, out codeProblem);
        }

        // The whole file, or null when it is larger than any backup can be.
        internal static byte[] ReadFile(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (fs.Length > MaxFileBytes)
                {
                    return null;
                }
                byte[] all = new byte[fs.Length];
                int read = 0;
                while (read < all.Length)
                {
                    int n = fs.Read(all, read, all.Length - read);
                    if (n <= 0)
                    {
                        throw new IOException("The backup file was cut short while reading it.");
                    }
                    read += n;
                }
                return all;
            }
        }

        // Writes a backup of the logins into folder under a new recovery code (returned, normalised):
        // to a temp file first, read back and opened with the code, then renamed to
        // PlugPass-backup-<date>.ppbackup ("-2", "-3" ... when that name is taken; nothing is ever
        // overwritten). Returns the new file's path. IOException / UnauthorizedAccessException when
        // the folder can't be written; nothing is left behind then.
        internal static string Write(string folder, IList<LoginEntry> entries, out string code)
        {
            if (!Directory.Exists(folder))
            {
                throw new IOException("That folder doesn't exist.");
            }
            code = RecoveryCode.New();
            byte[] all = Encode(entries, code, DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"));
            string baseName = BaseName(DateTime.Now);
            string temp = Path.Combine(folder, baseName + "-" + Program.Hex(KeyFile.Random(4)) + ".tmp");
            try
            {
                using (FileStream fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    fs.Write(all, 0, all.Length);
                    fs.Flush(true);
                }
                TestCorruptTemp(temp);
                BackupContents back;
                string problem;
                byte[] reread = ReadFile(temp);
                if (reread == null || Decode(reread, code, out back, out problem) != BackupStatus.Ok || back.Entries.Count != entries.Count)
                {
                    throw new IOException("The backup didn't read back correctly from that folder; no backup was made.");
                }
                for (int n = 1; n < 1000; n++)
                {
                    string target = Path.Combine(folder, baseName + (n == 1 ? "" : "-" + n) + Extension);
                    if (File.Exists(target) || Directory.Exists(target))
                    {
                        continue;
                    }
                    try
                    {
                        File.Move(temp, target); // never replaces an existing file
                        return target;
                    }
                    catch (IOException)
                    {
                        if (!File.Exists(target) && !Directory.Exists(target))
                        {
                            throw;
                        }
                        // taken meanwhile: try the next name
                    }
                }
                throw new IOException("That folder already has too many PlugPass backups from today.");
            }
            catch
            {
                DriveFile.DeleteQuietly(temp);
                throw;
            }
        }

        // True when folder is on the drive the logins come from (a backup there is lost with it).
        internal static bool OnSameDrive(string folder, string root)
        {
            try
            {
                return string.Equals(Path.GetPathRoot(Path.GetFullPath(folder)), Path.GetPathRoot(Path.GetFullPath(root)),
                    StringComparison.OrdinalIgnoreCase);
            }
            catch (ArgumentException)
            {
                return false;
            }
            catch (NotSupportedException)
            {
                return false;
            }
        }

        private static BackupStatus FromJson(Dictionary<string, object> doc, out BackupContents contents)
        {
            contents = null;
            if (doc == null || Json.Str(doc, "format") != FormatName)
            {
                return BackupStatus.Damaged;
            }
            object version;
            if (!doc.TryGetValue("version", out version) || !(version is int))
            {
                return BackupStatus.Damaged;
            }
            if ((int)version > FormatVersion)
            {
                return BackupStatus.NewerVersion;
            }
            if ((int)version != FormatVersion)
            {
                return BackupStatus.Damaged;
            }
            object[] items = Json.Arr(doc, "entries");
            if (items == null || items.Length > Vault.MaxEntries)
            {
                return BackupStatus.Damaged;
            }
            BackupContents c = new BackupContents();
            c.Created = Json.Str(doc, "created");
            c.Entries = new List<LoginEntry>(items.Length);
            foreach (object o in items)
            {
                Dictionary<string, object> m = o as Dictionary<string, object>;
                LoginEntry e = new LoginEntry();
                if (m != null)
                {
                    e.Origin = Json.Str(m, "origin");
                    e.Username = Json.Str(m, "username");
                    e.Password = Json.Str(m, "password");
                    e.Created = Json.Str(m, "created");
                    e.Updated = Json.Str(m, "updated");
                }
                c.Entries.Add(e); // an entry of the wrong shape is skipped (and counted) by the restore
            }
            contents = c;
            return BackupStatus.Ok;
        }

        private static void DeriveKeys(string code, byte[] salt, int iterations, out byte[] enc, out byte[] mac)
        {
            byte[] p = Encoding.ASCII.GetBytes(code);
            byte[] dk = Pbkdf2.DeriveSha256(p, salt, iterations, 64);
            Clear(p);
            enc = Slice(dk, 0, 32);
            mac = Slice(dk, 32, 32);
            Clear(dk);
        }

        // Test build only: PLUGPASS_TEST_CORRUPT_BACKUP=1 damages the temp file before it is read back.
        [Conditional("TESTHOOKS")]
        private static void TestCorruptTemp(string temp)
        {
#if TESTHOOKS
            if (Environment.GetEnvironmentVariable("PLUGPASS_TEST_CORRUPT_BACKUP") == "1")
            {
                byte[] b = File.ReadAllBytes(temp);
                b[b.Length - 1] ^= 1;
                File.WriteAllBytes(temp, b);
            }
#endif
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

        private static void Clear(byte[] b)
        {
            if (b != null)
            {
                Array.Clear(b, 0, b.Length);
            }
        }

        private static byte[] Slice(byte[] a, int offset, int count)
        {
            byte[] r = new byte[count];
            Buffer.BlockCopy(a, offset, r, 0, count);
            return r;
        }
    }
}
