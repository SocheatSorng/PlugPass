using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PlugPass
{
    internal sealed class LoginEntry
    {
        internal string Id;        // random, hex
        internal string Origin;    // "https://host[:port]", exactly as the browser reports it
        internal string Username;
        internal string Password;
        internal string Created;   // ISO 8601 UTC
        internal string Updated;
    }

    internal enum VaultStatus
    {
        Ok,
        NoVault,        // the drive has no vault: no saved logins
        Damaged,        // unreadable, tampered with, or not opened by this vault key
        UnknownVersion, // a format this PlugPass can't read
    }

    // The saved logins on a USB drive: <drive>\PlugPass\plugpass.ppvault.
    //
    // Format version 1 (all integers little-endian), encrypt-then-MAC:
    //   0   "PPVAULT1" (8)          8  version = 1 (1), reserved = 0 (3)
    //   12  key ID of the drive's plugpass.ppkey (16): which master secret wrap B belongs to
    //   28  passphrase PBKDF2 iterations (4)        32  passphrase salt (16)
    //   48  wrap A: V under the passphrase (96)     144 wrap B: V under the master secret (96; 0 = none)
    //   240 IV (16), AES-256-CBC of the UTF-8 JSON entries, then HMAC-SHA256 (32) over everything before.
    //
    // V is a random 32-byte vault key; encKey / macKey = HMAC-SHA256(V, label), so V is never used
    // directly. The MAC is checked before anything is decrypted or parsed. Entries JSON:
    //   { "version": 1, "entries": [ { id, origin, username, password, created, updated } ] }
    // The wraps are filled in by phase 7 task 2; this class works with V itself.
    internal sealed class Vault
    {
        internal const string FileName = "plugpass.ppvault";
        internal const byte FormatVersion = 1;
        internal const int EntriesVersion = 1;
        internal const int MaxField = 1024;
        internal const int MaxEntries = 5000;
        internal const int MaxFileBytes = 8 * 1024 * 1024;
        internal const int Iterations = 600000;
        private const int MaxIterations = 5000000; // a planted file can't make each unlock take hours
        internal const int KeyIdLength = 16;
        internal const int VaultKeyLength = 32;
        private const int KeyIdOffset = 12;
        private const int IterationsOffset = 28;
        private const int SaltOffset = 32;
        private const int HeaderLength = 240;
        private const int IvLength = 16;
        private const int MacLength = 32;
        private const int MinFileBytes = HeaderLength + IvLength + 16 + MacLength;
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("PPVAULT1");

        private readonly string _root;
        private byte[] _header;
        private byte[] _body; // IV + ciphertext + MAC, as last read or written
        private byte[] _encKey;
        private byte[] _macKey;

        private Vault(string root)
        {
            _root = root;
        }

        internal byte[] KeyId
        {
            get { return Slice(_header, KeyIdOffset, KeyIdLength); }
        }

        // Set after a successful Unlock (or Create); null while locked.
        internal List<LoginEntry> Entries { get; private set; }

        internal static string PathFor(string root)
        {
            return Path.Combine(Path.Combine(root, KeyFile.FolderName), FileName);
        }

        internal static bool Exists(string root)
        {
            return File.Exists(PathFor(root));
        }

        // A plain-words message for a status other than Ok.
        internal static string Describe(VaultStatus status, int foundVersion)
        {
            switch (status)
            {
                case VaultStatus.NoVault:
                    return "This drive has no saved logins.";
                case VaultStatus.UnknownVersion:
                    return "The saved logins on this drive use format version " + foundVersion
                        + ", which this PlugPass can't read. Update PlugPass to open them.";
                default:
                    return "The saved logins on this drive are damaged.";
            }
        }

        // Makes a new, empty vault for the drive whose key has this ID. Refuses to overwrite one.
        internal static Vault Create(string root, byte[] keyId, byte[] vaultKey)
        {
            if (keyId == null || keyId.Length != KeyIdLength || vaultKey == null || vaultKey.Length != VaultKeyLength)
            {
                throw new ArgumentException("Bad key ID or vault key.");
            }
            if (Exists(root))
            {
                throw new IOException("This drive already has saved logins.");
            }
            Vault vault = new Vault(root);
            vault._header = new byte[HeaderLength];
            Buffer.BlockCopy(Magic, 0, vault._header, 0, Magic.Length);
            vault._header[8] = FormatVersion;
            Buffer.BlockCopy(keyId, 0, vault._header, KeyIdOffset, KeyIdLength);
            Buffer.BlockCopy(BitConverter.GetBytes(Iterations), 0, vault._header, IterationsOffset, 4);
            Buffer.BlockCopy(KeyFile.Random(16), 0, vault._header, SaltOffset, 16);
            vault.SetKey(vaultKey);
            vault.Entries = new List<LoginEntry>();
            Directory.CreateDirectory(Path.Combine(root, KeyFile.FolderName));
            vault.Save();
            return vault;
        }

        // Reads the file and checks its structure (no key needed). Null unless status is Ok;
        // foundVersion is the file's version byte when status is UnknownVersion.
        internal static Vault Load(string root, out VaultStatus status, out int foundVersion)
        {
            byte[] all = ReadChecked(PathFor(root), out status, out foundVersion);
            if (all == null)
            {
                return null;
            }
            Vault vault = new Vault(root);
            vault._header = Slice(all, 0, HeaderLength);
            vault._body = Slice(all, HeaderLength, all.Length - HeaderLength);
            return vault;
        }

        private static byte[] ReadChecked(string path, out VaultStatus status, out int foundVersion)
        {
            status = VaultStatus.Damaged;
            foundVersion = 0;
            try
            {
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists)
                {
                    status = Directory.Exists(path) ? VaultStatus.Damaged : VaultStatus.NoVault;
                    return null;
                }
                if (fi.Length > MaxFileBytes || DriveFile.IsLink(fi.Attributes) || DriveFile.IsLink(File.GetAttributes(Path.GetDirectoryName(path))))
                {
                    return null;
                }
                byte[] all = File.ReadAllBytes(path);
                if (all.Length < Magic.Length + 1 || !StartsWithMagic(all))
                {
                    return null;
                }
                if (all[8] != FormatVersion)
                {
                    foundVersion = all[8];
                    status = VaultStatus.UnknownVersion;
                    return null;
                }
                if (all.Length < MinFileBytes || (all.Length - HeaderLength - IvLength - MacLength) % 16 != 0)
                {
                    return null;
                }
                int iterations = BitConverter.ToInt32(all, IterationsOffset);
                if (iterations < Iterations || iterations > MaxIterations)
                {
                    return null;
                }
                status = VaultStatus.Ok;
                return all;
            }
            catch (IOException)
            {
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }
        }

        // Checks the MAC with V, then decrypts and checks the entries. On anything but Ok the vault
        // stays locked and nothing in it was decrypted (MAC failure) or kept (bad contents).
        internal VaultStatus Unlock(byte[] vaultKey)
        {
            if (vaultKey == null || vaultKey.Length != VaultKeyLength || _body == null)
            {
                return VaultStatus.Damaged;
            }
            SetKey(vaultKey);
            byte[] signed = Bytes.Concat(_header, Slice(_body, 0, _body.Length - MacLength));
            if (!Bytes.FixedTimeEquals(Slice(_body, _body.Length - MacLength, MacLength), Mac(signed)))
            {
                Lock();
                return VaultStatus.Damaged;
            }
            List<LoginEntry> entries = Decrypt();
            if (entries == null)
            {
                Lock();
                return VaultStatus.Damaged;
            }
            Entries = entries;
            return VaultStatus.Ok;
        }

        // Forgets the keys and the entries.
        internal void Lock()
        {
            Clear(_encKey);
            Clear(_macKey);
            _encKey = null;
            _macKey = null;
            Entries = null;
        }

        // Null when the login is acceptable; otherwise what's wrong with it, in plain words.
        internal static string CheckLogin(string origin, string username, string password)
        {
            if (!LoginSession.IsFillOrigin(origin))
            {
                return "The site must be an https origin, like https://example.com (no path).";
            }
            if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password)
                || username.Length > MaxField || password.Length > MaxField)
            {
                return "Username and password can't be empty or longer than " + MaxField + " characters.";
            }
            return null;
        }

        // Adds a login and saves. ArgumentException (with a plain-words message) when it is refused.
        internal string Add(string origin, string username, string password)
        {
            RequireUnlocked();
            string problem = CheckLogin(origin, username, password);
            if (problem != null)
            {
                throw new ArgumentException(problem);
            }
            if (Entries.Count >= MaxEntries)
            {
                throw new ArgumentException("The vault is full: it can hold " + MaxEntries + " logins.");
            }
            if (Find(origin, username) != null)
            {
                throw new ArgumentException("A login for this site and username is already saved.");
            }
            string now = Now();
            LoginEntry e = new LoginEntry();
            e.Id = Program.Hex(KeyFile.Random(16));
            e.Origin = origin;
            e.Username = username;
            e.Password = password;
            e.Created = now;
            e.Updated = now;
            Entries.Add(e);
            Save();
            return e.Id;
        }

        // Changes a login and saves. False when there is no login with this id.
        internal bool Update(string id, string origin, string username, string password)
        {
            RequireUnlocked();
            LoginEntry e = ById(id);
            if (e == null)
            {
                return false;
            }
            string problem = CheckLogin(origin, username, password);
            if (problem != null)
            {
                throw new ArgumentException(problem);
            }
            LoginEntry same = Find(origin, username);
            if (same != null && same != e)
            {
                throw new ArgumentException("A login for this site and username is already saved.");
            }
            e.Origin = origin;
            e.Username = username;
            e.Password = password;
            e.Updated = Now();
            Save();
            return true;
        }

        // Deletes a login and saves. False when there is no login with this id.
        internal bool Remove(string id)
        {
            RequireUnlocked();
            LoginEntry e = ById(id);
            if (e == null)
            {
                return false;
            }
            Entries.Remove(e);
            Save();
            return true;
        }

        // Encrypts the entries under V (fresh IV), MACs the whole file and writes it.
        internal void Save()
        {
            RequireUnlocked();
            byte[] plain = Bytes.Utf8(Json.Write(ToJson(Entries), MaxFileBytes));
            try
            {
                if (plain.Length > MaxFileBytes - MinFileBytes)
                {
                    throw new ArgumentException("The saved logins are too large for the vault.");
                }
                byte[] iv = KeyFile.Random(IvLength);
                byte[] ct;
                using (Aes aes = NewAes(iv))
                using (ICryptoTransform enc = aes.CreateEncryptor())
                {
                    ct = enc.TransformFinalBlock(plain, 0, plain.Length);
                }
                byte[] signed = Bytes.Concat(_header, iv, ct);
                _body = Bytes.Concat(iv, ct, Mac(signed));
                DriveFile.Replace(PathFor(_root), Bytes.Concat(_header, _body), "the saved logins");
            }
            finally
            {
                Clear(plain);
            }
        }

        private void SetKey(byte[] vaultKey)
        {
            Lock();
            using (HMACSHA256 h = new HMACSHA256(vaultKey))
            {
                _encKey = h.ComputeHash(Bytes.Utf8("PlugPass vault enc v1"));
                _macKey = h.ComputeHash(Bytes.Utf8("PlugPass vault mac v1"));
            }
        }

        private byte[] Mac(byte[] signed)
        {
            using (HMACSHA256 h = new HMACSHA256(_macKey))
            {
                return h.ComputeHash(signed);
            }
        }

        private List<LoginEntry> Decrypt()
        {
            byte[] plain = null;
            try
            {
                byte[] iv = Slice(_body, 0, IvLength);
                byte[] ct = Slice(_body, IvLength, _body.Length - IvLength - MacLength);
                using (Aes aes = NewAes(iv))
                using (ICryptoTransform dec = aes.CreateDecryptor())
                {
                    plain = dec.TransformFinalBlock(ct, 0, ct.Length);
                }
                Dictionary<string, object> doc = Json.Parse(new UTF8Encoding(false, true).GetString(plain), MaxFileBytes);
                return doc == null ? null : FromJson(doc);
            }
            catch (CryptographicException)
            {
                return null;
            }
            catch (ArgumentException)
            {
                return null; // bad UTF-8 or JSON
            }
            catch (InvalidOperationException)
            {
                return null;
            }
            finally
            {
                Clear(plain);
            }
        }

        private static List<LoginEntry> FromJson(Dictionary<string, object> doc)
        {
            object version;
            if (!doc.TryGetValue("version", out version) || !(version is int) || (int)version != EntriesVersion)
            {
                return null;
            }
            object[] items = Json.Arr(doc, "entries");
            if (items == null || items.Length > MaxEntries)
            {
                return null;
            }
            List<LoginEntry> list = new List<LoginEntry>(items.Length);
            HashSet<string> ids = new HashSet<string>(StringComparer.Ordinal);
            foreach (object o in items)
            {
                Dictionary<string, object> m = o as Dictionary<string, object>;
                if (m == null)
                {
                    return null;
                }
                LoginEntry e = new LoginEntry();
                e.Id = Field(m, "id");
                e.Origin = Field(m, "origin");
                e.Username = Field(m, "username");
                e.Password = Field(m, "password");
                e.Created = Field(m, "created");
                e.Updated = Field(m, "updated");
                if (e.Id == null || e.Origin == null || e.Username == null || e.Password == null
                    || e.Created == null || e.Updated == null || e.Id.Length == 0 || !ids.Add(e.Id))
                {
                    return null;
                }
                list.Add(e);
            }
            return list;
        }

        // A string field of at most MaxField characters, else null.
        private static string Field(Dictionary<string, object> m, string key)
        {
            string s = Json.Str(m, key);
            return s != null && s.Length <= MaxField ? s : null;
        }

        private static Dictionary<string, object> ToJson(List<LoginEntry> entries)
        {
            List<object> items = new List<object>(entries.Count);
            foreach (LoginEntry e in entries)
            {
                Dictionary<string, object> m = new Dictionary<string, object>();
                m["id"] = e.Id;
                m["origin"] = e.Origin;
                m["username"] = e.Username;
                m["password"] = e.Password;
                m["created"] = e.Created;
                m["updated"] = e.Updated;
                items.Add(m);
            }
            Dictionary<string, object> doc = new Dictionary<string, object>();
            doc["version"] = EntriesVersion;
            doc["entries"] = items;
            return doc;
        }

        private LoginEntry ById(string id)
        {
            foreach (LoginEntry e in Entries)
            {
                if (string.Equals(e.Id, id, StringComparison.Ordinal))
                {
                    return e;
                }
            }
            return null;
        }

        private LoginEntry Find(string origin, string username)
        {
            foreach (LoginEntry e in Entries)
            {
                if (string.Equals(e.Origin, origin, StringComparison.Ordinal) && string.Equals(e.Username, username, StringComparison.Ordinal))
                {
                    return e;
                }
            }
            return null;
        }

        private Aes NewAes(byte[] iv)
        {
            Aes aes = new AesCryptoServiceProvider();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = _encKey;
            aes.IV = iv;
            return aes;
        }

        private void RequireUnlocked()
        {
            if (Entries == null || _encKey == null)
            {
                throw new InvalidOperationException("The vault is locked.");
            }
        }

        private static string Now()
        {
            return DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");
        }

        private static bool StartsWithMagic(byte[] all)
        {
            for (int i = 0; i < Magic.Length; i++)
            {
                if (all[i] != Magic[i])
                {
                    return false;
                }
            }
            return true;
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
