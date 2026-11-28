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
        WrongPassphrase,
        NotLinked,      // wrap B is missing or belongs to another key: only the passphrase opens it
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
    //
    // Each wrap: IV (16), AES-256-CBC of V (48), HMAC-SHA256 over the IV and ciphertext (32), under
    // encKey / macKey = HMAC-SHA256(base, wrap label), where the base is
    //   wrap A: PBKDF2-SHA256(passphrase (NFC, UTF-8), salt, iterations, 32)
    //   wrap B: HMAC-SHA256(master secret, "PlugPass vault wrap v1"); the master only comes out of
    //           plugpass.ppkey with the PIN on the PC that set the drive up.
    // A wrap only yields V; the whole-file MAC under V is still checked before anything is decrypted.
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
        private const int WrapAOffset = 48;
        private const int WrapBOffset = 144;
        private const int WrapLength = 96;
        internal const int MinPassphraseLength = 12;
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("PPVAULT1");

        private readonly string _root;
        private byte[] _header;
        private byte[] _body; // IV + ciphertext + MAC, as last read or written
        private byte[] _v; // the vault key, while unlocked (needed to rewrite a wrap)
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
                case VaultStatus.WrongPassphrase:
                    return "That passphrase doesn't open the saved logins on this drive.";
                case VaultStatus.NotLinked:
                    return "The saved logins on this drive aren't linked to this drive's PlugPass key. Open them with the passphrase.";
                case VaultStatus.UnknownVersion:
                    return "The saved logins on this drive use format version " + foundVersion
                        + ", which this PlugPass can't read. Update PlugPass to open them.";
                default:
                    return "The saved logins on this drive are damaged.";
            }
        }

        // Null when the passphrase is acceptable; otherwise what's wrong with it, in plain words.
        // (Phase 7 task 4 adds the common-password check.)
        internal static string CheckPassphrase(string passphrase)
        {
            if (passphrase == null || passphrase.Length < MinPassphraseLength)
            {
                return "The passphrase must have at least " + MinPassphraseLength + " characters.";
            }
            if (passphrase.Length > MaxField)
            {
                return "The passphrase can have at most " + MaxField + " characters.";
            }
            foreach (char c in passphrase)
            {
                if (char.IsControl(c))
                {
                    return "The passphrase can't contain control characters.";
                }
            }
            return null;
        }

        // Makes a new, empty vault with a random vault key, wrapped under the passphrase (A) and the
        // master secret of the drive key with this ID (B). Refuses to overwrite one.
        internal static Vault Create(string root, byte[] keyId, byte[] master, string passphrase)
        {
            string problem = CheckPassphrase(passphrase);
            if (problem != null)
            {
                throw new ArgumentException(problem);
            }
            if (keyId == null || keyId.Length != KeyIdLength || master == null || master.Length != 32)
            {
                throw new ArgumentException("Bad key ID or master secret.");
            }
            if (Exists(root))
            {
                throw new IOException("This drive already has saved logins.");
            }
            Vault vault = new Vault(root);
            vault._header = new byte[HeaderLength];
            Buffer.BlockCopy(Magic, 0, vault._header, 0, Magic.Length);
            vault._header[8] = FormatVersion;
            Buffer.BlockCopy(BitConverter.GetBytes(Iterations), 0, vault._header, IterationsOffset, 4);
            byte[] v = KeyFile.Random(VaultKeyLength);
            vault.SetKey(v);
            Clear(v);
            vault.Entries = new List<LoginEntry>();
            vault.SetPassphraseWrap(passphrase);
            vault.SetMasterWrap(keyId, master);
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

        // Opens wrap A with the passphrase (PBKDF2 with the file's salt and iterations), then Unlock.
        internal VaultStatus UnlockWithPassphrase(string passphrase)
        {
            if (passphrase == null || passphrase.Length > MaxField)
            {
                return VaultStatus.WrongPassphrase;
            }
            byte[] baseKey = PassphraseBase(passphrase);
            byte[] v = Unwrap(WrapAOffset, baseKey);
            Clear(baseKey);
            if (v == null)
            {
                return VaultStatus.WrongPassphrase;
            }
            VaultStatus status = Unlock(v);
            Clear(v);
            return status;
        }

        // Opens wrap B with the master secret of the drive key with this ID, then Unlock. NotLinked
        // when the vault has no wrap B or it was made for another key.
        internal VaultStatus UnlockWithMaster(byte[] keyId, byte[] master)
        {
            if (keyId == null || master == null || !Bytes.FixedTimeEquals(keyId, KeyId) || IsZero(_header, WrapBOffset, WrapLength))
            {
                return VaultStatus.NotLinked;
            }
            byte[] baseKey = MasterBase(master);
            byte[] v = Unwrap(WrapBOffset, baseKey);
            Clear(baseKey);
            if (v == null)
            {
                return VaultStatus.Damaged; // the right key, but its wrap doesn't verify
            }
            VaultStatus status = Unlock(v);
            Clear(v);
            return status;
        }

        // Rewrites wrap A under a new passphrase (new salt) and saves; wrap B is untouched.
        internal void ChangePassphrase(string passphrase)
        {
            RequireUnlocked();
            string problem = CheckPassphrase(passphrase);
            if (problem != null)
            {
                throw new ArgumentException(problem);
            }
            SetPassphraseWrap(passphrase);
            Save();
        }

        // Links the vault to a (new) drive key: rewrites wrap B and the key ID and saves; wrap A is
        // untouched. Used after a wiped key file was replaced by a new one.
        internal void LinkKey(byte[] keyId, byte[] master)
        {
            RequireUnlocked();
            if (keyId == null || keyId.Length != KeyIdLength || master == null || master.Length != 32)
            {
                throw new ArgumentException("Bad key ID or master secret.");
            }
            SetMasterWrap(keyId, master);
            Save();
        }

        // Forgets the keys and the entries.
        internal void Lock()
        {
            Clear(_v);
            Clear(_encKey);
            Clear(_macKey);
            _v = null;
            _encKey = null;
            _macKey = null;
            Entries = null;
        }

        private void SetPassphraseWrap(string passphrase)
        {
            Buffer.BlockCopy(KeyFile.Random(16), 0, _header, SaltOffset, 16);
            byte[] baseKey = PassphraseBase(passphrase);
            Buffer.BlockCopy(Wrap(baseKey), 0, _header, WrapAOffset, WrapLength);
            Clear(baseKey);
        }

        private void SetMasterWrap(byte[] keyId, byte[] master)
        {
            Buffer.BlockCopy(keyId, 0, _header, KeyIdOffset, KeyIdLength);
            byte[] baseKey = MasterBase(master);
            Buffer.BlockCopy(Wrap(baseKey), 0, _header, WrapBOffset, WrapLength);
            Clear(baseKey);
        }

        private byte[] PassphraseBase(string passphrase)
        {
            byte[] p = Bytes.Utf8(passphrase.Normalize(NormalizationForm.FormC));
            byte[] baseKey = Pbkdf2.DeriveSha256(p, Slice(_header, SaltOffset, 16), BitConverter.ToInt32(_header, IterationsOffset), 32);
            Clear(p);
            return baseKey;
        }

        private static byte[] MasterBase(byte[] master)
        {
            using (HMACSHA256 h = new HMACSHA256(master))
            {
                return h.ComputeHash(Bytes.Utf8("PlugPass vault wrap v1"));
            }
        }

        // V under keys derived from baseKey: IV (16) + AES-256-CBC of V (48) + HMAC over both (32).
        private byte[] Wrap(byte[] baseKey)
        {
            byte[] enc;
            byte[] mac;
            WrapKeys(baseKey, out enc, out mac);
            byte[] iv = KeyFile.Random(IvLength);
            byte[] ct;
            using (Aes aes = NewAes(enc, iv))
            using (ICryptoTransform t = aes.CreateEncryptor())
            {
                ct = t.TransformFinalBlock(_v, 0, _v.Length);
            }
            byte[] signed = Bytes.Concat(iv, ct);
            byte[] wrap;
            using (HMACSHA256 h = new HMACSHA256(mac))
            {
                wrap = Bytes.Concat(signed, h.ComputeHash(signed));
            }
            Clear(enc);
            Clear(mac);
            return wrap;
        }

        // V from the wrap at offset, or null when its MAC doesn't verify under baseKey.
        private byte[] Unwrap(int offset, byte[] baseKey)
        {
            byte[] enc;
            byte[] mac;
            WrapKeys(baseKey, out enc, out mac);
            try
            {
                byte[] signed = Slice(_header, offset, IvLength + 48);
                using (HMACSHA256 h = new HMACSHA256(mac))
                {
                    if (!Bytes.FixedTimeEquals(h.ComputeHash(signed), Slice(_header, offset + IvLength + 48, MacLength)))
                    {
                        return null;
                    }
                }
                byte[] v;
                using (Aes aes = NewAes(enc, Slice(signed, 0, IvLength)))
                using (ICryptoTransform t = aes.CreateDecryptor())
                {
                    v = t.TransformFinalBlock(signed, IvLength, 48);
                }
                if (v.Length != VaultKeyLength)
                {
                    Clear(v);
                    return null;
                }
                return v;
            }
            catch (CryptographicException)
            {
                return null;
            }
            finally
            {
                Clear(enc);
                Clear(mac);
            }
        }

        private static void WrapKeys(byte[] baseKey, out byte[] enc, out byte[] mac)
        {
            using (HMACSHA256 h = new HMACSHA256(baseKey))
            {
                enc = h.ComputeHash(Bytes.Utf8("PlugPass vault wrap enc v1"));
                mac = h.ComputeHash(Bytes.Utf8("PlugPass vault wrap mac v1"));
            }
        }

        private static bool IsZero(byte[] a, int offset, int count)
        {
            int any = 0;
            for (int i = offset; i < offset + count; i++)
            {
                any |= a[i];
            }
            return any == 0;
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
                using (Aes aes = NewAes(_encKey, iv))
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
            _v = (byte[])vaultKey.Clone();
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
                using (Aes aes = NewAes(_encKey, iv))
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

        private static Aes NewAes(byte[] key, byte[] iv)
        {
            Aes aes = new AesCryptoServiceProvider();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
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
