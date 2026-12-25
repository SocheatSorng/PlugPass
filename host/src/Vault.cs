using System;
using System.Collections.Generic;
using System.Diagnostics;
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
    //   { "version": 1, "vaultId": hex, "generation": save counter,
    //     "entries": [ { id, origin, username, password, created, updated } ] }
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

        // True when Open had to use the backup because the main file was missing or damaged. The
        // next save replaces the main file and keeps the backup as it is.
        internal bool FromBackup { get; private set; }

        // True when the vault's save counter is lower than this PC has seen before: an older copy was
        // put back on the drive. A save makes it current again.
        internal bool RolledBack { get; private set; }

        internal const string RollbackNotice = "These saved logins are older than the ones this PC opened before: "
            + "an old copy may have been put back on the drive. Check your logins, and change the passphrase if you didn't expect this.";

        private long _generation; // save counter, inside the encrypted JSON
        private string _vaultId;  // random, hex; names this PC's record of the highest counter seen

        internal const string BackupNotice = "The saved logins file on this drive was damaged, so PlugPass opened its backup copy. "
            + "The most recent change may be missing.";

        internal static string PathFor(string root)
        {
            return Path.Combine(Path.Combine(root, KeyFile.FolderName), FileName);
        }

        internal static string BackupPathFor(string root)
        {
            return PathFor(root) + ".bak";
        }

        // True when the drive has a vault (its main file, or only the backup after a cut-off save).
        internal static bool Exists(string root)
        {
            return File.Exists(PathFor(root)) || File.Exists(BackupPathFor(root));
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

        // Null when the passphrase is acceptable; otherwise what's wrong with it (Passphrase.Check:
        // length, characters, the common-password list).
        internal static string CheckPassphrase(string passphrase)
        {
            return Passphrase.Check(passphrase);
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
            vault._vaultId = Program.Hex(KeyFile.Random(16));
            vault.SetPassphraseWrap(passphrase);
            vault.SetMasterWrap(keyId, master);
            Directory.CreateDirectory(Path.Combine(root, KeyFile.FolderName));
            vault.Save();
            return vault;
        }

        // Reads one file and checks its structure (no key needed). Null unless status is Ok;
        // foundVersion is the file's version byte when status is UnknownVersion.
        private static Vault LoadFile(string root, string path, out VaultStatus status, out int foundVersion)
        {
            byte[] all = ReadChecked(path, out status, out foundVersion);
            if (all == null)
            {
                return null;
            }
            Vault vault = new Vault(root);
            vault._header = Slice(all, 0, HeaderLength);
            vault._body = Slice(all, HeaderLength, all.Length - HeaderLength);
            return vault;
        }

        // Opens the vault: reads the main file and unlocks it with "unlock" (one of the Unlock*
        // methods). When the main file is missing or damaged, or its wrap A doesn't open (a damaged
        // salt or wrap looks like a wrong passphrase), it tries the backup the last save kept, then a
        // complete temp file a cut-off save left; FromBackup is then set. A vault that isn't linked or
        // a newer format never falls back. Then it checks the save counter against what this PC saw
        // (RolledBack) and, when the main file opened, repairs a backup a cut-off wrap change left
        // behind and deletes a leftover temp file. Null unless status is Ok. Call while holding KeyLock.
        internal static Vault Open(string root, Func<Vault, VaultStatus> unlock, out VaultStatus status, out int foundVersion)
        {
            Vault vault = OpenFiles(root, unlock, out status, out foundVersion);
            if (vault != null)
            {
                vault.CheckGeneration();
                if (!vault.FromBackup && !vault.RolledBack)
                {
                    vault.SyncBackup();
                    // The main file is good, so a temp file is what's left of a save that was cut off
                    // (its clean-up couldn't reach a pulled drive): that save reported a failure.
                    DriveFile.DeleteQuietly(PathFor(root) + ".tmp");
                }
            }
            return vault;
        }

        private static Vault OpenFiles(string root, Func<Vault, VaultStatus> unlock, out VaultStatus status, out int foundVersion)
        {
            Vault main = LoadFile(root, PathFor(root), out status, out foundVersion);
            if (main != null)
            {
                status = unlock(main);
                if (status == VaultStatus.Ok)
                {
                    return main;
                }
                if (status != VaultStatus.Damaged && status != VaultStatus.WrongPassphrase)
                {
                    return null; // not linked: only the passphrase opens it, whichever file
                }
            }
            else if (status != VaultStatus.NoVault && status != VaultStatus.Damaged)
            {
                return null; // a newer format: an older backup must not replace it
            }
            VaultStatus result = status; // NoVault, Damaged or WrongPassphrase
            foreach (string path in new[] { BackupPathFor(root), PathFor(root) + ".tmp" })
            {
                VaultStatus s;
                int version;
                Vault other = LoadFile(root, path, out s, out version);
                if (other == null)
                {
                    if (s != VaultStatus.NoVault && result == VaultStatus.NoVault)
                    {
                        result = VaultStatus.Damaged;
                    }
                    continue;
                }
                s = unlock(other);
                if (s == VaultStatus.Ok)
                {
                    other.FromBackup = true;
                    status = VaultStatus.Ok;
                    return other;
                }
                if (result == VaultStatus.NoVault)
                {
                    result = s == VaultStatus.WrongPassphrase || s == VaultStatus.NotLinked ? s : VaultStatus.Damaged;
                }
            }
            status = result;
            return null;
        }

        // Compares the save counter with the highest this PC has seen for this vault. Lower means an
        // older copy was put back on the drive (deleted logins and old wraps come back with it); one
        // lower is expected after falling back to the backup.
        private void CheckGeneration()
        {
            if (_vaultId == null)
            {
                return;
            }
            long seen = VaultSeen.Load(_vaultId);
            if (seen >= 0 && _generation < seen - (FromBackup ? 1 : 0))
            {
                RolledBack = true;
            }
            else if (_generation > seen)
            {
                VaultSeen.Save(_vaultId, _generation);
            }
        }

        // The backup normally has the main file's header. If it doesn't (a save that changed a wrap
        // was cut off, or the backup is damaged), it gets the main file again, so an old passphrase or
        // key never keeps opening the backup. Best effort.
        private void SyncBackup()
        {
            string bak = BackupPathFor(_root);
            if (!File.Exists(bak))
            {
                return;
            }
            VaultStatus s;
            int version;
            Vault b = LoadFile(_root, bak, out s, out version);
            if (s == VaultStatus.UnknownVersion || (b != null && Bytes.FixedTimeEquals(b._header, _header)))
            {
                return;
            }
            try
            {
                DriveFile.Replace(bak, Bytes.Concat(_header, _body), "the saved logins backup");
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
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
            if (passphrase == null || passphrase.Length > MaxField || CannotNormalize(passphrase))
            {
                return VaultStatus.WrongPassphrase;
            }
            byte[] baseKey = PassphraseBase(passphrase, Slice(_header, SaltOffset, 16));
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

        // Sets a new passphrase and saves under a NEW vault key, so an old copy of the drive plus the
        // old passphrase opens nothing saved from now on. Wrap B is made again with the master secret
        // of the drive key (keyId, master) when given (the PIN opened the vault on this PC); without
        // it wrap B is cleared, and the PIN opens the vault again only after LinkKey.
        internal void ChangePassphrase(string passphrase, byte[] keyId, byte[] master)
        {
            RequireUnlocked();
            string problem = CheckPassphrase(passphrase);
            if (problem != null)
            {
                throw new ArgumentException(problem);
            }
            if (master != null && (keyId == null || keyId.Length != KeyIdLength || master.Length != 32))
            {
                throw new ArgumentException("Bad key ID or master secret.");
            }
            Reload(); // keep what another window saved since this one opened
            List<LoginEntry> entries = Entries;
            // The site-check file is keyed from V: read it now, write it again under the new V below.
            SiteKeys oldSiteKeys = SiteKeys();
            SiteFileStatus siteStatus = SiteFileStatus.Missing;
            SiteState sites = oldSiteKeys == null ? null : SiteStore.Load(_root, oldSiteKeys, out siteStatus);
            if (oldSiteKeys != null)
            {
                oldSiteKeys.Clear();
            }
            byte[] v = KeyFile.Random(VaultKeyLength);
            SetKey(v); // forgets the old vault key
            Clear(v);
            Entries = entries;
            SetPassphraseWrap(passphrase);
            if (master != null)
            {
                SetMasterWrap(keyId, master);
            }
            else
            {
                Array.Clear(_header, WrapBOffset, WrapLength);
            }
            Save(true);
            if (siteStatus == SiteFileStatus.Ok)
            {
                SiteKeys newSiteKeys = SiteKeys();
                if (newSiteKeys != null)
                {
                    try
                    {
                        SiteStore.Write(_root, newSiteKeys, sites); // best effort: the logins are saved
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                    catch (InvalidOperationException)
                    {
                    }
                    finally
                    {
                        newSiteKeys.Clear();
                    }
                }
            }
        }

        // Links the vault to a (new) drive key: rewrites wrap B and the key ID and saves; wrap A is
        // untouched. Used after a wiped key file was replaced by a new one.
        internal void LinkKey(byte[] keyId, byte[] master)
        {
            RequireUnlocked();
            Reload(); // keep what another window saved since this one opened
            if (keyId == null || keyId.Length != KeyIdLength || master == null || master.Length != 32)
            {
                throw new ArgumentException("Bad key ID or master secret.");
            }
            SetMasterWrap(keyId, master);
            Save(true);
        }

        // The keys of the drive's site-check file (SiteStore), derived from V; null while locked or
        // before the first save gave the vault an ID. The caller clears them. A Lock() on another
        // thread while this runs gives null, never keys made from a half-cleared V.
        internal SiteKeys SiteKeys()
        {
            lock (_keySync)
            {
                if (_v == null || _vaultId == null || IsZero(_v, 0, _v.Length))
                {
                    return null;
                }
                return SiteStore.KeysFrom(_v, _vaultId);
            }
        }

        // Guards _v / _encKey / _macKey between Lock() (any thread) and SiteKeys().
        private readonly object _keySync = new object();

        // Re-reads the entries from the drive (another window may have changed them). Call while
        // holding KeyLock. IOException when the vault can no longer be read with this key.
        internal void Refresh()
        {
            RequireUnlocked();
            Reload();
        }

        // Which vault file is on the drive, without a key: its key ID, iterations and salt (the salt
        // is new with each passphrase). Null when there is no readable main file.
        internal static byte[] HeaderTag(string root)
        {
            try
            {
                string path = PathFor(root);
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists || DriveFile.IsLink(fi.Attributes) || fi.Length < HeaderLength)
                {
                    return null;
                }
                byte[] tag = new byte[SaltOffset + 16 - KeyIdOffset];
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    fs.Seek(KeyIdOffset, SeekOrigin.Begin);
                    int read = 0;
                    while (read < tag.Length)
                    {
                        int n = fs.Read(tag, read, tag.Length - read);
                        if (n <= 0)
                        {
                            return null;
                        }
                        read += n;
                    }
                }
                return tag;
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

        // Re-reads the vault from the drive with the vault key already in memory, so a change another
        // process saved since this one opened is kept, not overwritten. Call while holding KeyLock.
        // IOException when the vault can no longer be read with this key (damaged, or replaced).
        private void Reload()
        {
            byte[] v = (byte[])_v.Clone();
            VaultStatus status;
            int foundVersion;
            Vault fresh = Open(_root, delegate(Vault x) { return x.Unlock(v); }, out status, out foundVersion);
            Clear(v);
            if (fresh == null)
            {
                throw new IOException(Describe(status, foundVersion) + " Nothing was saved.");
            }
            if (fresh.FromBackup && !FromBackup)
            {
                // The main file this one opened was damaged or replaced meanwhile: don't quietly build
                // on the older backup.
                fresh.Lock();
                throw new IOException("The saved logins on this drive were damaged or replaced since they were opened. "
                    + "Nothing was saved; open them again.");
            }
            _header = fresh._header;
            _body = fresh._body;
            Entries = fresh.Entries;
            _generation = fresh._generation;
            _vaultId = fresh._vaultId;
            RolledBack = fresh.RolledBack;
            fresh.Entries = null;
            fresh.Lock();
        }

        // The safe save: write a temp file through to the drive and read it back; keep the current
        // main file as the backup; then move the temp file in. A drive pulled out at any point leaves
        // the old logins (main file, or the backup) or the new ones. When this vault came from the
        // backup, the damaged main file is replaced and the good backup kept.
        // rewrap (a wrap or the vault key changed): the backup gets the NEW file before the main file
        // is replaced, so no old wrap is left beside the new one once the save is done; a cut-off save
        // is evened out by the next Open (SyncBackup) either way.
        private void WriteFile(byte[] all, bool rewrap)
        {
            string path = PathFor(_root);
            string temp = path + ".tmp";
            TestPartialTemp(temp, all);
            DriveFile.WriteNew(temp, all);
            TestCorruptTemp(temp);
            TestCut("temp-written");
            if (!ReadsBack(temp, all.Length))
            {
                DriveFile.DeleteQuietly(temp);
                throw new IOException("The saved logins didn't read back correctly from the drive; nothing was changed.");
            }
            try
            {
                if (rewrap)
                {
                    DriveFile.Replace(BackupPathFor(_root), all, "the saved logins backup");
                    TestCut("rewrap-backup");
                }
                else if (!FromBackup && File.Exists(path))
                {
                    DriveFile.Move(path, BackupPathFor(_root), "the saved logins backup");
                    TestCut("backup-made");
                }
                DriveFile.Move(temp, path, "the saved logins");
            }
            catch (IOException)
            {
                DriveFile.DeleteQuietly(temp);
                throw;
            }
            TestCut("saved");
            FromBackup = false;
        }

        // The temp file as read back: the right length and a MAC that verifies. (Windows may answer
        // from its cache, so this mainly catches a write that failed or went elsewhere.)
        private bool ReadsBack(string temp, int length)
        {
            byte[] back;
            try
            {
                back = File.ReadAllBytes(temp);
            }
            catch (IOException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
            if (back.Length != length || back.Length < MinFileBytes)
            {
                return false;
            }
            return Bytes.FixedTimeEquals(Slice(back, back.Length - MacLength, MacLength), Mac(Slice(back, 0, back.Length - MacLength)));
        }

        // Test build only: PLUGPASS_TEST_CUT_WRITE=<point> ends the process there, as if the drive were
        // pulled out; PLUGPASS_TEST_CORRUPT_TEMP=1 damages the temp file before it is read back.
        [Conditional("TESTHOOKS")]
        internal static void TestCut(string point)
        {
#if TESTHOOKS
            if (Environment.GetEnvironmentVariable("PLUGPASS_TEST_CUT_WRITE") == point)
            {
                Environment.Exit(99);
            }
#endif
        }

        [Conditional("TESTHOOKS")]
        private static void TestPartialTemp(string temp, byte[] all)
        {
#if TESTHOOKS
            if (Environment.GetEnvironmentVariable("PLUGPASS_TEST_CUT_WRITE") == "temp-partial")
            {
                DriveFile.WriteNew(temp, Slice(all, 0, all.Length / 2));
                Environment.Exit(99);
            }
#endif
        }

        [Conditional("TESTHOOKS")]
        private static void TestCorruptTemp(string temp)
        {
#if TESTHOOKS
            if (Environment.GetEnvironmentVariable("PLUGPASS_TEST_CORRUPT_TEMP") == "1")
            {
                byte[] b = File.ReadAllBytes(temp);
                b[b.Length - 1] ^= 1;
                File.WriteAllBytes(temp, b);
            }
#endif
        }

        // Forgets the keys and the entries.
        internal void Lock()
        {
            lock (_keySync)
            {
                Clear(_v);
                Clear(_encKey);
                Clear(_macKey);
                _v = null;
                _encKey = null;
                _macKey = null;
                Entries = null;
            }
        }

        // New salt and wrap A, both made before either goes into the header.
        private void SetPassphraseWrap(string passphrase)
        {
            byte[] salt = KeyFile.Random(16);
            byte[] baseKey = PassphraseBase(passphrase, salt);
            byte[] wrap = Wrap(baseKey);
            Clear(baseKey);
            Buffer.BlockCopy(salt, 0, _header, SaltOffset, 16);
            Buffer.BlockCopy(wrap, 0, _header, WrapAOffset, WrapLength);
        }

        private void SetMasterWrap(byte[] keyId, byte[] master)
        {
            Buffer.BlockCopy(keyId, 0, _header, KeyIdOffset, KeyIdLength);
            byte[] baseKey = MasterBase(master);
            Buffer.BlockCopy(Wrap(baseKey), 0, _header, WrapBOffset, WrapLength);
            Clear(baseKey);
        }

        private byte[] PassphraseBase(string passphrase, byte[] salt)
        {
            byte[] p = Bytes.Utf8(passphrase.Normalize(NormalizationForm.FormC));
            byte[] baseKey = Pbkdf2.DeriveSha256(p, salt, BitConverter.ToInt32(_header, IterationsOffset), 32);
            Clear(p);
            return baseKey;
        }

        // True for text Unicode normalization refuses (an unpaired surrogate, say).
        private static bool CannotNormalize(string s)
        {
            try
            {
                s.Normalize(NormalizationForm.FormC);
                return false;
            }
            catch (ArgumentException)
            {
                return true;
            }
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
            Reload(); // keep what another window saved since this one opened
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
            Reload(); // keep what another window saved since this one opened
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
            Reload(); // keep what another window saved since this one opened
            LoginEntry e = ById(id);
            if (e == null)
            {
                return false;
            }
            Entries.Remove(e);
            Save();
            return true;
        }

        // Merges logins from a backup or an import, then saves once (nothing is written when nothing
        // is added or updated). Each one is matched to the drive's login with the same origin and
        // username (exact): none -> added (with a new id); the same password -> unchanged; another
        // password -> replaced only when newerWins and its "updated" is newer than the drive's (the
        // drive's .bak keeps the previous file). Nothing on the drive is deleted. Invalid logins are
        // skipped and counted, and the vault never grows past MaxEntries. An incoming timestamp that
        // is missing, bad or in the future (a PC whose clock ran ahead) never wins a comparison, and
        // an added login gets now instead. When the save fails, the entries are put back as they were
        // on the drive. Call while holding KeyLock.
        internal MergeResult Merge(IEnumerable<LoginEntry> incoming, bool newerWins)
        {
            RequireUnlocked();
            Reload(); // keep what another window saved since this one opened
            List<LoginEntry> before = Snapshot(Entries);
            try
            {
                MergeResult result = MergeInto(incoming, newerWins);
                if (result.Changed)
                {
                    Save();
                }
                return result;
            }
            catch
            {
                Entries = before; // nothing unsaved stays on screen
                throw;
            }
        }

        private static List<LoginEntry> Snapshot(List<LoginEntry> entries)
        {
            List<LoginEntry> copy = new List<LoginEntry>(entries.Count);
            foreach (LoginEntry e in entries)
            {
                LoginEntry c = new LoginEntry();
                c.Id = e.Id;
                c.Origin = e.Origin;
                c.Username = e.Username;
                c.Password = e.Password;
                c.Created = e.Created;
                c.Updated = e.Updated;
                copy.Add(c);
            }
            return copy;
        }

        private MergeResult MergeInto(IEnumerable<LoginEntry> incoming, bool newerWins)
        {
            MergeResult r = new MergeResult();
            DateTime now = DateTime.UtcNow;
            foreach (LoginEntry b in incoming)
            {
                if (b == null || CheckLogin(b.Origin, b.Username, b.Password) != null)
                {
                    r.Skipped++;
                    continue;
                }
                LoginEntry e = Find(b.Origin, b.Username);
                if (e == null)
                {
                    if (Entries.Count >= MaxEntries)
                    {
                        r.Full++;
                        continue;
                    }
                    LoginEntry n = new LoginEntry();
                    n.Id = Program.Hex(KeyFile.Random(16));
                    n.Origin = b.Origin;
                    n.Username = b.Username;
                    n.Password = b.Password;
                    n.Created = Format(Stamp(b.Created, now, now));
                    n.Updated = Format(Stamp(b.Updated, now, now));
                    Entries.Add(n);
                    r.Added++;
                    r.AddedLogins.Add(SaveLoginForm.Displayed(VaultSetup.SiteName(n.Origin) + " (" + n.Username + ")"));
                }
                else if (string.Equals(e.Password, b.Password, StringComparison.Ordinal))
                {
                    r.Same++;
                }
                else if (newerWins && Stamp(b.Updated, DateTime.MinValue, now) > DriveStamp(e.Updated, now))
                {
                    e.Password = b.Password;
                    e.Updated = Format(Stamp(b.Updated, now, now));
                    r.Updated++;
                    r.UpdatedLogins.Add(SaveLoginForm.Displayed(VaultSetup.SiteName(e.Origin) + " (" + e.Username + ")"));
                }
                else
                {
                    r.Same++;
                }
            }
            return r;
        }

        private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

        // An incoming ISO 8601 UTC time as written by Now(): fallback when missing, bad or later than
        // now (plus a little clock skew), so a backup from a PC whose clock ran ahead never wins.
        private static DateTime Stamp(string iso, DateTime fallback, DateTime now)
        {
            DateTime d;
            if (!TryParseStamp(iso, out d) || d > now + ClockSkew)
            {
                return fallback;
            }
            return d > now ? now : d;
        }

        // The drive's own time: oldest when bad; one in the future counts as now (the drive keeps it).
        private static DateTime DriveStamp(string iso, DateTime now)
        {
            DateTime d;
            if (!TryParseStamp(iso, out d))
            {
                return DateTime.MinValue;
            }
            return d > now ? now : d;
        }

        private static bool TryParseStamp(string iso, out DateTime d)
        {
            d = DateTime.MinValue;
            return iso != null && DateTime.TryParseExact(iso, "yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out d);
        }

        private static string Format(DateTime utc)
        {
            return utc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
        }

        // Encrypts the entries under V (fresh IV), MACs the whole file and writes it.
        internal void Save()
        {
            Save(false);
        }

        // The save counter goes above anything this PC has seen, so saving an older copy (after the
        // rollback warning) makes it the current one.
        private void Save(bool rewrap)
        {
            RequireUnlocked();
            if (_vaultId == null)
            {
                _vaultId = Program.Hex(KeyFile.Random(16));
            }
            _generation = Math.Max(_generation, VaultSeen.Load(_vaultId)) + 1;
            string json;
            try
            {
                json = Json.Write(ToJson(Entries, _generation, _vaultId), MaxFileBytes);
            }
            catch (InvalidOperationException)
            {
                throw new ArgumentException("The saved logins are too large for the vault."); // over MaxJsonLength
            }
            byte[] plain = Bytes.Utf8(json);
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
                WriteFile(Bytes.Concat(_header, _body), rewrap);
                VaultSeen.Save(_vaultId, _generation);
                RolledBack = false;
            }
            finally
            {
                Clear(plain);
            }
        }

        private void SetKey(byte[] vaultKey)
        {
            lock (_keySync)
            {
                Lock();
                _v = (byte[])vaultKey.Clone();
                using (HMACSHA256 h = new HMACSHA256(vaultKey))
                {
                    _encKey = h.ComputeHash(Bytes.Utf8("PlugPass vault enc v1"));
                    _macKey = h.ComputeHash(Bytes.Utf8("PlugPass vault mac v1"));
                }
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
                return doc == null ? null : FromJson(doc, out _generation, out _vaultId);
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

        // "generation" (save counter) and "vaultId" (random, hex) are written by every save; a vault
        // without them (made by the tests) counts as generation 0 with no ID.
        private static List<LoginEntry> FromJson(Dictionary<string, object> doc, out long generation, out string vaultId)
        {
            generation = 0;
            vaultId = null;
            object version;
            if (!doc.TryGetValue("version", out version) || !(version is int) || (int)version != EntriesVersion)
            {
                return null;
            }
            object g;
            if (doc.TryGetValue("generation", out g))
            {
                if (g is int)
                {
                    generation = (int)g;
                }
                else if (g is long)
                {
                    generation = (long)g;
                }
                else
                {
                    return null;
                }
                if (generation < 0)
                {
                    return null;
                }
            }
            if (doc.ContainsKey("vaultId"))
            {
                vaultId = Json.Str(doc, "vaultId");
                if (vaultId == null || !IsHexId(vaultId))
                {
                    return null;
                }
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

        // 32 lowercase hex characters (also safe as a file name).
        private static bool IsHexId(string s)
        {
            if (s.Length != 32)
            {
                return false;
            }
            foreach (char c in s)
            {
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                {
                    return false;
                }
            }
            return true;
        }

        private static Dictionary<string, object> ToJson(List<LoginEntry> entries, long generation, string vaultId)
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
            doc["vaultId"] = vaultId;
            doc["generation"] = generation;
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

    // The highest save counter this PC has seen for each vault, so an older copy put back on the
    // drive is noticed: <DataDir>\vaults\<vault ID>.seen, DPAPI (current user). Another PC has its
    // own record (or none), so it can't tell. Best effort: an unreadable record counts as none.
    internal static class VaultSeen
    {
        private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("PlugPass vault seen v1");

        private static string PathFor(string vaultId)
        {
            return Path.Combine(Path.Combine(AppPaths.DataDir, "vaults"), vaultId + ".seen");
        }

        // -1 when there is no record.
        internal static long Load(string vaultId)
        {
            string path = PathFor(vaultId);
            try
            {
                if (!File.Exists(path))
                {
                    return -1;
                }
                byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, DataProtectionScope.CurrentUser);
                long n;
                return long.TryParse(Encoding.ASCII.GetString(plain), System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out n) ? n : -1;
            }
            catch (CryptographicException)
            {
                return -1;
            }
            catch (IOException)
            {
                return -1;
            }
            catch (UnauthorizedAccessException)
            {
                return -1;
            }
        }

        internal static void Save(string vaultId, long generation)
        {
            string path = PathFor(vaultId);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                string temp = path + ".tmp";
                byte[] plain = Encoding.ASCII.GetBytes(generation.ToString(System.Globalization.CultureInfo.InvariantCulture));
                File.WriteAllBytes(temp, ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser));
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
                File.Move(temp, path);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
