using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace PlugPass
{
    // Turned off on this PC (its half is gone, so nothing signs in), but the drive couldn't be changed.
    internal sealed class KeyLeftOnDriveException : IOException
    {
        internal KeyLeftOnDriveException(Exception why)
            : base("Windows sign-in with this drive is off on this PC, but its key is still on the drive: " + why.Message, why)
        {
        }
    }

    // Windows sign-in with the drive (phase 4). Two halves, each useless alone:
    //
    // On the drive (no PIN by design), an enrolment ID and a random key K for each PC, in
    // <drive>\PlugPass\windows.keys (WindowsKeyList). PlugPass 1.1.1 and older kept a single PC's in
    // <drive>\PlugPass\windows.key (64 bytes), which still works and moves to the list on "Update":
    //   "PPWINKEY" (8) | version = 1 (1) | reserved = 0 (7) | enrolment ID (16) | K (32)
    //
    // On the PC, registry value <enrolment ID hex> (REG_BINARY) in the sign-in key, holding
    // DPAPI(LocalMachine, entropy "PlugPass windows v1") of:
    //   "PPWINBLB" (8) | version = 1 (1) | reserved = 0 (7) | enrolment ID (16) | IV (16)
    //   | AES-256-CBC(encKey, plaintext) | HMAC-SHA256(macKey, everything before) (32)
    //   plaintext: user name length in UTF-16 units (2, LE) | user name (UTF-16LE) | password length (2) | password (UTF-16LE)
    //   encKey = HMAC-SHA256(K, "PlugPass windows enc v1"), macKey = HMAC-SHA256(K, "PlugPass windows mac v1").
    // The sign-in tile writes "<id>.rejected" (REG_DWORD 1) there when Windows rejects the password
    // (changed password): no sign-in screen retries it until the drive is enrolled again.
    //
    // Sign-in key: HKLM\SOFTWARE\PlugPass\SignIn (64-bit view), owner Administrators, access SYSTEM +
    // Administrators only. In the registry, not %ProgramData%: standard users can't create keys under
    // HKLM\SOFTWARE (so they can't plant or own it) and there are no junctions to follow.
    // While an update replaces a key, "<old id>.replaced" (REG_SZ, the new ID) links the two halves, so
    // the next change cleans up after an update that was cut off.
    // The C++ tile (credprov/) reads exactly this format: keep them in step.
    internal static class WindowsKey
    {
        internal const string DriveFileName = "windows.key";
        internal const byte FormatVersion = 1;
        internal const string SignInKey = @"SOFTWARE\PlugPass\SignIn";
        private const int DriveFileLength = 64;
        private static readonly byte[] DriveMagic = Encoding.ASCII.GetBytes("PPWINKEY");
        private static readonly byte[] BlobMagic = Encoding.ASCII.GetBytes("PPWINBLB");
        private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("PlugPass windows v1");

        private static string OldPath(string root)
        {
            return Path.Combine(Path.Combine(root, KeyFile.FolderName), DriveFileName);
        }

        // Whether this drive signs in to THIS PC (it may hold other PCs' keys).
        internal static bool IsEnrolled(string root)
        {
            return OwnIds(root).Count > 0;
        }

        // True when the sign-in tile recorded that Windows rejected this drive's stored password.
        internal static bool IsRejected(string root)
        {
            List<string> own = OwnIds(root);
            using (RegistryKey k = OpenStore(false))
            {
                return own.Count > 0 && own.TrueForAll(delegate(string id) { return k.GetValue(id + ".rejected") != null; });
            }
        }

        // The enrolment IDs (hex) on this drive whose other half is on this PC: usually one or none.
        // Any other ID belongs to another PC and is never changed here.
        internal static List<string> OwnIds(string root)
        {
            RequirePluggedIn(root);
            List<string> own = new List<string>();
            using (RegistryKey store = OpenStore(false))
            {
                foreach (WindowsKeyEntry e in DriveKeys(root))
                {
                    string id = Program.Hex(e.Id);
                    Array.Clear(e.K, 0, e.K.Length);
                    if (store != null && store.GetValue(id) != null && !own.Contains(id))
                    {
                        own.Add(id);
                    }
                }
            }
            return own;
        }

        // After an update that was cut off: deletes the half of the pair whose key isn't on this drive (so
        // an old copy of the drive can't sign in with it), and the link. A link about another drive's keys
        // stays until that drive is changed again.
        private static void FinishInterrupted(List<string> own)
        {
            if (own.Count == 0)
            {
                return;
            }
            using (RegistryKey store = OpenStore(true))
            {
                foreach (string name in store.GetValueNames())
                {
                    if (!name.EndsWith(".replaced", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    string from = name.Substring(0, name.Length - ".replaced".Length);
                    string to = store.GetValue(name) as string ?? "";
                    if (own.Contains(from) || own.Contains(to))
                    {
                        foreach (string id in new string[] { from, to })
                        {
                            if (id.Length == 32 && !own.Contains(id))
                            {
                                DeleteEnrolment(id);
                            }
                        }
                        store.DeleteValue(name, false);
                    }
                }
            }
        }

        // Whether the drive's list has no room left for this PC.
        internal static bool IsFull(string root)
        {
            List<string> own = OwnIds(root);
            WindowsKeyList list = WindowsKeyList.Load(root);
            list.Remove(own);
            int others = list.Entries.Count;
            list.Clear();
            return others >= WindowsKeyList.MaxEntries;
        }

        // A drive that is gone must never look like one without keys.
        private static void RequirePluggedIn(string root)
        {
            if (!Directory.Exists(root))
            {
                throw new IOException("the drive isn't plugged in.");
            }
        }

        // The PCs this drive signs in to, this PC first.
        internal static List<WindowsPc> ListPcs(string root)
        {
            List<string> own = OwnIds(root);
            List<WindowsPc> pcs = new List<WindowsPc>();
            WindowsKeyList list = WindowsKeyList.Load(root);
            foreach (WindowsKeyEntry e in list.Entries)
            {
                pcs.Add(new WindowsPc { Id = Program.Hex(e.Id), Name = SafeName(e.Name) });
            }
            list.Clear();
            byte[] old = ReadOldFile(root);
            if (old != null)
            {
                pcs.Add(new WindowsPc { Id = Program.Hex(Slice(old, 16, 16)), Name = "A PC set up with PlugPass 1.1.1 or older" });
            }
            foreach (WindowsPc pc in pcs)
            {
                pc.ThisPc = own.Contains(pc.Id);
                if (pc.ThisPc)
                {
                    pc.Name = PcName;
                }
            }
            List<WindowsPc> sorted = pcs.FindAll(delegate(WindowsPc pc) { return pc.ThisPc; });
            sorted.AddRange(pcs.FindAll(delegate(WindowsPc pc) { return !pc.ThisPc; }));
            return sorted;
        }

        // A name read from the drive, without characters that could garble or fake what the window says.
        private static string SafeName(string name)
        {
            StringBuilder safe = new StringBuilder();
            foreach (char c in name)
            {
                UnicodeCategory kind = char.GetUnicodeCategory(c);
                if (kind != UnicodeCategory.Control && kind != UnicodeCategory.Format && kind != UnicodeCategory.Surrogate
                    && kind != UnicodeCategory.LineSeparator && kind != UnicodeCategory.ParagraphSeparator)
                {
                    safe.Append(c);
                }
            }
            string s = safe.ToString().Trim();
            return s.Length == 0 ? "Unnamed PC" : s;
        }

        // Takes another PC off this drive. That PC keeps its half, which is useless without the key.
        internal static void RemoveOtherPc(string root, string id)
        {
            Locked(delegate
            {
                List<string> ids = new List<string> { id };
                if (OwnIds(root).Contains(id) || !ListPcs(root).Exists(delegate(WindowsPc pc) { return pc.Id == id; }))
                {
                    throw new ArgumentException("That isn't another PC on this drive.");
                }
                DeleteFromDrive(root, ids);
            });
        }

        // Every key on the drive in the order the sign-in tile tries them: the list, then the old file.
        private static List<WindowsKeyEntry> DriveKeys(string root)
        {
            List<WindowsKeyEntry> keys = new List<WindowsKeyEntry>(WindowsKeyList.Load(root).Entries);
            byte[] old = ReadOldFile(root);
            if (old != null)
            {
                keys.Add(WindowsKeyEntry.Create(Slice(old, 16, 16), Slice(old, 32, 32), ""));
            }
            return keys;
        }

        // This PC's name as shown in the list.
        private static string PcName
        {
            get
            {
#if TESTHOOKS
                string test = Environment.GetEnvironmentVariable("PLUGPASS_TEST_PCNAME");
                if (!string.IsNullOrEmpty(test))
                {
                    return test;
                }
#endif
                return Environment.MachineName;
            }
        }

        // One elevated PlugPass at a time changes a drive's list. Its own name, not KeyLock's: a mutex
        // made by an elevated process could refuse the browser's PlugPass, which isn't elevated.
        private static void Locked(Action change)
        {
            string name = @"Local\PlugPass-windowskeys";
#if TESTHOOKS
            string home = Environment.GetEnvironmentVariable("PLUGPASS_HOME");
            if (!string.IsNullOrEmpty(home))
            {
                name += "-" + Program.Hex(Bytes.Sha256(Bytes.Utf8(home))).Substring(0, 16); // tests run side by side
            }
#endif
            System.Threading.Mutex mutex;
            try
            {
                mutex = new System.Threading.Mutex(false, name);
            }
            catch (System.Threading.WaitHandleCannotBeOpenedException ex)
            {
                throw new IOException("Another program is in the way. Close other programs and try again.", ex);
            }
            using (System.Threading.Mutex m = mutex)
            {
                bool owned;
                try
                {
                    owned = m.WaitOne(10000);
                }
                catch (System.Threading.AbandonedMutexException)
                {
                    owned = true; // the previous holder exited without releasing: we own it now
                }
                if (!owned)
                {
                    throw new IOException("Another PlugPass window is changing this drive. Try again.");
                }
                try
                {
                    change();
                }
                finally
                {
                    m.ReleaseMutex();
                }
            }
        }

        // Lost drive: deletes this PC's half of every enrolment, so no drive can sign in any more. With a
        // drive in hand (root not null), this PC's key on it goes too. The halves go first, before the
        // drive is read or the lock is taken: neither may get in the way of shutting out a lost drive.
        internal static void RemoveAll(string root)
        {
            List<string> ids = new List<string>();
            using (RegistryKey k = OpenStore(true))
            {
                foreach (string name in k.GetValueNames())
                {
                    k.DeleteValue(name, false);
                    ids.Add(name);
                }
            }
            if (root == null)
            {
                return;
            }
            try
            {
                Locked(delegate { DeleteFromDrive(root, ids); });
            }
            catch (IOException)
            {
                // Every half is gone, so nothing signs in; a key left on the drive opens nothing.
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        // Whether any drive still signs in on this PC (the sign-in tile is only needed then).
        internal static bool AnyEnrolments()
        {
            using (RegistryKey k = OpenStore(false))
            {
                if (k == null)
                {
                    return false;
                }
                foreach (string name in k.GetValueNames())
                {
                    if (name.Length == 32)
                    {
                        return true;
                    }
                }
                return false;
            }
        }

        // Stores the password for `user` so this drive can sign them in on this PC. Replaces this PC's
        // earlier key on the drive and leaves other PCs' keys alone. Requires admin rights (writes HKLM),
        // except in the test build.
        // A damaged list is replaced only with replaceDamaged: other PCs' keys in it are lost.
        internal static void Enrol(string root, string user, string password, bool replaceDamaged)
        {
            if (string.IsNullOrEmpty(user) || user.Length > 256 || password == null || password.Length > 256)
            {
                throw new ArgumentException("Invalid user name or password.");
            }
            RequireLinkFreeDrive(root);
            string folder = Path.Combine(root, KeyFile.FolderName);
            Directory.CreateDirectory(folder);
            Locked(delegate { EnrolLocked(root, user, password, replaceDamaged); });
        }

        private static void EnrolLocked(string root, string user, string password, bool replaceDamaged)
        {
            FinishInterrupted(OwnIds(root));
            WindowsKeyList list = WindowsKeyList.Load(root);
            if (list.State == WindowsKeyList.FileState.Newer)
            {
                throw new IOException("this drive's list of PCs was made by a newer PlugPass. Update PlugPass on this PC.");
            }
            if (list.State == WindowsKeyList.FileState.Damaged && !replaceDamaged)
            {
                throw new IOException("this drive's list of PCs is damaged.");
            }
            List<string> replaced = OwnIds(root);
            list.Remove(replaced);
            if (list.Entries.Count >= WindowsKeyList.MaxEntries)
            {
                list.Clear();
                throw new ArgumentException("This drive already signs in to " + WindowsKeyList.MaxEntries + " PCs. Remove one first.");
            }
            byte[] enrolId = KeyFile.Random(16);
            byte[] k = KeyFile.Random(32);

            byte[] userBytes = Encoding.Unicode.GetBytes(user);
            byte[] passBytes = Encoding.Unicode.GetBytes(password);
            byte[] plain = Bytes.Concat(Len16(user.Length), userBytes, Len16(password.Length), passBytes);
            byte[] iv = KeyFile.Random(16);
            byte[] ct;
            using (Aes aes = new AesCryptoServiceProvider())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = Derive(k, "PlugPass windows enc v1");
                aes.IV = iv;
                using (ICryptoTransform enc = aes.CreateEncryptor())
                {
                    ct = enc.TransformFinalBlock(plain, 0, plain.Length);
                }
            }
            Array.Clear(plain, 0, plain.Length);
            Array.Clear(passBytes, 0, passBytes.Length);
            byte[] head = Bytes.Concat(BlobMagic, new byte[] { FormatVersion, 0, 0, 0, 0, 0, 0, 0 }, enrolId, iv, ct);
            byte[] blob;
            using (HMACSHA256 h = new HMACSHA256(Derive(k, "PlugPass windows mac v1")))
            {
                blob = Bytes.Concat(head, h.ComputeHash(head));
            }

            using (RegistryKey store = OpenStore(true))
            {
                store.SetValue(Program.Hex(enrolId), ProtectedData.Protect(blob, Entropy, DataProtectionScope.LocalMachine),
                    RegistryValueKind.Binary);
                foreach (string id in replaced)
                {
                    store.SetValue(id + ".replaced", Program.Hex(enrolId), RegistryValueKind.String);
                }
            }
            Vault.TestCut("windows-half-saved");
            // The old key and its half go only once the drive has the new key: cut off anywhere in
            // between, one matching pair is always left.
            list.Entries.Add(WindowsKeyEntry.Create(enrolId, k, PcName));
            bool saved = false;
            try
            {
                list.Save(root);
                saved = true;
            }
            finally
            {
                list.Clear();
                if (!saved)
                {
                    FinishInterrupted(replaced); // the new key never reached the drive: its half goes
                    DeleteEnrolment(Program.Hex(enrolId));
                }
            }
            Vault.TestCut("windows-list-saved");
            DeleteOldFile(root, replaced);
            Vault.TestCut("windows-old-file-gone");
            replaced.ForEach(DeleteEnrolment);
        }

        // Turns off this PC's Windows sign-in with this drive: the PC half first, then the key on the
        // drive. Other PCs' keys stay. The window passes the enrolments it showed as this PC's, so pulling or
        // swapping the drive before the click still turns off the right ones; null means read the drive.
        internal static void Remove(string root, List<string> shown)
        {
            Locked(delegate
            {
                List<string> own = shown ?? OwnIds(root);
                FinishInterrupted(own);
                own.ForEach(DeleteEnrolment);
                try
                {
                    DeleteFromDrive(root, own);
                }
                catch (IOException ex)
                {
                    throw new KeyLeftOnDriveException(ex);
                }
                catch (UnauthorizedAccessException ex)
                {
                    throw new KeyLeftOnDriveException(ex);
                }
            });
        }

        // Removes these enrolments' keys from the drive; any other PC's key stays. This app is elevated,
        // so nothing is deleted on a drive that can hold links, or through a linked folder.
        private static void DeleteFromDrive(string root, List<string> ids)
        {
            RequirePluggedIn(root);
            string folder = Path.Combine(root, KeyFile.FolderName);
            if (ids.Count == 0 || !Directory.Exists(folder))
            {
                return;
            }
            if (!IsLinkFreeFormat(root) || DriveFile.IsLink(File.GetAttributes(folder)))
            {
                throw new IOException("this drive can hold links, so PlugPass won't delete anything on it.");
            }
            // A drive pulled out mid-write can leave a temporary file, with keys in it.
            DriveFile.DeleteQuietly(WindowsKeyList.PathOn(root) + ".tmp");
            DriveFile.DeleteQuietly(OldPath(root) + ".tmp");
            DeleteOldFile(root, ids);
            WindowsKeyList list = WindowsKeyList.Load(root);
            try
            {
                if (!list.Remove(ids))
                {
                    return;
                }
                if (list.Entries.Count == 0)
                {
                    File.Delete(WindowsKeyList.PathOn(root));
                }
                else
                {
                    list.Save(root);
                }
            }
            finally
            {
                list.Clear();
            }
        }

        // Deletes the old one-PC file, but only when it holds one of these enrolments.
        private static void DeleteOldFile(string root, List<string> ids)
        {
            byte[] old = ReadOldFile(root);
            if (old != null && ids.Contains(Program.Hex(Slice(old, 16, 16))))
            {
                File.Delete(OldPath(root));
            }
        }

#if TESTHOOKS
        // Test build only: decrypts like the sign-in tile does and returns the user name (never the
        // password), or null when the two halves don't match.
        internal static string CheckUser(string root, out string password)
        {
            password = null;
            foreach (WindowsKeyEntry e in DriveKeys(root))
            {
                string user = Decrypt(e, out password);
                if (user != null)
                {
                    return user;
                }
            }
            return null;
        }

        private static string Decrypt(WindowsKeyEntry e, out string password)
        {
            password = null;
            byte[] wrapped;
            using (RegistryKey store = OpenStore(false))
            {
                wrapped = store == null ? null : store.GetValue(Program.Hex(e.Id)) as byte[];
            }
            if (wrapped == null)
            {
                return null;
            }
            byte[] blob = ProtectedData.Unprotect(wrapped, Entropy, DataProtectionScope.LocalMachine);
            byte[] k = e.K;
            int macAt = blob.Length - 32;
            using (HMACSHA256 h = new HMACSHA256(Derive(k, "PlugPass windows mac v1")))
            {
                if (!Bytes.FixedTimeEquals(Slice(blob, macAt, 32), h.ComputeHash(Slice(blob, 0, macAt))))
                {
                    return null;
                }
            }
            byte[] plain;
            using (Aes aes = new AesCryptoServiceProvider())
            {
                aes.Key = Derive(k, "PlugPass windows enc v1");
                aes.IV = Slice(blob, 32, 16);
                using (ICryptoTransform dec = aes.CreateDecryptor())
                {
                    plain = dec.TransformFinalBlock(blob, 48, macAt - 48);
                }
            }
            int userLen = BitConverter.ToUInt16(plain, 0);
            string user = Encoding.Unicode.GetString(plain, 2, userLen * 2);
            int passLen = BitConverter.ToUInt16(plain, 2 + userLen * 2);
            password = Encoding.Unicode.GetString(plain, 4 + userLen * 2, passLen * 2);
            return user;
        }
#endif

        // The sign-in key. write: create it if needed and (re)apply owner + access rules.
        // Test build: with PLUGPASS_TEST_REGKEY set, a throwaway key under HKCU\Software\PlugPassTest.
        private static RegistryKey OpenStore(bool write)
        {
#if TESTHOOKS
            string test = Environment.GetEnvironmentVariable("PLUGPASS_TEST_REGKEY");
            if (!string.IsNullOrEmpty(test))
            {
                string path = @"Software\PlugPassTest\" + test + @"\SignIn";
                return write ? Registry.CurrentUser.CreateSubKey(path) : Registry.CurrentUser.OpenSubKey(path);
            }
            if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PLUGPASS_HOME")))
            {
                throw new InvalidOperationException("Test build: set PLUGPASS_TEST_REGKEY for Windows sign-in.");
            }
#endif
            RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            if (!write)
            {
                return hklm.OpenSubKey(SignInKey);
            }
            RegistrySecurity sec = new RegistrySecurity();
            sec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            sec.SetAccessRuleProtection(true, false);
            sec.AddAccessRule(new RegistryAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                RegistryRights.FullControl, InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new RegistryAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                RegistryRights.FullControl, InheritanceFlags.ContainerInherit, PropagationFlags.None, AccessControlType.Allow));
            RegistryKey key = hklm.CreateSubKey(SignInKey, RegistryKeyPermissionCheck.ReadWriteSubTree, sec);
            key.SetAccessControl(sec); // an existing key gets the same owner and rules
            return key;
        }

        private static void DeleteEnrolment(string id)
        {
            using (RegistryKey store = OpenStore(true))
            {
                store.DeleteValue(id, false);
                store.DeleteValue(id + ".rejected", false);
                store.DeleteValue(id + ".replaced", false);
            }
        }

        // Windows sign-in only uses FAT32/exFAT drives: they can't hold links, so nothing on the drive
        // can redirect reads (by the SYSTEM-run tile) or writes (by this elevated app) elsewhere.
        private static void RequireLinkFreeDrive(string root)
        {
            if (!IsLinkFreeFormat(root))
            {
                throw new ArgumentException("Windows sign-in needs a drive formatted as FAT32 or exFAT (this one is "
                    + new DriveInfo(root).DriveFormat + ").");
            }
        }

        private static bool IsLinkFreeFormat(string root)
        {
#if TESTHOOKS
            if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PLUGPASS_HOME")))
            {
                return true; // tests use a folder on NTFS as the drive
            }
#endif
            string format = new DriveInfo(root).DriveFormat;
            return format.StartsWith("FAT", StringComparison.OrdinalIgnoreCase) || format.Equals("exFAT", StringComparison.OrdinalIgnoreCase);
        }

        // The one-PC file of PlugPass 1.1.1 and older. Null when the drive has none, or not a valid one.
        private static byte[] ReadOldFile(string root)
        {
            byte[] d = DriveFile.ReadSmall(OldPath(root), DriveFileLength);
            if (d == null || d.Length != DriveFileLength || d[8] != FormatVersion)
            {
                return null;
            }
            for (int i = 0; i < DriveMagic.Length; i++)
            {
                if (d[i] != DriveMagic[i])
                {
                    return null;
                }
            }
            return d;
        }

        // Checks a Windows password for a local account (used before enrolling).
        internal static bool PasswordIsCorrect(string user, string password)
        {
            IntPtr token;
            if (!LogonUser(user, ".", password, 2 /* interactive */, 0, out token))
            {
                return false;
            }
            CloseHandle(token);
            return true;
        }

        internal static bool IsElevated()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
            {
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
        }

        private static byte[] Derive(byte[] k, string label)
        {
            using (HMACSHA256 h = new HMACSHA256(k))
            {
                return h.ComputeHash(Encoding.UTF8.GetBytes(label));
            }
        }

        private static byte[] Len16(int n)
        {
            return new byte[] { (byte)n, (byte)(n >> 8) };
        }

        internal static byte[] Slice(byte[] a, int offset, int count)
        {
            byte[] r = new byte[count];
            Buffer.BlockCopy(a, offset, r, 0, count);
            return r;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LogonUser(string user, string domain, string password, int type, int provider, out IntPtr token);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);
    }
}
