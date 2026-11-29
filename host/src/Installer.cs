using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using Microsoft.Win32;

// The file version the setup window compares to tell an older sign-in tile (TileInstaller.IsOlder).
[assembly: AssemblyFileVersion(PlugPass.Program.Version + ".0")]

namespace PlugPass
{
    // Per-user install, no administrator rights:
    //   %LOCALAPPDATA%\Programs\PlugPass\PlugPass.exe, extension\, com.plugpass.host.json
    //   HKCU native messaging registration for Chrome, Edge and Brave
    //   HKCU uninstall entry (Settings > Apps) and a Start menu shortcut
    // Uninstalling never touches %LOCALAPPDATA%\PlugPass (this PC's halves of drive keys), so a
    // reinstall keeps every drive working.
    // Test build only: with PLUGPASS_HOME set, everything goes under it and "registry" writes go to
    // PLUGPASS_HOME\registry.json, so tests never change the real registry or Start menu.
    internal static class Installer
    {
        internal const string HostName = "com.plugpass.host";
        internal const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\PlugPass";
        internal static readonly string[] BrowserKeys =
        {
            @"Software\Google\Chrome\NativeMessagingHosts\" + HostName,
            @"Software\Microsoft\Edge\NativeMessagingHosts\" + HostName,
            @"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\" + HostName,
        };

        internal static string InstallDir
        {
            get
            {
#if TESTHOOKS
                string home = Environment.GetEnvironmentVariable("PLUGPASS_HOME");
                if (!string.IsNullOrEmpty(home))
                {
                    return Path.Combine(Path.Combine(home, "Programs"), "PlugPass");
                }
#endif
                return Path.Combine(Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"), "PlugPass");
            }
        }

        internal static string InstalledExe
        {
            get { return Path.Combine(InstallDir, "PlugPass.exe"); }
        }

        internal static string ExtensionDir
        {
            get { return Path.Combine(InstallDir, "extension"); }
        }

        internal static string ShortcutPath
        {
            get
            {
                string dir = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
#if TESTHOOKS
                string home = Environment.GetEnvironmentVariable("PLUGPASS_HOME");
                if (!string.IsNullOrEmpty(home))
                {
                    dir = Path.Combine(home, "StartMenu");
                }
#endif
                return Path.Combine(dir, "PlugPass.lnk");
            }
        }

        internal static bool IsInstalled
        {
            get { return File.Exists(InstalledExe); }
        }

        internal static string CurrentExe
        {
            get { return Assembly.GetExecutingAssembly().Location; }
        }

        internal static bool RunningInstalledCopy
        {
            get { return SamePath(CurrentExe, InstalledExe); }
        }

        // Installs (or updates) from the folder the running exe is in, which must also hold extension\.
        internal static void Install()
        {
            IRegistryStore reg = RegistryStore.Open(); // first: the test build refuses before touching anything
            string source = CurrentExe;
            string sourceExtension = FindExtension(Path.GetDirectoryName(source));
            if (sourceExtension == null)
            {
                throw new IOException("The extension folder wasn't found next to PlugPass.exe.");
            }
            Directory.CreateDirectory(InstallDir);
            RefuseLink(InstallDir);

            if (!SamePath(source, InstalledExe))
            {
                MoveAsideIfInUse(InstalledExe);
                File.Copy(source, InstalledExe, true);
                // The sign-in tile travels with the app; "Windows sign-in" copies it to Program Files.
                string tile = Path.Combine(Path.GetDirectoryName(source), TileInstaller.DllName);
                if (File.Exists(tile))
                {
                    File.Copy(tile, Path.Combine(InstallDir, TileInstaller.DllName), true);
                }
            }
            if (!SamePath(sourceExtension, ExtensionDir))
            {
                DeleteTree(ExtensionDir);
                CopyTree(sourceExtension, ExtensionDir);
            }

            string manifestPath = Path.Combine(InstallDir, HostName + ".json");
            Dictionary<string, object> manifest = new Dictionary<string, object>();
            manifest["name"] = HostName;
            manifest["description"] = "PlugPass helper app";
            manifest["path"] = InstalledExe;
            manifest["type"] = "stdio";
            manifest["allowed_origins"] = new[] { Program.ExtensionOrigin };
            File.WriteAllText(manifestPath, Json.Write(manifest), new System.Text.UTF8Encoding(false));

            foreach (string key in BrowserKeys)
            {
                reg.SetDefault(key, manifestPath);
            }
            Dictionary<string, object> entry = new Dictionary<string, object>();
            entry["DisplayName"] = "PlugPass";
            entry["DisplayVersion"] = Program.Version;
            entry["Publisher"] = "PlugPass";
            entry["DisplayIcon"] = InstalledExe;
            entry["InstallLocation"] = InstallDir;
            entry["UninstallString"] = "\"" + InstalledExe + "\" uninstall";
            entry["QuietUninstallString"] = "\"" + InstalledExe + "\" uninstall --quiet";
            entry["NoModify"] = 1;
            entry["NoRepair"] = 1;
            reg.SetValues(UninstallKey, entry);

            CreateShortcut(ShortcutPath, InstalledExe);
        }

        // Removes what Install added. Returns true when the running exe is the installed copy and will
        // be deleted a few seconds after this process exits.
        internal static bool Uninstall()
        {
            IRegistryStore reg = RegistryStore.Open();
            foreach (string key in BrowserKeys)
            {
                reg.DeleteKey(key);
            }
            reg.DeleteKey(UninstallKey);
            if (File.Exists(ShortcutPath))
            {
                File.Delete(ShortcutPath);
            }
            if (!Directory.Exists(InstallDir))
            {
                return false;
            }
            RefuseLink(InstallDir);
            DeleteTree(ExtensionDir);
            DeleteIfExists(Path.Combine(InstallDir, HostName + ".json"));
            DeleteIfExists(Path.Combine(InstallDir, TileInstaller.DllName));
            foreach (string old in Directory.GetFiles(InstallDir, "PlugPass.old-*.exe"))
            {
                TryDelete(old);
            }
            if (RunningInstalledCopy)
            {
                ScheduleSelfDelete(InstalledExe, InstallDir);
                return true;
            }
            DeleteIfExists(InstalledExe);
            if (Directory.GetFileSystemEntries(InstallDir).Length == 0)
            {
                Directory.Delete(InstallDir);
            }
            return false;
        }

        // The installed copy, at each start: removes the copies an update moved aside while the browser
        // was running them. One still running stays (Windows refuses) and goes at a later start.
        internal static void DeleteOldCopies()
        {
            try
            {
                if (!RunningInstalledCopy || IsLink(InstallDir))
                {
                    return;
                }
                foreach (string old in Directory.GetFiles(InstallDir, "PlugPass.old-*.exe"))
                {
                    TryDelete(old);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        private static string FindExtension(string exeDir)
        {
            string here = Path.Combine(exeDir, "extension");
            if (File.Exists(Path.Combine(here, "manifest.json")))
            {
                return here;
            }
            string parent = Path.Combine(Path.GetDirectoryName(exeDir) ?? exeDir, "extension"); // bin\test -> bin\extension
            return File.Exists(Path.Combine(parent, "manifest.json")) ? parent : null;
        }

        // A running helper (started by the browser) keeps its exe locked; Windows allows renaming it,
        // so move it aside and let the next install or uninstall clean it up.
        private static void MoveAsideIfInUse(string exe)
        {
            foreach (string old in Directory.GetFiles(Path.GetDirectoryName(exe), "PlugPass.old-*.exe"))
            {
                TryDelete(old);
            }
            if (!File.Exists(exe))
            {
                return;
            }
            try
            {
                using (new FileStream(exe, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                }
            }
            catch (IOException)
            {
                File.Move(exe, Path.Combine(Path.GetDirectoryName(exe), "PlugPass.old-" + DateTime.Now.ToString("yyyyMMddHHmmss") + ".exe"));
            }
        }

        private static void CopyTree(string from, string to)
        {
            Directory.CreateDirectory(to);
            foreach (string f in Directory.GetFiles(from))
            {
                File.Copy(f, Path.Combine(to, Path.GetFileName(f)), true);
            }
            foreach (string d in Directory.GetDirectories(from))
            {
                if (!IsLink(d))
                {
                    CopyTree(d, Path.Combine(to, Path.GetFileName(d)));
                }
            }
        }

        // Deletes a folder PlugPass created; a link inside is removed itself, never followed.
        private static void DeleteTree(string dir)
        {
            if (!Directory.Exists(dir))
            {
                return;
            }
            if (IsLink(dir))
            {
                Directory.Delete(dir, false);
                return;
            }
            foreach (string f in Directory.GetFiles(dir))
            {
                File.SetAttributes(f, FileAttributes.Normal);
                File.Delete(f);
            }
            foreach (string d in Directory.GetDirectories(dir))
            {
                DeleteTree(d);
            }
            Directory.Delete(dir, false);
        }

        private static void RefuseLink(string dir)
        {
            if (IsLink(dir))
            {
                throw new IOException("The PlugPass program folder is a link; refusing to change it.");
            }
        }

        private static bool IsLink(string path)
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }

        private static void DeleteIfExists(string file)
        {
            if (File.Exists(file))
            {
                File.Delete(file);
            }
        }

        private static void TryDelete(string file)
        {
            try
            {
                File.Delete(file);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        private static void ScheduleSelfDelete(string exe, string dir)
        {
            ProcessStartInfo psi = new ProcessStartInfo("cmd.exe",
                "/c ping -n 4 127.0.0.1 >nul & del /f /q \"" + exe + "\" & rmdir \"" + dir + "\"");
            psi.CreateNoWindow = true;
            psi.UseShellExecute = false;
            Process.Start(psi);
        }

        private static void CreateShortcut(string lnk, string target)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(lnk));
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            object shell = Activator.CreateInstance(shellType);
            object link = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnk });
            Type t = link.GetType();
            t.InvokeMember("TargetPath", BindingFlags.SetProperty, null, link, new object[] { target });
            t.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, link, new object[] { Path.GetDirectoryName(target) });
            t.InvokeMember("Description", BindingFlags.SetProperty, null, link, new object[] { "Set up a USB drive as your PlugPass key" });
            t.InvokeMember("Save", BindingFlags.InvokeMethod, null, link, null);
        }

        internal static bool SamePath(string a, string b)
        {
            return string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }
    }

    internal interface IRegistryStore
    {
        void SetDefault(string subKey, string value);

        void SetValues(string subKey, Dictionary<string, object> values);

        void DeleteKey(string subKey);
    }

    internal static class RegistryStore
    {
        // machine = HKLM (64-bit view, needs admin rights); otherwise HKCU.
        internal static IRegistryStore Open(bool machine = false)
        {
#if TESTHOOKS
            string home = Environment.GetEnvironmentVariable("PLUGPASS_HOME");
            if (!string.IsNullOrEmpty(home))
            {
                return new FileRegistry(Path.Combine(home, machine ? "registry-machine.json" : "registry.json"));
            }
            throw new InvalidOperationException("The test build only installs with PLUGPASS_HOME set.");
#else
            return new HiveRegistry(machine
                ? RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                : Registry.CurrentUser);
#endif
        }
    }

    internal sealed class HiveRegistry : IRegistryStore
    {
        private readonly RegistryKey _hive;

        internal HiveRegistry(RegistryKey hive)
        {
            _hive = hive;
        }

        public void SetDefault(string subKey, string value)
        {
            using (RegistryKey k = _hive.CreateSubKey(subKey))
            {
                k.SetValue("", value, RegistryValueKind.String);
            }
        }

        public void SetValues(string subKey, Dictionary<string, object> values)
        {
            using (RegistryKey k = _hive.CreateSubKey(subKey))
            {
                foreach (KeyValuePair<string, object> v in values)
                {
                    k.SetValue(v.Key, v.Value, v.Value is int ? RegistryValueKind.DWord : RegistryValueKind.String);
                }
            }
        }

        public void DeleteKey(string subKey)
        {
            _hive.DeleteSubKeyTree(subKey, false);
        }
    }

    // The Windows sign-in tile. The sign-in screen runs as SYSTEM and loads this DLL, so it lives in
    // %ProgramFiles%\PlugPass (only administrators can change it) and is registered in HKLM.
    // Install and Uninstall need admin rights (the test build: PLUGPASS_HOME, fake registry).
    internal static class TileInstaller
    {
        internal const string Clsid = "{9170534E-8919-480A-A99A-4EF4979FE7A3}";
        internal const string DllName = "PlugPassCredProv.dll";
        internal const string ProviderKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\" + Clsid;
        internal const string ClsidKey = @"SOFTWARE\Classes\CLSID\" + Clsid;

        internal static string Dir
        {
            get
            {
#if TESTHOOKS
                string home = Environment.GetEnvironmentVariable("PLUGPASS_HOME");
                if (!string.IsNullOrEmpty(home))
                {
                    return Path.Combine(Path.Combine(home, "ProgramFiles"), "PlugPass");
                }
#endif
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PlugPass");
            }
        }

        internal static string Dll
        {
            get { return Path.Combine(Dir, DllName); }
        }

        internal static bool IsInstalled
        {
            get { return File.Exists(Dll); }
        }

        internal static string AdminExe
        {
            get { return Path.Combine(Dir, "PlugPass.exe"); }
        }

        // The admin-owned copy, when it is the same build as the running app (so it is safe to elevate
        // instead of the per-user copy). Null when there is none or it is a different version.
        internal static string MatchingAdminExe()
        {
            try
            {
                if (!File.Exists(AdminExe))
                {
                    return null;
                }
                using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                {
                    byte[] a = sha.ComputeHash(File.ReadAllBytes(AdminExe));
                    byte[] b = sha.ComputeHash(File.ReadAllBytes(Installer.CurrentExe));
                    return Bytes.FixedTimeEquals(a, b) ? AdminExe : null;
                }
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

        // The installed tile came with an older PlugPass (its admin-owned copy's file version is lower
        // than this one, or it has none, as 0.3.0): after an upgrade the setup window offers to update
        // it. A newer or same-version tile is never offered (no downgrades). It keeps working meanwhile.
        internal static bool IsOlder
        {
            get
            {
                if (!IsInstalled)
                {
                    return false;
                }
                Version admin = AdminVersion();
                return admin == null || admin < new Version(Program.Version + ".0");
            }
        }

        private static Version AdminVersion()
        {
            try
            {
                if (!File.Exists(AdminExe))
                {
                    return null;
                }
                Version v;
                return Version.TryParse(FileVersionInfo.GetVersionInfo(AdminExe).FileVersion ?? "", out v) ? v : null;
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

        // The tile's bytes, read once from next to this exe and checked against the SHA-256 that
        // build.ps1 embedded in this exe: a DLL another program swapped into the per-user folder
        // never reaches the sign-in screen (which loads it as SYSTEM).
        private static byte[] VerifiedTile(string source)
        {
            string dir = Path.GetDirectoryName(source);
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException("The folder with " + DllName + " is a link; refusing to install it.");
            }
            string expected = null;
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("PlugPass.tile.sha256"))
            {
                if (s != null)
                {
                    using (StreamReader r = new StreamReader(s))
                    {
                        expected = r.ReadToEnd().Trim().ToLowerInvariant();
                    }
                }
            }
            byte[] dll = File.ReadAllBytes(source);
            string actual;
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            {
                actual = BitConverter.ToString(sha.ComputeHash(dll)).Replace("-", "").ToLowerInvariant();
            }
            if (string.IsNullOrEmpty(expected) || !Bytes.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(expected), System.Text.Encoding.ASCII.GetBytes(actual)))
            {
                throw new IOException(DllName + " next to PlugPass.exe isn't the one this PlugPass came with. "
                    + "Install PlugPass again from its zip, then try again.");
            }
            return dll;
        }

        // Copies the tile next to the running exe into Program Files and registers it.
        internal static void Install()
        {
            IRegistryStore reg = RegistryStore.Open(true); // first: the test build refuses before touching anything
            string source = Path.Combine(Path.GetDirectoryName(Installer.CurrentExe), DllName);
            if (!File.Exists(source))
            {
                throw new IOException(DllName + " wasn't found next to PlugPass.exe.");
            }
            byte[] tile = VerifiedTile(source); // before anything in Program Files changes
            Directory.CreateDirectory(Dir);
            if ((File.GetAttributes(Dir) & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException("The PlugPass folder in Program Files is a link; refusing to change it.");
            }
            if (!Installer.SamePath(source, Dll))
            {
                // The sign-in screen may have the old DLL loaded: Windows lets us rename it, then copy.
                foreach (string old in Directory.GetFiles(Dir, "PlugPassCredProv.old-*.dll"))
                {
                    try
                    {
                        File.Delete(old);
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                }
                if (File.Exists(Dll))
                {
                    File.Move(Dll, Path.Combine(Dir, "PlugPassCredProv.old-" + DateTime.Now.ToString("yyyyMMddHHmmss") + ".dll"));
                }
                File.WriteAllBytes(Dll, tile); // the bytes checked, never the path again
            }
            // An admin-owned copy of the app: the setup window elevates this one from now on, never the
            // per-user copy that a program running as the user could have replaced.
            if (!Installer.SamePath(Installer.CurrentExe, AdminExe))
            {
                if (File.Exists(AdminExe))
                {
                    try
                    {
                        File.Delete(AdminExe);
                    }
                    catch (IOException)
                    {
                        File.Move(AdminExe, Path.Combine(Dir, "PlugPass.old-" + DateTime.Now.ToString("yyyyMMddHHmmss") + ".exe"));
                    }
                }
                File.WriteAllBytes(AdminExe, File.ReadAllBytes(Installer.CurrentExe));
            }
            reg.SetDefault(ClsidKey, "PlugPass");
            Dictionary<string, object> server = new Dictionary<string, object>();
            server[""] = Dll;
            server["ThreadingModel"] = "Apartment";
            reg.SetValues(ClsidKey + @"\InprocServer32", server);
            reg.SetDefault(ProviderKey, "PlugPass"); // last: the sign-in screen starts using it from here
        }

        // Unregisters first (the sign-in screen stops loading it), then removes the files. A DLL still
        // loaded by the sign-in screen is removed at the next restart.
        internal static void Uninstall()
        {
            IRegistryStore reg = RegistryStore.Open(true);
            reg.DeleteKey(ProviderKey);
            reg.DeleteKey(ClsidKey);
            if (!Directory.Exists(Dir) || (File.GetAttributes(Dir) & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }
            List<string> files = new List<string>(Directory.GetFiles(Dir, "PlugPassCredProv*.dll"));
            files.AddRange(Directory.GetFiles(Dir, "PlugPass*.exe"));
            foreach (string f in files)
            {
                try
                {
                    File.Delete(f);
                }
                catch (Exception ex)
                {
                    if (!(ex is IOException || ex is UnauthorizedAccessException))
                    {
                        throw;
                    }
                    MoveFileEx(f, null, 0x4); // MOVEFILE_DELAY_UNTIL_REBOOT
                }
            }
            if (Directory.GetFileSystemEntries(Dir).Length == 0)
            {
                Directory.Delete(Dir);
            }
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern bool MoveFileEx(string existing, string replacement, int flags);
    }

#if TESTHOOKS
    // Test build: a JSON file stands in for HKCU. { "<subkey>": { "<value name>": value } }
    internal sealed class FileRegistry : IRegistryStore
    {
        private readonly string _path;

        internal FileRegistry(string path)
        {
            _path = path;
        }

        public void SetDefault(string subKey, string value)
        {
            Dictionary<string, object> values = new Dictionary<string, object>();
            values[""] = value;
            SetValues(subKey, values);
        }

        public void SetValues(string subKey, Dictionary<string, object> values)
        {
            Dictionary<string, object> all = Load();
            Dictionary<string, object> key = all.ContainsKey(subKey) ? (Dictionary<string, object>)all[subKey] : new Dictionary<string, object>();
            foreach (KeyValuePair<string, object> v in values)
            {
                key[v.Key] = v.Value;
            }
            all[subKey] = key;
            File.WriteAllText(_path, Json.Write(all));
        }

        public void DeleteKey(string subKey)
        {
            // Like RegistryKey.DeleteSubKeyTree: the key and everything below it.
            Dictionary<string, object> all = Load();
            foreach (string key in new List<string>(all.Keys))
            {
                if (key == subKey || key.StartsWith(subKey + "\\", StringComparison.Ordinal))
                {
                    all.Remove(key);
                }
            }
            File.WriteAllText(_path, Json.Write(all));
        }

        private Dictionary<string, object> Load()
        {
            return File.Exists(_path) ? (Json.Parse(File.ReadAllText(_path)) ?? new Dictionary<string, object>()) : new Dictionary<string, object>();
        }
    }
#endif
}
