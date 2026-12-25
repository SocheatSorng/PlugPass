using System;
using System.Collections.Generic;
using System.IO;

namespace PlugPass
{
    // PlugPass helper app.
    //   PlugPass [setup]                      setup window: make a USB drive your PlugPass key
    //   PlugPass version                      print the version
    //   PlugPass create-key <drive>           make a PlugPass key on a USB drive; stdin: PIN, PIN again
    //   PlugPass change-pin <drive>           stdin: current PIN, new PIN, new PIN again
    //   PlugPass key-info <drive>             key ID and PIN tries left (no PIN needed)
    //   PlugPass chrome-extension://<id>/ ... started by Chrome/Edge/Brave as the native messaging host
    // Test build only: unlock-check <dir>; --key-dir/--no-drive-scan; --auto-approve | --auto-fallback |
    // --auto-deny and PLUGPASS_TEST_PIN answer the PIN window without showing it.
    //
    // Exit codes: 0 ok, 2 usage, 3 wrong PIN, 4 key erased (too many wrong PINs), 5 set up on another PC,
    // 6 no key / unreadable / can't write, 7 refused (PIN rules, key already there, not a removable drive),
    // 8 locked (the drive says it already used up its tries; nothing is erased on its word).
    internal static class Program
    {
        internal const string Version = "1.2.1";
        internal const string ExtensionOrigin = "chrome-extension://amppkfbnjicgeeakigkmafdllhknaigl/";

        // Runs a key command while holding the key-file lock; a drive that can't be written is an error.
        private static int Locked(Func<int> command)
        {
            using (KeyLock held = KeyLock.Acquire(60 * 1000))
            {
                if (held == null)
                {
                    return Fail(6, "Another PlugPass window is still open.");
                }
#if TESTHOOKS
                // Lets tests hold KeyLock for a while, to check that others wait for it.
                string hold = Environment.GetEnvironmentVariable("PLUGPASS_TEST_HOLD_LOCK_MS");
                if (!string.IsNullOrEmpty(hold))
                {
                    System.Threading.Thread.Sleep(int.Parse(hold));
                }
#endif
                try
                {
                    return command();
                }
                catch (IOException ex)
                {
                    return Fail(6, "Couldn't write to the drive: " + ex.Message);
                }
                catch (UnauthorizedAccessException ex)
                {
                    return Fail(6, "Couldn't write to the drive: " + ex.Message);
                }
            }
        }

        [STAThread]
        private static int Main(string[] args)
        {
            Installer.DeleteOldCopies();
            if (args.Length == 0 || (args.Length == 1 && args[0] == "setup"))
            {
                return SetupForm.Run();
            }
            if (args.Length == 1 && (args[0] == "version" || args[0] == "--version"))
            {
                Console.WriteLine("PlugPass " + Version);
                return 0;
            }
            if (args.Length >= 1 && args[0].StartsWith("chrome-extension://", StringComparison.Ordinal))
            {
                // Browsers already enforce allowed_origins. Any program can pass this fixed argument, so
                // this only refuses other extensions' IDs; it is no defence against local programs.
                if (args[0] != ExtensionOrigin)
                {
                    return Fail(2, "Unknown extension.");
                }
                return NativeHost.Run(ChoosePrompt(args), args);
            }
            if (args.Length == 2 && args[0] == "create-key")
            {
                return Locked(delegate { return CreateKey(args[1]); });
            }
            if (args.Length == 2 && args[0] == "change-pin")
            {
                return Locked(delegate { return ChangePin(args[1]); });
            }
            if (args.Length == 2 && args[0] == "key-info")
            {
                return KeyInfo(args[1]);
            }
            if (args[0] == "enrol-windows" && (args.Length == 2 || (args.Length == 3 && args[2] == "--replace-damaged")))
            {
                return EnrolWindows(args[1], args.Length == 3);
            }
            if (args[0] == "remove-windows" && (args.Length == 2 || (args.Length == 3 && args[1] == "--all")))
            {
                // remove-windows F:   |   remove-windows --all [F:]
                bool all = args[1] == "--all";
                return RemoveWindows(all && args.Length == 2 ? null : args[args.Length - 1], all);
            }
            if (args.Length == 1 && (args[0] == "install-tile" || args[0] == "uninstall-tile"))
            {
                return TileCommand(args[0] == "install-tile");
            }
            if (args.Length == 3 && args[0] == "windows-setup")
            {
                // Started elevated by the setup window: windows-setup F: <user>   (or "none": no drive)
                string root = args[1] == "none" ? null : (args[1].Length == 2 && args[1][1] == ':' ? args[1] + "\\" : args[1]);
                if (root != null && !Drives.IsAllowedTarget(root))
                {
                    return Fail(7, "Not a removable drive: " + root);
                }
                if (!WindowsKey.IsElevated())
                {
                    return Fail(9, "Needs administrator rights.");
                }
                return WindowsSignInForm.Run(root, args[2]);
            }
            bool quiet = Array.IndexOf(args, "--quiet") >= 0;
            if (args.Length >= 1 && args.Length <= 2 && args[0] == "install" && (args.Length == 1 || quiet))
            {
                return InstallCommand(quiet);
            }
            if (args.Length >= 1 && args.Length <= 2 && args[0] == "uninstall" && (args.Length == 1 || quiet))
            {
                return UninstallCommand(quiet);
            }
#if TESTHOOKS
            if (args.Length == 2 && args[0] == "windows-check")
            {
                string password;
                string user = WindowsKey.CheckUser(args[1], out password);
                if (user == null)
                {
                    return Fail(6, "No matching Windows sign-in for this drive.");
                }
                Console.WriteLine("user " + user + " password-length " + password.Length);
                return 0;
            }
            if (args.Length == 2 && args[0] == "windows-list")
            {
                // What the Windows sign-in window shows for this drive.
                List<object> pcs = new List<object>();
                foreach (WindowsPc pc in WindowsKey.ListPcs(args[1]))
                {
                    pcs.Add(new Dictionary<string, object> { { "id", pc.Id }, { "name", pc.Name }, { "thisPc", pc.ThisPc } });
                }
                byte[] json = Bytes.Utf8(Json.Write(new Dictionary<string, object> {
                    { "state", WindowsKeyList.Load(args[1]).State.ToString().ToLowerInvariant() },
                    { "on", WindowsKey.IsEnrolled(args[1]) }, { "rejected", WindowsKey.IsRejected(args[1]) }, { "pcs", pcs } }));
                Console.OpenStandardOutput().Write(json, 0, json.Length); // UTF-8, whatever the console uses
                return 0;
            }
            if (args.Length == 2 && args[0] == "windows-window-test")
            {
                return WindowsWindowTest(args[1] == "none" ? null : args[1]);
            }
            if (args.Length == 3 && args[0] == "remove-pc")
            {
                try
                {
                    WindowsKey.RemoveOtherPc(args[1], args[2]);
                    return 0;
                }
                catch (ArgumentException ex)
                {
                    return Fail(7, ex.Message);
                }
                catch (IOException ex)
                {
                    return Fail(6, ex.Message);
                }
            }
            if (args.Length == 1 && args[0] == "tile-status")
            {
                // What the setup window sees: off | current | older.
                Console.WriteLine(!TileInstaller.IsInstalled ? "off" : TileInstaller.IsOlder ? "older" : "current");
                return 0;
            }
            if (args.Length == 2 && args[0] == "unlock-check")
            {
                return Locked(delegate { return UnlockCheck(args[1]); });
            }
            if (args.Length == 1 && args[0] == "clipboard-formats")
            {
                // The formats Copy puts on the clipboard (built only, the clipboard isn't touched).
                foreach (string format in ClipboardGuard.PrivateText("x").GetFormats(false))
                {
                    Console.WriteLine(format);
                }
                return 0;
            }
            if (args.Length == 1 && args[0] == "site-normalize")
            {
                // stdin: one typed site per line; prints the origin the Saved logins window would save.
                string typed;
                while ((typed = StdIn.ReadLine()) != null)
                {
                    Console.WriteLine(VaultSetup.NormalizeSite(typed));
                }
                return 0;
            }
            if (args.Length == 1 && args[0] == "site-hosts")
            {
                // stdin: one saved origin per line; prints the host a site check asks about, or "skip".
                string origin;
                while ((origin = StdIn.ReadLine()) != null)
                {
                    Console.WriteLine(SiteHosts.For(origin) ?? "skip");
                }
                return 0;
            }
            if (args.Length == 1 && args[0] == "site-classify")
            {
                // stdin: "dns <A code> <AAAA code>" or "web <WebExceptionStatus> <HTTP status> <proxied>";
                // prints up / failed / unknown.
                string line;
                while ((line = StdIn.ReadLine()) != null)
                {
                    string[] p = line.Split(' ');
                    SiteResult r = p[0] == "dns"
                        ? HttpSiteProbe.ClassifyDns(int.Parse(p[1]), int.Parse(p[2]))
                        : HttpSiteProbe.ClassifyWeb((System.Net.WebExceptionStatus)Enum.Parse(typeof(System.Net.WebExceptionStatus), p[1]),
                            int.Parse(p[2]), p[3] == "true");
                    Console.WriteLine(r.ToString().ToLowerInvariant());
                }
                return 0;
            }
            if (args.Length == 1 && args[0] == "site-address")
            {
                // stdin: one IP address per line; prints "public" or "private" (never probed).
                string line;
                while ((line = StdIn.ReadLine()) != null)
                {
                    Console.WriteLine(HttpSiteProbe.IsPublicAddress(System.Net.IPAddress.Parse(line)) ? "public" : "private");
                }
                return 0;
            }
            if (args.Length == 2 && args[0] == "site-probe")
            {
                // The real probe of one host (the tests aim it at a local listener only).
                Console.WriteLine(new HttpSiteProbe().Probe(args[1]).ToString().ToLowerInvariant());
                return 0;
            }
            if (args.Length == 2 && args[0] == "recovery-codes")
            {
                // Prints that many new recovery codes (the tests check their randomness).
                for (int i = 0; i < int.Parse(args[1]); i++)
                {
                    Console.WriteLine(RecoveryCode.Format(RecoveryCode.New()));
                }
                return 0;
            }
            if (args.Length == 1 && args[0] == "recovery-code-check")
            {
                // stdin: one typed code per line; prints the normalised code or the problem.
                string typed;
                while ((typed = StdIn.ReadLine()) != null)
                {
                    string problem;
                    Console.WriteLine(RecoveryCode.Normalize(typed, out problem) ?? problem);
                }
                return 0;
            }
            if (args.Length == 1 && args[0] == "passphrase-check")
            {
                // stdin: one passphrase per line; prints "ok" or the problem for each.
                string line;
                while ((line = StdIn.ReadLine()) != null)
                {
                    Console.WriteLine(Passphrase.Check(line) ?? "ok");
                }
                return 0;
            }
            if (args.Length == 2 && args[0] == "passphrase-suggest")
            {
                Console.WriteLine("bits " + Passphrase.SuggestBits.ToString("F1", System.Globalization.CultureInfo.InvariantCulture)
                    + " words " + Passphrase.WordCount);
                for (int i = 0; i < int.Parse(args[1]); i++)
                {
                    Console.WriteLine(Passphrase.Suggest());
                }
                return 0;
            }
            if (args.Length == 2 && Array.IndexOf(VaultCommands, args[0]) >= 0)
            {
                return VaultCommand(args[0], args[1]); // takes KeyLock itself, to open and to write
            }
            if (args.Length == 3 && Array.IndexOf(BackupCommands, args[0]) >= 0)
            {
                return VaultCommand(args[0], args[1], args[2]);
            }
            if (args.Length == 2 && args[0] == "backup-read")
            {
                return BackupRead(args[1]);
            }
#endif
            Console.Error.WriteLine("Usage: PlugPass [setup] | version | install [--quiet] | uninstall [--quiet] | "
                + "create-key <drive> | change-pin <drive> | key-info <drive>");
            return 2;
        }

        // PINs and passwords on stdin are UTF-8 (Console.In uses the old OEM code page, which would
        // turn "ä" into two characters, so the same PIN typed in a window wouldn't match).
        private static readonly TextReader StdIn =
            new StreamReader(Console.OpenStandardInput(), new System.Text.UTF8Encoding(false));

        private static int CreateKey(string root)
        {
            if (!Drives.IsAllowedTarget(root))
            {
                return Fail(7, "Not a removable drive: " + root);
            }
            string pin = StdIn.ReadLine();
            string again = StdIn.ReadLine();
            string problem = KeyFile.CheckPin(pin);
            if (problem != null)
            {
                return Fail(7, problem);
            }
            if (pin != again)
            {
                return Fail(7, "The two PINs don't match.");
            }
            if (KeyFile.Exists(root))
            {
                return Fail(7, "This drive already has a PlugPass key.");
            }
            KeyFile kf = KeyFile.Create(root, pin);
            Console.WriteLine("Created PlugPass key " + Hex(kf.KeyId));
            return 0;
        }

        private static int ChangePin(string root)
        {
            KeyFile kf = KeyFile.Open(root);
            if (kf == null)
            {
                return Fail(6, "No readable PlugPass key on " + root);
            }
            string current = StdIn.ReadLine();
            string pin = StdIn.ReadLine();
            string again = StdIn.ReadLine();
            string problem = KeyFile.CheckPin(pin);
            if (problem != null)
            {
                return Fail(7, problem);
            }
            if (pin != again)
            {
                return Fail(7, "The two new PINs don't match.");
            }
            int code = UnlockCode(kf.Unlock(current), kf);
            if (code != 0)
            {
                return code;
            }
            kf.ChangePin(pin);
            Console.WriteLine("PIN changed.");
            return 0;
        }

        // Lets the drive sign the current Windows user in. stdin: the Windows password (checked with
        // Windows first). Needs admin rights: the PC half goes into a folder only SYSTEM/Admins can read.
        private static int EnrolWindows(string root, bool replaceDamaged)
        {
            if (!Drives.IsAllowedTarget(root))
            {
                return Fail(7, "Not a removable drive: " + root);
            }
            bool testHome = false;
#if TESTHOOKS
            testHome = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PLUGPASS_HOME"));
#endif
            if (!testHome && !WindowsKey.IsElevated())
            {
                return Fail(9, "Needs administrator rights.");
            }
            string user = Environment.UserName;
            string password = StdIn.ReadLine() ?? "";
            if (!testHome && !WindowsKey.PasswordIsCorrect(user, password))
            {
                return Fail(3, "That isn't the Windows password for " + user + ".");
            }
            try
            {
                WindowsKey.Enrol(root, user, password, replaceDamaged);
            }
            catch (IOException ex)
            {
                return Fail(6, "Couldn't save: " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                return Fail(6, "Couldn't save: " + ex.Message);
            }
            catch (ArgumentException ex)
            {
                return Fail(7, ex.Message); // e.g. not FAT32/exFAT, password too long
            }
            catch (InvalidOperationException ex)
            {
                return Fail(6, "Couldn't save: " + ex.Message);
            }
            catch (System.Security.SecurityException ex)
            {
                return Fail(6, "Couldn't save: " + ex.Message);
            }
            Console.WriteLine("Drive " + root + " can now sign in " + user + ".");
            return 0;
        }

        private static int RemoveWindows(string root, bool all)
        {
            bool testHome = false;
#if TESTHOOKS
            testHome = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PLUGPASS_HOME"));
#endif
            if (!testHome && !WindowsKey.IsElevated())
            {
                return Fail(9, "Needs administrator rights.");
            }
            try
            {
                if (all)
                {
                    WindowsKey.RemoveAll(root); // lost drive: this PC's halves go, so no drive signs in
                }
                else
                {
                    WindowsKey.Remove(root, null);
                }
            }
            catch (IOException ex)
            {
                return Fail(6, "Couldn't remove: " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                return Fail(6, "Couldn't remove: " + ex.Message);
            }
            catch (InvalidOperationException ex)
            {
                return Fail(6, "Couldn't remove: " + ex.Message);
            }
            catch (System.Security.SecurityException ex)
            {
                return Fail(6, "Couldn't remove: " + ex.Message);
            }
            Console.WriteLine(all ? "Windows sign-in removed for all drives." : "Windows sign-in removed from " + root + ".");
            return 0;
        }

        // Installs or removes the Windows sign-in tile (Program Files + HKLM). Needs admin rights.
        private static int TileCommand(bool install)
        {
            bool testHome = false;
#if TESTHOOKS
            testHome = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PLUGPASS_HOME"));
#endif
            if (!testHome && !WindowsKey.IsElevated())
            {
                return Fail(9, "Needs administrator rights.");
            }
            try
            {
                if (install)
                {
                    TileInstaller.Install();
                }
                else
                {
                    TileInstaller.Uninstall();
                }
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is UnauthorizedAccessException || ex is InvalidOperationException))
                {
                    throw;
                }
                return Fail(6, (install ? "Install" : "Uninstall") + " of the sign-in tile failed: " + ex.Message);
            }
            Console.WriteLine(install ? "Sign-in tile installed: " + TileInstaller.Dll : "Sign-in tile removed.");
            return 0;
        }

        private static int InstallCommand(bool quiet)
        {
            try
            {
                Installer.Install();
            }
            catch (IOException ex)
            {
                return Fail(6, "Install failed: " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                return Fail(6, "Install failed: " + ex.Message);
            }
            catch (InvalidOperationException ex)
            {
                return Fail(6, "Install failed: " + ex.Message);
            }
            Console.WriteLine("Installed " + Installer.InstalledExe);
            Console.WriteLine("Extension folder: " + Installer.ExtensionDir);
            if (!quiet)
            {
                System.Windows.Forms.MessageBox.Show(SetupForm.ExtensionSteps(), "PlugPass installed");
            }
            return 0;
        }

        // Settings > Apps runs this. Drive keys and this PC's halves of them are kept, so a reinstall
        // keeps every drive working.
        private static int UninstallCommand(bool quiet)
        {
            if (!quiet && System.Windows.Forms.MessageBox.Show(
                    "Remove PlugPass from this PC?\n\nYour USB drive and its keys are kept, so after a reinstall it works again. "
                    + "Also remove the PlugPass extension from your browser.",
                    "PlugPass", System.Windows.Forms.MessageBoxButtons.OKCancel) != System.Windows.Forms.DialogResult.OK)
            {
                return 0;
            }
            bool pending;
            try
            {
                pending = Installer.Uninstall();
            }
            catch (IOException ex)
            {
                return Fail(6, "Uninstall failed: " + ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                return Fail(6, "Uninstall failed: " + ex.Message);
            }
            catch (InvalidOperationException ex)
            {
                return Fail(6, "Uninstall failed: " + ex.Message);
            }
            Console.WriteLine(pending ? "Uninstalled; PlugPass.exe is removed in a few seconds." : "Uninstalled.");
            if (!quiet)
            {
                System.Windows.Forms.MessageBox.Show("PlugPass was removed. Remove the PlugPass extension from your browser too.", "PlugPass");
            }
            return 0;
        }

        private static int KeyInfo(string root)
        {
            KeyFile kf = KeyFile.Open(root);
            if (kf == null)
            {
                return Fail(6, "No readable PlugPass key on " + root);
            }
            Console.WriteLine("key " + Hex(kf.KeyId) + " tries-left " + kf.TriesLeft
                + (PcSecrets.Load(kf.KeyId) == null ? " other-pc" : " this-pc"));
            return 0;
        }

#if TESTHOOKS
        private static int UnlockCheck(string root)
        {
            KeyFile kf = KeyFile.Open(root);
            if (kf == null)
            {
                return Fail(6, "No readable PlugPass key on " + root);
            }
            int code = UnlockCode(kf.Unlock(StdIn.ReadLine()), kf);
            if (code == 0)
            {
                Console.WriteLine("ok passkeys " + kf.Payload.Passkeys.Count + " counter " + kf.Payload.Counter);
            }
            return code;
        }

        private static readonly string[] VaultCommands =
        {
            "vault-create", "vault-list", "vault-add", "vault-update", "vault-delete", "vault-passphrase", "vault-link",
            "vault-search", "vault-window-lock-test", "vault-window-site-test", "site-check", "site-state", "site-weekly",
        };

        // Test build only (the Saved logins window replaces these in task 6). Secrets come on stdin,
        // one per line, never on the command line. The first line opens the vault: "pin:<PIN>" (the
        // drive key's master secret, wrap B), "passphrase:<text>" (wrap A) or "v:<hex>" (the vault key
        // itself, for vaults the tests crafted).
        //   vault-create <dir>       PIN, passphrase
        //   vault-list <dir>         open                prints {"vault": bool, "entries": [...]}
        //   vault-add <dir>          open, origin, username, password
        //   vault-update <dir>       open, id, origin, username, password
        //   vault-delete <dir>       open, id
        //   vault-passphrase <dir>   open, new passphrase
        //   vault-link <dir>         open, PIN of the drive's current key
        //   vault-search <dir>       open, query          prints the matches like vault-list
        //   vault-window-lock-test <dir> open             Saved logins window: lock while editing
        // Phase 9 (backup, restore, import), with a file or folder as the second argument:
        //   vault-backup <dir> <folder>   open           prints "code <recovery code>" and "file <path>"
        //   vault-restore <dir> <file>    open, code     prints the summary. On a drive without saved
        //                                                logins: "new:<PIN>", passphrase, code
        //   vault-import-csv <dir> <file> open           prints the summary
        //   backup-read <file>            code           prints the backup's logins like vault-list
        // Phase 11 (site checks; PLUGPASS_FAKE_PROBE / PLUGPASS_FAKE_NOW stand in for the network and
        // the clock):
        //   site-check <dir>         open                one "Check now"; prints the state and the run
        //   site-state <dir>         open                prints the decrypted check file
        //   site-weekly <dir>        open, on|off        turns the weekly check on or off
        //   vault-window-site-test <dir> open, show|filter|check|lock
        //                            Saved logins window off-screen: prints its site-check lines and
        //                            rows (filter: with "Show only those"; check: after Check now;
        //                            lock: Windows locks while Check now runs)
        private static readonly string[] BackupCommands = { "vault-backup", "vault-restore", "vault-import-csv" };

        private static int VaultCommand(string command, string root)
        {
            return VaultCommand(command, root, null);
        }

        private static int VaultCommand(string command, string root, string path)
        {
            if (command == "vault-create")
            {
                return Locked(delegate { return CreateVault(root); });
            }
            string how = StdIn.ReadLine() ?? "";
            if (command == "vault-restore" && how.StartsWith("new:", StringComparison.Ordinal))
            {
                return Locked(delegate { return RestoreNew(root, how.Substring("new:".Length), path); });
            }
            Vault vault = null;
            byte[] keyId = null;
            byte[] master = null; // kept from a PIN open until the command ends (a passphrase change needs it)
            int code = Locked(delegate { return OpenVault(command, root, how, out vault, out keyId, out master); });
            if (code != 0 || vault == null)
            {
                if (master != null)
                {
                    Array.Clear(master, 0, master.Length);
                }
                return code;
            }
            try
            {
                if (vault.FromBackup)
                {
                    Console.Error.WriteLine("notice: " + Vault.BackupNotice);
                }
                if (vault.RolledBack)
                {
                    Console.Error.WriteLine("warning: " + Vault.RollbackNotice);
                }
                if (command == "vault-list")
                {
                    return PrintEntries(vault.Entries);
                }
                if (command == "vault-search")
                {
                    return PrintEntries(VaultSetup.Search(vault.Entries, StdIn.ReadLine()));
                }
                if (command == "vault-window-lock-test")
                {
                    return WindowLockTest(root, vault);
                }
                if (command == "vault-window-site-test")
                {
                    return WindowSiteTest(root, vault, StdIn.ReadLine());
                }
                if (command.StartsWith("site-", StringComparison.Ordinal))
                {
                    return SiteCommand(command, root, vault); // SiteStore takes KeyLock itself
                }
                // Lets tests keep the vault open (outside the key lock) before writing, like a Saved
                // logins window left open while another process saves.
                string wait = Environment.GetEnvironmentVariable("PLUGPASS_TEST_WAIT_BEFORE_WRITE_MS");
                if (!string.IsNullOrEmpty(wait))
                {
                    Console.Error.WriteLine("test: waiting before write");
                    Console.Error.Flush();
                    System.Threading.Thread.Sleep(int.Parse(wait));
                }
                if (path != null)
                {
                    return Locked(delegate { return BackupCommand(command, root, path, vault); });
                }
                return Locked(delegate { return ChangeVault(command, root, vault, keyId, master); });
            }
            finally
            {
                vault.Lock();
                if (master != null)
                {
                    Array.Clear(master, 0, master.Length);
                }
            }
        }

        // The same steps as "Save logins on this drive" in PlugPass setup (VaultSetup.Create).
        private static int CreateVault(string root)
        {
            string pin = StdIn.ReadLine();
            string passphrase = StdIn.ReadLine();
            Vault vault;
            int code;
            string problem = VaultSetup.Create(root, pin, passphrase, passphrase, out vault, out code);
            if (problem != null)
            {
                return Fail(code, problem);
            }
            vault.Lock();
            Console.WriteLine("Created vault");
            return 0;
        }

        // Called while holding KeyLock; the vault re-reads the drive before each change.
        private static int ChangeVault(string command, string root, Vault vault, byte[] keyId, byte[] master)
        {
            try
            {
                switch (command)
                {
                    case "vault-passphrase":
                        vault.ChangePassphrase(StdIn.ReadLine(), keyId, master);
                        Console.WriteLine(master != null ? "Passphrase changed"
                            : "Passphrase changed; the PIN opens the saved logins again once the drive's key is linked");
                        return 0;
                    case "vault-link":
                        KeyFile kf;
                        int code = UnlockDriveKey(root, StdIn.ReadLine(), out kf);
                        if (code != 0)
                        {
                            return code;
                        }
                        try
                        {
                            vault.LinkKey(kf.KeyId, kf.Payload.Master);
                        }
                        finally
                        {
                            Array.Clear(kf.Payload.Master, 0, kf.Payload.Master.Length);
                        }
                        Console.WriteLine("Linked to key " + Hex(kf.KeyId));
                        return 0;
                    case "vault-add":
                        Console.WriteLine("Saved login " + vault.Add(StdIn.ReadLine(), StdIn.ReadLine(), StdIn.ReadLine()));
                        return 0;
                    case "vault-update":
                        if (!vault.Update(StdIn.ReadLine(), StdIn.ReadLine(), StdIn.ReadLine(), StdIn.ReadLine()))
                        {
                            return Fail(7, "No saved login with that id.");
                        }
                        Console.WriteLine("Updated");
                        return 0;
                    default:
                        if (!vault.Remove(StdIn.ReadLine()))
                        {
                            return Fail(7, "No saved login with that id.");
                        }
                        Console.WriteLine("Deleted");
                        return 0;
                }
            }
            catch (ArgumentException ex)
            {
                return Fail(7, ex.Message);
            }
        }

        // Called while holding KeyLock.
        private static int BackupCommand(string command, string root, string path, Vault vault)
        {
            try
            {
                switch (command)
                {
                    case "vault-backup":
                        vault.Refresh();
                        string code;
                        string file = Backup.Write(path, vault.Entries, out code);
                        Console.WriteLine("code " + RecoveryCode.Format(code)); // fake data only: the tests need it
                        Console.WriteLine("file " + file);
                        return 0;
                    case "vault-restore":
                        BackupContents contents;
                        int code2 = OpenBackup(path, StdIn.ReadLine(), out contents);
                        if (code2 != 0)
                        {
                            return code2;
                        }
                        PrintRestore(vault.Merge(contents.Entries, true));
                        return 0;
                    case "vault-import-csv":
                        CsvResult csv = CsvImport.Import(vault, path);
                        if (csv.Problem != null)
                        {
                            return Fail(7, csv.Problem);
                        }
                        Console.WriteLine(csv.Summary());
                        Console.WriteLine(CsvImport.DeleteNotice(path));
                        return 0;
                    default:
                        return Fail(2, "Unknown command.");
                }
            }
            catch (ArgumentException ex)
            {
                return Fail(7, ex.Message);
            }
        }

        // vault-restore onto a drive without saved logins: stdin (after "new:<PIN>") passphrase, code.
        private static int RestoreNew(string root, string pin, string file)
        {
            string passphrase = StdIn.ReadLine();
            BackupContents contents;
            int code = OpenBackup(file, StdIn.ReadLine(), out contents);
            if (code != 0)
            {
                return code;
            }
            Vault vault;
            MergeResult result;
            string problem = VaultSetup.CreateFromBackup(root, pin, passphrase, passphrase, contents, out vault, out result, out code);
            if (vault != null)
            {
                vault.Lock();
            }
            if (problem != null)
            {
                return Fail(code, problem);
            }
            Console.WriteLine("Created vault");
            PrintRestore(result);
            return 0;
        }

        private static int OpenBackup(string file, string typedCode, out BackupContents contents)
        {
            string codeProblem;
            BackupStatus status;
            try
            {
                status = Backup.Read(file, typedCode, out contents, out codeProblem);
            }
            catch (IOException ex)
            {
                contents = null;
                return Fail(6, ex.Message);
            }
            catch (UnauthorizedAccessException ex)
            {
                contents = null;
                return Fail(6, ex.Message);
            }
            return status == BackupStatus.Ok ? 0 : Fail(BackupExitCode(status), Backup.Describe(status, codeProblem));
        }

        private static void PrintRestore(MergeResult r)
        {
            Console.WriteLine(r.RestoreSummary());
            foreach (string login in r.AddedLogins)
            {
                Console.WriteLine("added: " + login);
            }
            foreach (string login in r.UpdatedLogins)
            {
                Console.WriteLine("updated: " + login);
            }
        }

        private static int BackupRead(string file)
        {
            BackupContents contents;
            int code = OpenBackup(file, StdIn.ReadLine(), out contents);
            return code != 0 ? code : PrintEntries(contents.Entries);
        }

        // 3 the code doesn't open it, 7 a typo in the code, 6 anything wrong with the file.
        private static int BackupExitCode(BackupStatus status)
        {
            return status == BackupStatus.WrongCode ? 3 : status == BackupStatus.BadCode ? 7 : 6;
        }

        private static int PrintEntries(List<LoginEntry> entries)
        {
            List<object> items = new List<object>();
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
            doc["vault"] = true;
            doc["entries"] = items;
            byte[] json = new System.Text.UTF8Encoding(false).GetBytes(Json.Write(doc, Vault.MaxFileBytes) + "\r\n");
            using (Stream stdout = Console.OpenStandardOutput())
            {
                stdout.Write(json, 0, json.Length); // UTF-8, not the console's code page
            }
            return 0;
        }

        // Shows the Saved logins window off-screen, opens the edit dialog on the first login, and
        // lets Windows' lock notice "happen" while it is open (SavedLoginsForm.LockOut from another
        // thread). Prints whether the dialog was open, and whether everything closed and the vault
        // key was cleared.
        private static int WindowLockTest(string root, Vault vault)
        {
            System.Windows.Forms.Application.EnableVisualStyles();
            SavedLoginsForm f = new SavedLoginsForm(root, vault);
            f.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
            f.Location = new System.Drawing.Point(-4000, -4000);
            f.ShowInTaskbar = false;
            f.TestLockWhileEditing = true;
            f.Shown += delegate { f.BeginInvoke((System.Windows.Forms.MethodInvoker)delegate { f.TestEditFirst(); }); };
            System.Windows.Forms.Timer giveUp = new System.Windows.Forms.Timer();
            giveUp.Interval = 15000;
            giveUp.Tick += delegate { Console.WriteLine("timeout"); Environment.Exit(9); };
            giveUp.Start();
            System.Windows.Forms.Application.Run(f);
            giveUp.Stop();
            Console.WriteLine("edit-open " + f.TestEditWasOpen + " vault-locked " + (vault.Entries == null)
                + " windows-left " + System.Windows.Forms.Application.OpenForms.Count);
            return 0;
        }

        // Shows the Saved logins window off-screen and prints what its site checks show, after one
        // action: show (as opened), filter ("Show only those"), check (Check now, until it ends) or
        // lock (Windows locks while Check now runs).
        // The real Windows sign-in window, off-screen. Steps come on stdin, one per line (see
        // WindowsSignInForm.TestStep), plus "answer yes|no" for the questions that follow,
        // "unplug" and "plug <folder>". Prints what the
        // window shows after opening and after each step, as one line of JSON.
        private static int WindowsWindowTest(string root)
        {
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PLUGPASS_HOME")))
            {
                return Fail(7, "Only with PLUGPASS_HOME set.");
            }
            System.Windows.Forms.Application.EnableVisualStyles();
            WindowsSignInForm f = new WindowsSignInForm(root, "alex");
            bool answer = true;
            string asked = "";
            f.TestAnswer = delegate(string question) { asked += question; return answer; };
            f.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
            f.Location = new System.Drawing.Point(-4000, -4000);
            f.ShowInTaskbar = false;
            f.Show();
            string step = "";
            do
            {
                if (step.StartsWith("answer ", StringComparison.Ordinal))
                {
                    answer = step == "answer yes";
                }
                else if (step == "unplug")
                {
                    System.IO.Directory.Move(root, root + "-out");
                }
                else if (step.StartsWith("plug ", StringComparison.Ordinal))
                {
                    System.IO.Directory.Move(step.Substring(5), root); // another drive on the same letter
                }
                else if (step.Length > 0)
                {
                    f.TestStep(step);
                }
                System.Windows.Forms.Application.DoEvents(); // Remove runs after its click
                Dictionary<string, object> report = f.TestReport();
                report["asked"] = asked;
                asked = "";
                byte[] line = Bytes.Utf8(Json.Write(report) + "\n");
                Console.OpenStandardOutput().Write(line, 0, line.Length);
            }
            while ((step = StdIn.ReadLine()) != null);
            f.Dispose();
            return 0;
        }

        private static int WindowSiteTest(string root, Vault vault, string mode)
        {
            System.Windows.Forms.Application.EnableVisualStyles();
            SavedLoginsForm f = new SavedLoginsForm(root, vault);
            f.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
            f.Location = new System.Drawing.Point(-4000, -4000);
            f.ShowInTaskbar = false;
            System.Windows.Forms.Timer poll = new System.Windows.Forms.Timer();
            poll.Interval = 50;
            int ticks = 0;
            bool started = false;
            poll.Tick += delegate
            {
                ticks++;
                if (mode == "show" || mode == "filter")
                {
                    if (mode == "filter")
                    {
                        f.TestToggleGoneOnly();
                    }
                    poll.Stop();
                    Console.Write(f.TestSiteReport());
                    f.Close();
                }
                else if (!started)
                {
                    started = true;
                    f.TestCheckNow();
                }
                else if (mode == "lock")
                {
                    if (ticks == 6)
                    {
                        Console.WriteLine("checking " + f.TestChecking);
                        f.LockOut();
                        poll.Stop();
                    }
                }
                else if (!f.TestChecking)
                {
                    poll.Stop();
                    Console.Write(f.TestSiteReport());
                    f.Close();
                }
                if (ticks > 400)
                {
                    Console.WriteLine("timeout");
                    Environment.Exit(9);
                }
            };
            f.Shown += delegate { poll.Start(); };
            System.Windows.Forms.Application.Run(f);
            poll.Stop();
            if (mode == "lock")
            {
                // Give the check's thread time to see the lock and stop without writing.
                System.Threading.Thread.Sleep(1500);
                Console.WriteLine("vault-locked " + (vault.Entries == null) + " windows-left "
                    + System.Windows.Forms.Application.OpenForms.Count);
            }
            return 0;
        }

        private static int SiteCommand(string command, string root, Vault vault)
        {
            SiteKeys keys = vault.SiteKeys();
            if (keys == null)
            {
                return Fail(6, "These saved logins have no vault ID yet.");
            }
            try
            {
                List<string> origins = new List<string>();
                foreach (LoginEntry e in vault.Entries)
                {
                    origins.Add(e.Origin);
                }
                SiteState state;
                SiteFileStatus status;
                if (command == "site-check")
                {
                    // PLUGPASS_TEST_CANCEL_AFTER_MS: cancel the run then, as a lock or Cancel would.
                    string after = Environment.GetEnvironmentVariable("PLUGPASS_TEST_CANCEL_AFTER_MS");
                    DateTime cancelAt = string.IsNullOrEmpty(after) ? DateTime.MaxValue : DateTime.UtcNow.AddMilliseconds(int.Parse(after));
                    SiteRunResult r = SiteCheck.Run(root, keys, origins, SiteCheck.DefaultProbe(),
                        delegate { return DateTime.UtcNow >= cancelAt; }, null);
                    if (r.Problem != null)
                    {
                        return Fail(6, r.Problem);
                    }
                    return PrintSites(r.State ?? SiteStore.Load(root, keys, out status), origins, r.FileStatus, r);
                }
                if (command == "site-weekly")
                {
                    string problem = SiteCheck.SetWeekly(root, keys, StdIn.ReadLine() == "on", out state);
                    if (problem != null)
                    {
                        return Fail(6, problem);
                    }
                    return PrintSites(state, origins, SiteFileStatus.Ok, null);
                }
                state = SiteStore.Load(root, keys, out status);
                return PrintSites(state, origins, status, null);
            }
            finally
            {
                keys.Clear();
            }
        }

        private static int PrintSites(SiteState s, List<string> origins, SiteFileStatus status, SiteRunResult run)
        {
            Dictionary<string, object> doc = new Dictionary<string, object>();
            doc["status"] = status.ToString().ToLowerInvariant();
            doc["weekly"] = s.Weekly;
            doc["lastValidRun"] = s.LastValidRun.HasValue ? SiteTime(s.LastValidRun.Value) : null;
            doc["lastAttempt"] = s.LastAttempt.HasValue ? SiteTime(s.LastAttempt.Value) : null;
            doc["lastAttemptValid"] = s.LastAttemptValid;
            doc["due"] = SiteCheck.IsDue(s, SiteCheck.Now());
            Dictionary<string, object> hosts = new Dictionary<string, object>();
            foreach (KeyValuePair<string, HostHistory> kv in s.Hosts)
            {
                Dictionary<string, object> h = new Dictionary<string, object>();
                h["firstFail"] = SiteTime(kv.Value.FirstFail);
                List<object> days = new List<object>();
                foreach (DateTime d in kv.Value.FailDays)
                {
                    days.Add(d.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture));
                }
                h["failDays"] = days;
                hosts[kv.Key] = h;
            }
            doc["hosts"] = hosts;
            Dictionary<string, object> gone = new Dictionary<string, object>();
            foreach (string origin in origins)
            {
                string host = SiteHosts.For(origin);
                DateTime? since = SiteCheck.GoneSince(s, host);
                if (since.HasValue)
                {
                    gone[host] = SiteTime(since.Value);
                }
            }
            doc["gone"] = gone;
            if (run != null)
            {
                Dictionary<string, object> m = new Dictionary<string, object>();
                m["cancelled"] = run.Cancelled;
                m["valid"] = run.Valid;
                m["checked"] = run.Checked;
                m["skipped"] = run.Skipped;
                Dictionary<string, object> results = new Dictionary<string, object>();
                foreach (KeyValuePair<string, SiteResult> kv in run.Results)
                {
                    results[kv.Key] = kv.Value.ToString().ToLowerInvariant();
                }
                m["results"] = results;
                doc["run"] = m;
            }
            Console.WriteLine(Json.Write(doc));
            return 0;
        }

        private static string SiteTime(DateTime utc)
        {
            return utc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);
        }

        // Unlocks the drive's key file with the PIN (counting the try, as the PIN window does).
        private static int UnlockDriveKey(string root, string pin, out KeyFile kf)
        {
            kf = KeyFile.Open(root);
            if (kf == null)
            {
                return Fail(6, "No readable PlugPass key on " + root);
            }
            return UnlockCode(kf.Unlock(pin), kf);
        }

        // Opens the vault (falling back to its backup if the main file is damaged) as the "how" line
        // says. Returns an exit code; vault stays null when there is nothing to work with. Called
        // while holding KeyLock.
        private static int OpenVault(string command, string root, string how, out Vault vault, out byte[] keyIdOut, out byte[] masterOut)
        {
            vault = null;
            keyIdOut = null;
            masterOut = null;
            if (!Vault.Exists(root))
            {
                if (command == "vault-list")
                {
                    Console.WriteLine("{\"vault\":false,\"entries\":[]}");
                    return 0;
                }
                return Fail(6, Vault.Describe(VaultStatus.NoVault, 0));
            }
            Func<Vault, VaultStatus> unlock;
            byte[] secret; // the master secret or the vault key, cleared once opened
            if (how.StartsWith("passphrase:", StringComparison.Ordinal))
            {
                string passphrase = how.Substring("passphrase:".Length);
                secret = null;
                unlock = delegate(Vault x) { return x.UnlockWithPassphrase(passphrase); };
            }
            else if (how.StartsWith("pin:", StringComparison.Ordinal))
            {
                KeyFile kf;
                int code = UnlockDriveKey(root, how.Substring("pin:".Length), out kf);
                if (code != 0)
                {
                    return code;
                }
                byte[] keyId = kf.KeyId;
                byte[] master = kf.Payload.Master;
                keyIdOut = keyId;
                masterOut = master; // the caller clears it
                secret = null;
                unlock = delegate(Vault x) { return x.UnlockWithMaster(keyId, master); };
            }
            else
            {
                byte[] v = how.StartsWith("v:", StringComparison.Ordinal) ? FromHex(how.Substring(2)) : null;
                if (v == null || v.Length != Vault.VaultKeyLength)
                {
                    return Fail(7, "Expected pin:<PIN>, passphrase:<text> or v:<64 hex characters>.");
                }
                secret = v;
                unlock = delegate(Vault x) { return x.Unlock(v); };
            }
            VaultStatus status;
            int foundVersion;
            try
            {
                vault = Vault.Open(root, unlock, out status, out foundVersion);
            }
            finally
            {
                if (secret != null)
                {
                    Array.Clear(secret, 0, secret.Length);
                }
            }
            if (vault == null)
            {
                return Fail(status == VaultStatus.WrongPassphrase ? 3 : status == VaultStatus.NotLinked ? 5 : 6,
                    Vault.Describe(status, foundVersion));
            }
            return 0;
        }

        // Null for anything that isn't an even number of hex digits.
        private static byte[] FromHex(string s)
        {
            if (s == null || s.Length % 2 != 0)
            {
                return null;
            }
            byte[] b = new byte[s.Length / 2];
            for (int i = 0; i < b.Length; i++)
            {
                int hi = HexDigit(s[2 * i]);
                int lo = HexDigit(s[2 * i + 1]);
                if (hi < 0 || lo < 0)
                {
                    return null;
                }
                b[i] = (byte)(hi * 16 + lo);
            }
            return b;
        }

        private static int HexDigit(char c)
        {
            if (c >= '0' && c <= '9')
            {
                return c - '0';
            }
            if (c >= 'a' && c <= 'f')
            {
                return c - 'a' + 10;
            }
            if (c >= 'A' && c <= 'F')
            {
                return c - 'A' + 10;
            }
            return -1;
        }
#endif

        private static int UnlockCode(UnlockResult r, KeyFile kf)
        {
            switch (r)
            {
                case UnlockResult.Ok:
                    return 0;
                case UnlockResult.WrongPin:
                    return Fail(3, "Wrong PIN. " + kf.TriesLeft + " tries left.");
                case UnlockResult.Wiped:
                    return Fail(4, "Too many wrong PINs: the PlugPass key on this drive was erased.");
                case UnlockResult.Locked:
                    return Fail(8, "This PlugPass drive is locked after too many wrong PINs.");
                case UnlockResult.OtherPc:
                    return Fail(5, "This drive was set up on another PC.");
                default:
                    return Fail(6, "The PlugPass key on this drive is damaged.");
            }
        }

        private static int Fail(int code, string message)
        {
            Console.Error.WriteLine(message);
            return code;
        }

        internal static string Hex(byte[] b)
        {
            return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
        }

        private static IPinPrompt ChoosePrompt(string[] args)
        {
#if TESTHOOKS
            foreach (string a in args)
            {
                if (a == "--auto-approve")
                {
                    return new ScriptedPrompt(Decision.Allow, args);
                }
                if (a == "--auto-fallback")
                {
                    return new ScriptedPrompt(Decision.Fallback, args);
                }
                if (a == "--auto-deny")
                {
                    return new ScriptedPrompt(Decision.Cancel, args);
                }
            }
#endif
            return new DialogPrompt();
        }
    }
}
