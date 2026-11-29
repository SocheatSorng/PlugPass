using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace PlugPass
{
    // Chrome/Edge native messaging: each message is a 32-bit little-endian length followed by UTF-8
    // JSON, on stdin and stdout. Chrome starts this exe with the calling extension's origin as the
    // first argument; the host manifest's allowed_origins limits which extension may start it.
    internal static class NativeHost
    {
        internal const int MaxRequestBytes = 64 * 1024;

        // After an upgrade the browser keeps running the old unpacked extension until it is reloaded.
        // The extension sends its version with every request (extVersion; versions before 1.0.0 send
        // none); when it isn't this helper's, the PIN window shows this line.
        internal const string ReloadLine = "Reload the PlugPass extension in your browser's extensions page.";

        // Set from the latest request on this port; null when the versions match.
        internal static string ReloadNotice;

        internal static void NoteExtensionVersion(Dictionary<string, object> req)
        {
            ReloadNotice = Json.Str(req, "extVersion") == Program.Version ? null : ReloadLine;
        }

        internal static int Run(IPinPrompt prompt, string[] args)
        {
            Stream input = Console.OpenStandardInput();
            Stream output = Console.OpenStandardOutput();
            // Lives as long as this port; forgotten on exit.
            LoginSession logins = new LoginSession(delegate { return Drives.FindVaultRoot(args); }, SessionLockCheck(args));
#if TESTHOOKS
            SessionEvents.TestRefuseRegistration = Array.IndexOf(args, "--test-no-session-events") >= 0;
#endif
            logins.StartWatching();
#if TESTHOOKS
            string sessionEventFile = Drives.Option(args, "--test-session-event-file");
            if (sessionEventFile != null)
            {
                logins.TestSessionEventsFrom(sessionEventFile);
            }
#endif
            while (true)
            {
                byte[] lengthBytes = ReadExact(input, 4);
                if (lengthBytes == null)
                {
                    return 0; // browser closed the pipe
                }
                int length = BitConverter.ToInt32(lengthBytes, 0);
                if (length <= 0 || length > MaxRequestBytes)
                {
                    Send(output, Authenticator.Error("NotSupportedError", "Request too large.", true));
                    return 1;
                }
                byte[] body = ReadExact(input, length);
                if (body == null)
                {
                    return 1;
                }
                Dictionary<string, object> reply = HandleOne(body, prompt, args, logins);
                Array.Clear(body, 0, body.Length); // the request may hold a password (logins.save)
                Send(output, reply);
            }
        }

        private static Dictionary<string, object> HandleOne(byte[] body, IPinPrompt prompt, string[] args, LoginSession logins)
        {
            Dictionary<string, object> req;
            try
            {
                req = Json.Parse(new UTF8Encoding(false, true).GetString(body));
            }
            catch (Exception)
            {
                req = null;
            }
            if (req == null)
            {
                return Authenticator.Error("NotSupportedError", "Unreadable request.", true);
            }
            try
            {
                NoteExtensionVersion(req);
                Func<string> findDrive = delegate { return Drives.FindKeyRoot(args); };
                string type = Json.Str(req, "type");
                if (type != null && type.StartsWith(LoginSession.Prefix, StringComparison.Ordinal))
                {
                    return logins.Handle(req, prompt);
                }
                return Authenticator.Handle(req, prompt, findDrive);
            }
            catch (Exception ex)
            {
                // Type name only: messages could in theory carry data we don't want in the page.
                return Authenticator.Error("UnknownError", "PlugPass failed (" + ex.GetType().Name + ").", true);
            }
        }

        private static Func<bool> SessionLockCheck(string[] args)
        {
#if TESTHOOKS
            string flag = Drives.Option(args, "--test-lock-flag");
            if (flag != null)
            {
                return delegate { return File.Exists(flag) || WindowsSession.IsLocked(); };
            }
#endif
            return WindowsSession.IsLocked;
        }

        private static void Send(Stream output, Dictionary<string, object> reply)
        {
            byte[] json = new UTF8Encoding(false).GetBytes(Json.Write(reply));
            output.Write(BitConverter.GetBytes(json.Length), 0, 4);
            output.Write(json, 0, json.Length);
            output.Flush();
        }

        private static byte[] ReadExact(Stream s, int count)
        {
            byte[] buf = new byte[count];
            int read = 0;
            while (read < count)
            {
                int n = s.Read(buf, read, count - read);
                if (n <= 0)
                {
                    return null;
                }
                read += n;
            }
            return buf;
        }
    }
}
