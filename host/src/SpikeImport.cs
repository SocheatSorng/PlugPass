using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PlugPass
{
    // The phase 6 test logins: <DataDir>\spike-logins.bin, DPAPI (current user), JSON { "version": 1,
    // "logins": [ { id, origin, username, password, created, updated } ] }. Phase 7 only reads it, to
    // move those logins into the vault once the owner agrees (decision 2), and then deletes it.
    internal static class SpikeImport
    {
        internal const string FileName = "spike-logins.bin";
        internal const int FormatVersion = 1;
        private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("PlugPass spike logins v1");

        internal static string FilePath
        {
            get { return Path.Combine(AppPaths.DataDir, FileName); }
        }

        internal static bool Exists
        {
            get { return File.Exists(FilePath); }
        }

        // Empty list when there is no file; null when it can't be read (damaged, another user).
        internal static List<LoginEntry> Load()
        {
            string path = FilePath;
            if (!File.Exists(path))
            {
                return new List<LoginEntry>();
            }
            byte[] plain = null;
            try
            {
                plain = ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, DataProtectionScope.CurrentUser);
                Dictionary<string, object> doc = Json.Parse(new UTF8Encoding(false, true).GetString(plain));
                if (doc == null || !doc.ContainsKey("version") || !(doc["version"] is int) || (int)doc["version"] != FormatVersion)
                {
                    return null;
                }
                object[] items = Json.Arr(doc, "logins");
                if (items == null)
                {
                    return null;
                }
                List<LoginEntry> list = new List<LoginEntry>();
                foreach (object o in items)
                {
                    Dictionary<string, object> m = o as Dictionary<string, object>;
                    if (m == null)
                    {
                        return null;
                    }
                    LoginEntry e = new LoginEntry();
                    e.Id = Json.Str(m, "id");
                    e.Origin = Json.Str(m, "origin");
                    e.Username = Json.Str(m, "username");
                    e.Password = Json.Str(m, "password");
                    e.Created = Json.Str(m, "created");
                    e.Updated = Json.Str(m, "updated");
                    if (e.Id == null || e.Origin == null || e.Username == null || e.Password == null)
                    {
                        return null;
                    }
                    list.Add(e);
                }
                return list;
            }
            catch (CryptographicException)
            {
                return null;
            }
            catch (IOException)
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
                if (plain != null)
                {
                    Array.Clear(plain, 0, plain.Length);
                }
            }
        }

        internal static void Delete()
        {
            if (File.Exists(FilePath))
            {
                File.Delete(FilePath);
            }
        }
    }
}
