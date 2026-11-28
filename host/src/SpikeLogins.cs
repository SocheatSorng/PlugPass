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

    // PHASE 6 SPIKE ONLY: saved logins in <DataDir>\spike-logins.bin, DPAPI (current user), so the
    // fill path can be tested before the vault exists on the drive. Phase 7 replaces this with
    // plugpass.ppvault and deletes this file and class.
    //
    // Contents (inside DPAPI): UTF-8 JSON { "version": 1, "logins": [ { id, origin, username, password,
    // created, updated } ] }.
    internal static class SpikeLogins
    {
        internal const string FileName = "spike-logins.bin";
        internal const int FormatVersion = 1;
        internal const int MaxField = 1024;
        private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("PlugPass spike logins v1");

        internal static string FilePath
        {
            get { return Path.Combine(AppPaths.DataDir, FileName); }
        }

        // Empty list when there is no file yet; null when it can't be read (damaged, another user).
        // With onlyOrigin, only that origin's logins are kept (other sites' passwords aren't held).
        internal static List<LoginEntry> Load(string onlyOrigin = null)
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
                    if (onlyOrigin == null || string.Equals(e.Origin, onlyOrigin, StringComparison.Ordinal))
                    {
                        list.Add(e);
                    }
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

        // Adds a login, or replaces the password of the one with the same origin and username.
        // Returns its id, or null if the store can't be read (it is then left untouched).
        internal static string Add(string origin, string username, string password)
        {
            List<LoginEntry> list = Load();
            if (list == null)
            {
                return null;
            }
            string now = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");
            LoginEntry entry = null;
            foreach (LoginEntry e in list)
            {
                if (e.Origin == origin && e.Username == username)
                {
                    entry = e;
                }
            }
            if (entry == null)
            {
                entry = new LoginEntry();
                entry.Id = Program.Hex(KeyFile.Random(16));
                entry.Origin = origin;
                entry.Username = username;
                entry.Created = now;
                list.Add(entry);
            }
            entry.Password = password;
            entry.Updated = now;
            Save(list);
            return entry.Id;
        }

        private static void Save(List<LoginEntry> list)
        {
            List<object> items = new List<object>();
            foreach (LoginEntry e in list)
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
            doc["version"] = FormatVersion;
            doc["logins"] = items;
            byte[] plain = new UTF8Encoding(false).GetBytes(Json.Write(doc));
            try
            {
                string path = FilePath;
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                string temp = path + ".tmp";
                File.WriteAllBytes(temp, ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser));
                if (File.Exists(path))
                {
                    File.Replace(temp, path, null);
                }
                else
                {
                    File.Move(temp, path);
                }
            }
            finally
            {
                Array.Clear(plain, 0, plain.Length);
            }
        }
    }
}
