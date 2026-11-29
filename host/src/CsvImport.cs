using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace PlugPass
{
    // What an import did, or why nothing was imported.
    internal sealed class CsvResult
    {
        internal string Problem;   // set when nothing was imported (not a browser's passwords file)
        internal int Added;
        internal int AlreadySaved; // same site and username on the drive, or earlier in the file
        internal int NotHttps;     // http://, android:// and other non-https sites
        internal int Empty;        // no username or no password
        internal int Invalid;      // malformed rows, sites or over-long fields
        internal int Full;         // the vault is full

        internal int Skipped
        {
            get { return AlreadySaved + NotHttps + Empty + Invalid + Full; }
        }

        // "Added 10. Skipped 4: 1 already saved, 2 not https, 1 without a username or password."
        internal string Summary()
        {
            string s = "Added " + Added + ".";
            if (Skipped == 0)
            {
                return s;
            }
            List<string> parts = new List<string>();
            if (AlreadySaved > 0)
            {
                parts.Add(AlreadySaved + " already saved");
            }
            if (NotHttps > 0)
            {
                parts.Add(NotHttps + " not https");
            }
            if (Empty > 0)
            {
                parts.Add(Empty + " without a username or password");
            }
            if (Invalid > 0)
            {
                parts.Add(Invalid + " unreadable");
            }
            if (Full > 0)
            {
                parts.Add(Full + " because the saved logins are full");
            }
            return s + " Skipped " + Skipped + ": " + string.Join(", ", parts.ToArray()) + ".";
        }
    }

    // Imports the "Export passwords" CSV of Chrome, Edge or Brave once: its https:// logins are added
    // to the vault; the drive's login is kept when the same site and username is already saved
    // (decision 4: the CSV has no dates). The file is opened read-only and read once; PlugPass never
    // deletes, moves or copies it, and tells the person to delete it.
    internal static class CsvImport
    {
        internal const int MaxFileBytes = 10 * 1024 * 1024;
        private const int MaxFields = 64;
        internal const string NotBrowserFile = "This isn't a Chrome, Edge or Brave passwords file, so nothing was imported. "
            + "In the browser's password settings, use \"Export passwords\" and choose the file it saves.";

        internal static string DeleteNotice(string path)
        {
            return "Delete " + Path.GetFileName(path) + " now: it holds your passwords in plain text.";
        }

        // Reads the file and merges its logins into the vault (one save). Call while holding KeyLock.
        internal static CsvResult Import(Vault vault, string path)
        {
            CsvResult r = new CsvResult();
            List<LoginEntry> logins = Read(path, r);
            if (logins != null)
            {
                Merge(vault, logins, r);
            }
            return r;
        }

        // Merges what Read found into the vault (one save) and counts it in r. Call while holding
        // KeyLock; Read needs no lock, so the slow part never keeps the browser's sign-in waiting.
        internal static void Merge(Vault vault, List<LoginEntry> logins, CsvResult r)
        {
            MergeResult m = vault.Merge(logins, false);
            r.Added = m.Added;
            r.AlreadySaved += m.Same;
            r.Invalid += m.Skipped;
            r.Full = m.Full;
        }

        // Reads and parses the file (read-only, once). Null with r.Problem when it isn't a browser's
        // passwords file. The file's bytes are cleared afterwards; the decoded strings stay in memory
        // until the garbage collector reclaims them (.NET strings can't be wiped).
        internal static List<LoginEntry> Read(string path, CsvResult r)
        {
            byte[] bytes;
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                if (fs.Length > MaxFileBytes)
                {
                    r.Problem = "This file is larger than any browser passwords file PlugPass imports (10 MB), so nothing was imported.";
                    return null;
                }
                bytes = new byte[fs.Length];
                int read = 0;
                while (read < bytes.Length)
                {
                    int n = fs.Read(bytes, read, bytes.Length - read);
                    if (n <= 0)
                    {
                        throw new IOException("The file was cut short while reading it.");
                    }
                    read += n;
                }
            }
            List<LoginEntry> logins;
            try
            {
                logins = Parse(bytes, r);
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
            return logins;
        }

        // The file's logins with https origins; counts what it skips in r. Null (with r.Problem)
        // when the file isn't a browser's passwords CSV.
        internal static List<LoginEntry> Parse(byte[] bytes, CsvResult r)
        {
            string text;
            try
            {
                int start = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF ? 3 : 0;
                text = new UTF8Encoding(false, true).GetString(bytes, start, bytes.Length - start);
            }
            catch (ArgumentException)
            {
                r.Problem = NotBrowserFile; // not UTF-8 text
                return null;
            }
            List<string[]> rows = Rows(text, Vault.MaxEntries + 1);
            if (rows == null)
            {
                r.Problem = NotBrowserFile;
                return null;
            }
            if (rows.Count > Vault.MaxEntries + 1)
            {
                r.Problem = "This file has more than " + Vault.MaxEntries + " logins, more than PlugPass can hold, so nothing was imported.";
                return null;
            }
            int url;
            int user;
            int pass;
            if (rows.Count == 0 || !Columns(rows[0], out url, out user, out pass))
            {
                r.Problem = NotBrowserFile;
                return null;
            }
            int width = rows[0].Length;
            List<LoginEntry> logins = new List<LoginEntry>();
            for (int i = 1; i < rows.Count; i++)
            {
                string[] row = rows[i];
                if (row.Length != width)
                {
                    r.Invalid++;
                    continue;
                }
                string site = row[url].Trim();
                if (!site.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    if (site.Length == 0 || site.IndexOf("://", StringComparison.Ordinal) < 0)
                    {
                        r.Invalid++;
                    }
                    else
                    {
                        r.NotHttps++;
                    }
                    continue;
                }
                if (row[user].Length == 0 || row[pass].Length == 0)
                {
                    r.Empty++;
                    continue;
                }
                string origin = VaultSetup.NormalizeSite(site);
                if (!origin.StartsWith("https://", StringComparison.Ordinal) || Vault.CheckLogin(origin, row[user], row[pass]) != null)
                {
                    r.Invalid++;
                    continue;
                }
                LoginEntry e = new LoginEntry();
                e.Origin = origin;
                e.Username = row[user];
                e.Password = row[pass];
                logins.Add(e);
            }
            return logins;
        }

        // The header Chrome, Brave and Edge write: name,url,username,password and an optional note,
        // in any order, nothing else (Firefox and other managers have other columns).
        private static bool Columns(string[] header, out int url, out int user, out int pass)
        {
            url = user = pass = -1;
            int name = -1;
            int note = -1;
            for (int i = 0; i < header.Length; i++)
            {
                switch (header[i].Trim().ToLowerInvariant())
                {
                    case "name":
                        if (name >= 0)
                        {
                            return false;
                        }
                        name = i;
                        break;
                    case "url":
                        if (url >= 0)
                        {
                            return false;
                        }
                        url = i;
                        break;
                    case "username":
                        if (user >= 0)
                        {
                            return false;
                        }
                        user = i;
                        break;
                    case "password":
                        if (pass >= 0)
                        {
                            return false;
                        }
                        pass = i;
                        break;
                    case "note":
                        if (note >= 0)
                        {
                            return false;
                        }
                        note = i;
                        break;
                    default:
                        return false;
                }
            }
            return name >= 0 && url >= 0 && user >= 0 && pass >= 0;
        }

        // RFC 4180: fields separated by commas, records by CRLF or LF; a quoted field may hold commas,
        // line breaks and "" for a quote. Blank lines are left out. Stops after maxRows + 1 records
        // (the caller refuses the file then). Null when a quote is never closed or a record has more
        // than MaxFields fields.
        internal static List<string[]> Rows(string text, int maxRows)
        {
            List<string[]> rows = new List<string[]>();
            List<string> fields = new List<string>();
            StringBuilder field = new StringBuilder();
            bool quoted = false;     // inside a quoted field
            bool fieldStart = true;  // nothing read for this field yet
            bool any = false;        // this record has content
            int i = 0;
            while (i < text.Length)
            {
                char c = text[i];
                if (quoted)
                {
                    if (c == '"')
                    {
                        if (i + 1 < text.Length && text[i + 1] == '"')
                        {
                            field.Append('"');
                            i += 2;
                            continue;
                        }
                        quoted = false;
                    }
                    else
                    {
                        field.Append(c);
                    }
                    i++;
                    continue;
                }
                if (c == '"' && fieldStart)
                {
                    quoted = true;
                    fieldStart = false;
                    any = true;
                    i++;
                    continue;
                }
                if (c == ',')
                {
                    if (fields.Count >= MaxFields)
                    {
                        return null; // no browser writes this many columns: don't build a huge row
                    }
                    fields.Add(field.ToString());
                    field.Length = 0;
                    fieldStart = true;
                    any = true;
                    i++;
                    continue;
                }
                if (c == '\r' || c == '\n')
                {
                    if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                    {
                        i++;
                    }
                    i++;
                    if (any || field.Length > 0)
                    {
                        fields.Add(field.ToString());
                        rows.Add(fields.ToArray());
                        if (rows.Count > maxRows)
                        {
                            return rows;
                        }
                    }
                    fields.Clear();
                    field.Length = 0;
                    fieldStart = true;
                    any = false;
                    continue;
                }
                field.Append(c);
                fieldStart = false;
                any = true;
                i++;
            }
            if (quoted)
            {
                return null;
            }
            if (any || field.Length > 0)
            {
                fields.Add(field.ToString());
                rows.Add(fields.ToArray());
            }
            return rows;
        }
    }
}
