using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Cache;
using System.Runtime.InteropServices;
using System.Threading;

namespace PlugPass
{
    // Site checks (phase 11, docs/spec-site-checks.md): does each saved login's website still exist?
    // Off by default. A check sends one DNS lookup and one HEAD request per site, with nothing of the
    // owner's in it (no cookies, credentials, usernames or passwords). It never deletes or changes a
    // login; it only marks sites that look gone so the owner can tidy them up.
    internal enum SiteResult
    {
        Up,      // the server answered (any HTTP status)
        Failed,  // no such name, connection refused / timed out, or TLS failed
        Unknown, // anything else (no network, proxy trouble, cancelled): neither up nor failed
    }

    internal interface ISiteProbe
    {
        // host: a public DNS name, with ":port" when it isn't 443 (SiteHosts.For).
        SiteResult Probe(string host);
    }

    // Which saved origins get checked.
    internal static class SiteHosts
    {
        // Names that never reach public DNS: a router, a NAS, test and example names.
        private static readonly string[] PrivateSuffixes =
        {
            ".local", ".lan", ".home.arpa", ".internal", ".localhost", ".test", ".invalid", ".example",
            ".corp", ".home", ".intranet", ".private", ".localdomain",
        };

        // The host (":port" when not 443) to check for a saved origin, or null when it isn't checked:
        // not https, an IP address, or not a public DNS name.
        internal static string For(string origin)
        {
            Uri u;
            if (origin == null || !Uri.TryCreate(origin, UriKind.Absolute, out u) || u.Scheme != Uri.UriSchemeHttps
                || u.HostNameType != UriHostNameType.Dns)
            {
                return null;
            }
            string name;
            try
            {
                name = u.IdnHost.TrimEnd('.').ToLowerInvariant();
            }
            catch (UriFormatException)
            {
                return null;
            }
            if (!IsPublicName(name))
            {
                return null;
            }
            if (!u.IsDefaultPort && u.Port < 1024)
            {
                return null; // a low port other than 443 is some other service, not a website
            }
            return u.IsDefaultPort ? name : name + ":" + u.Port.ToString(CultureInfo.InvariantCulture);
        }

        // An ASCII (punycode) DNS name with at least two labels and no private suffix.
        internal static bool IsPublicName(string name)
        {
            if (string.IsNullOrEmpty(name) || name.Length > 253 || name.IndexOf('.') <= 0 || name == "localhost")
            {
                return false;
            }
            foreach (char c in name)
            {
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'))
                {
                    return false;
                }
            }
            if (Uri.CheckHostName(name) != UriHostNameType.Dns)
            {
                return false; // e.g. 192.168.1.1 written as a name
            }
            string[] labels = name.Split('.');
            int last;
            if (int.TryParse(labels[labels.Length - 1], NumberStyles.None, CultureInfo.InvariantCulture, out last))
            {
                return false; // all-digit top label: an address, never a real name
            }
            foreach (string label in labels)
            {
                if (label.Length == 0 || label.Length > 63)
                {
                    return false;
                }
            }
            foreach (string suffix in PrivateSuffixes)
            {
                if (name.EndsWith(suffix, StringComparison.Ordinal))
                {
                    return false;
                }
            }
            return true;
        }

        // The distinct hosts to check for these origins (several accounts on one site: one check),
        // in a stable order; skipped counts the distinct origins that aren't checked.
        internal static List<string> Distinct(IEnumerable<string> origins, out int skipped)
        {
            SortedSet<string> hosts = new SortedSet<string>(StringComparer.Ordinal);
            HashSet<string> notChecked = new HashSet<string>(StringComparer.Ordinal);
            foreach (string origin in origins)
            {
                string host = For(origin);
                if (host == null)
                {
                    notChecked.Add(origin ?? "");
                }
                else
                {
                    hosts.Add(host);
                }
            }
            skipped = notChecked.Count;
            return new List<string>(hosts);
        }
    }

    // The real probe: DNS asked directly (so "no such name" is told apart from "no DNS server"), then
    // one HEAD request to https://host/.
    internal sealed class HttpSiteProbe : ISiteProbe
    {
        internal const int TimeoutMs = 10000;
        internal const string UserAgent = "PlugPass-SiteCheck"; // no version, nothing about the owner

        private const int DnsTypeA = 1;
        private const int DnsTypeAaaa = 28;
        private const int DnsQueryStandard = 0;
        internal const int DnsNameError = 9003;   // DNS_ERROR_RCODE_NAME_ERROR: the name doesn't exist
        internal const int DnsNoRecords = 9501;   // DNS_INFO_NO_RECORDS: the name exists, no such record
        private const int DnsFreeRecordList = 1;

        static HttpSiteProbe()
        {
            // An exe without a target-framework attribute (build.ps1's csc) runs .NET in its old mode:
            // SSL 3 / TLS 1.0 by default, and SystemDefault (0) is NOT valid there - every https
            // request then fails before the handshake ("not valid in the 'SslProtocolType'
            // enumeration"), so every check looked offline (found by the owner's first real check).
            // So: TLS 1.2 and 1.3 by name (Windows uses 1.3 where it has it), else TLS 1.2.
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; // Tls13
            }
            catch (NotSupportedException)
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            }
            catch (ArgumentException)
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            }
        }

        public SiteResult Probe(string host)
        {
            string url = "https://" + host + "/";
            string name = host;
            int colon = host.IndexOf(':');
            if (colon >= 0)
            {
                name = host.Substring(0, colon);
            }
#if TESTHOOKS
            // Test build only: PLUGPASS_PROBE_LOCAL=<port> lets the real request go to a plain-http test
            // listener on 127.0.0.1:<port> (no DNS), so the tests can see exactly what is sent.
            string local = Environment.GetEnvironmentVariable("PLUGPASS_PROBE_LOCAL");
            if (!string.IsNullOrEmpty(local) && host == "127.0.0.1:" + local)
            {
                return Head("http://" + host + "/");
            }
            // PLUGPASS_PROBE_LOCAL_TLS=<port>: the same over https (a test listener with a throwaway
            // self-signed certificate), so the tests see that the TLS handshake really runs.
            string localTls = Environment.GetEnvironmentVariable("PLUGPASS_PROBE_LOCAL_TLS");
            if (!string.IsNullOrEmpty(localTls) && host == "127.0.0.1:" + localTls)
            {
                return Head("https://" + host + "/");
            }
#endif
            if (!SiteHosts.IsPublicName(name))
            {
                return SiteResult.Unknown; // never asked about: SiteHosts.For filters these out
            }
            bool proxied = IsProxied(url);
            SiteResult dns = LookUp(name);
            if (dns != SiteResult.Up)
            {
                // Behind a proxy, local DNS may not know outside names that the proxy can reach.
                return proxied ? SiteResult.Unknown : dns;
            }
            // A blocking resolver's sinkhole (0.0.0.0, 127.0.0.1) or a name pointing into the LAN: never
            // probed (no request to internal services) and never counted as gone.
            IPAddress[] addresses;
            try
            {
                addresses = Dns.GetHostAddresses(name);
            }
            catch (System.Net.Sockets.SocketException)
            {
                return SiteResult.Unknown;
            }
            catch (ArgumentException)
            {
                return SiteResult.Unknown;
            }
            if (addresses.Length == 0)
            {
                return SiteResult.Unknown;
            }
            foreach (IPAddress a in addresses)
            {
                if (!IsPublicAddress(a))
                {
                    return SiteResult.Unknown;
                }
            }
            return Head(url, proxied);
        }

        // False for addresses a public website never has: unspecified, loopback, private, link-local,
        // carrier-grade NAT, multicast and reserved ranges (IPv4, IPv4-mapped and IPv6).
        internal static bool IsPublicAddress(IPAddress a)
        {
            if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && a.IsIPv4MappedToIPv6)
            {
                a = a.MapToIPv4();
            }
            byte[] b = a.GetAddressBytes();
            if (b.Length == 4)
            {
                return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224
                    || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                    || (b[0] == 169 && b[1] == 254)
                    || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                    || (b[0] == 192 && b[1] == 168)
                    || (b[0] == 192 && b[1] == 0 && b[2] == 0)
                    || (b[0] == 198 && (b[1] == 18 || b[1] == 19)));
            }
            if (b.Length == 16)
            {
                bool allZero = true;
                for (int i = 0; i < 15; i++)
                {
                    allZero &= b[i] == 0;
                }
                if (allZero && (b[15] == 0 || b[15] == 1))
                {
                    return false; // :: and ::1
                }
                return !((b[0] & 0xfe) == 0xfc       // fc00::/7 unique local
                    || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) // fe80::/10 link-local
                    || b[0] == 0xff                   // multicast
                    || (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8)); // documentation
            }
            return false;
        }

        // True when the system proxy (not bypassed) carries this request; true when unsure, so only an
        // HTTP answer counts.
        private static bool IsProxied(string url)
        {
            try
            {
                IWebProxy proxy = WebRequest.DefaultWebProxy;
                Uri u = new Uri(url);
                return proxy != null && !proxy.IsBypassed(u);
            }
            catch (InvalidOperationException)
            {
                return true; // includes WebException: an automatic proxy script that failed
            }
            catch (UriFormatException)
            {
                return true;
            }
        }

        // Up when the name has an address, Failed when DNS says it doesn't exist (or has no address),
        // Unknown when DNS couldn't answer (offline, timeout, server failure).
        private static SiteResult LookUp(string name)
        {
            int a = Query(name, DnsTypeA);
            int aaaa = a == DnsNoRecords ? Query(name, DnsTypeAaaa) : -1;
            return ClassifyDns(a, aaaa);
        }

        // a: DnsQuery_W's answer for A records; aaaa: for AAAA records (-1 when not asked).
        internal static SiteResult ClassifyDns(int a, int aaaa)
        {
            if (a == 0)
            {
                return SiteResult.Up;
            }
            if (a == DnsNameError)
            {
                return SiteResult.Failed;
            }
            if (a == DnsNoRecords)
            {
                if (aaaa == 0)
                {
                    return SiteResult.Up;
                }
                if (aaaa == DnsNoRecords || aaaa == DnsNameError)
                {
                    return SiteResult.Failed; // the name exists but points nowhere
                }
            }
            return SiteResult.Unknown;
        }

        private static int Query(string name, int type)
        {
            IntPtr records = IntPtr.Zero;
            try
            {
                return DnsQuery(name, (ushort)type, DnsQueryStandard, IntPtr.Zero, out records, IntPtr.Zero);
            }
            catch (DllNotFoundException)
            {
                return -1;
            }
            catch (EntryPointNotFoundException)
            {
                return -1;
            }
            finally
            {
                if (records != IntPtr.Zero)
                {
                    DnsRecordListFree(records, DnsFreeRecordList);
                }
            }
        }

        // One HEAD request: no redirects, cookies, credentials, Referer, body or cache.
        private static SiteResult Head(string url)
        {
            return Head(url, IsProxied(url));
        }

        private static SiteResult Head(string url, bool proxied)
        {
            HttpWebRequest r;
            try
            {
                r = (HttpWebRequest)WebRequest.Create(url);
            }
            catch (UriFormatException)
            {
                return SiteResult.Unknown;
            }
            catch (NotSupportedException)
            {
                return SiteResult.Unknown;
            }
            r.Method = "HEAD";
            r.AllowAutoRedirect = false;
            r.CookieContainer = null;
            r.Credentials = null;
            r.UseDefaultCredentials = false;
            r.PreAuthenticate = false;
            r.KeepAlive = false;
            r.Timeout = TimeoutMs;
            r.ReadWriteTimeout = TimeoutMs;
            r.UserAgent = UserAgent;
            r.CachePolicy = new RequestCachePolicy(RequestCacheLevel.NoCacheNoStore);
            r.AutomaticDecompression = DecompressionMethods.None;
            try
            {
                using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
                {
                    return ClassifyHttp((int)resp.StatusCode, proxied);
                }
            }
            catch (WebException ex)
            {
                int status = 0;
                HttpWebResponse resp = ex.Response as HttpWebResponse;
                if (resp != null)
                {
                    status = (int)resp.StatusCode;
                }
                if (ex.Response != null)
                {
                    ex.Response.Close();
                }
                return ClassifyWeb(ex.Status, status, proxied);
            }
            catch (IOException)
            {
                return SiteResult.Unknown;
            }
            catch (InvalidOperationException)
            {
                return SiteResult.Unknown; // includes ProtocolViolationException
            }
            catch (NotSupportedException)
            {
                return SiteResult.Unknown;
            }
        }

        // Any HTTP answer means the server exists, except a proxy's own error answers.
        internal static SiteResult ClassifyHttp(int status, bool proxied)
        {
            if (proxied && (status == 407 || status == 502 || status == 503 || status == 504))
            {
                return SiteResult.Unknown;
            }
            return status >= 100 ? SiteResult.Up : SiteResult.Unknown;
        }

        // A failed request. Behind a proxy only an HTTP answer counts (the proxy did the connecting).
        internal static SiteResult ClassifyWeb(WebExceptionStatus s, int httpStatus, bool proxied)
        {
            if (httpStatus > 0)
            {
                return ClassifyHttp(httpStatus, proxied);
            }
            if (proxied)
            {
                return SiteResult.Unknown;
            }
            switch (s)
            {
                case WebExceptionStatus.ConnectFailure:
                case WebExceptionStatus.Timeout:
                case WebExceptionStatus.TrustFailure:
                case WebExceptionStatus.SecureChannelFailure:
                    return SiteResult.Failed;
                default:
                    return SiteResult.Unknown; // includes NameResolutionFailure: our own DNS said it exists
            }
        }

        [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int DnsQuery(string name, ushort type, int options, IntPtr extra, out IntPtr results, IntPtr reserved);

        [DllImport("dnsapi.dll", ExactSpelling = true)]
        private static extern void DnsRecordListFree(IntPtr list, int freeType);
    }

    // A site's failures since it last answered.
    internal sealed class HostHistory
    {
        internal DateTime FirstFail; // UTC, the first failure of this streak
        internal List<DateTime> FailDays = new List<DateTime>(); // UTC dates, distinct, oldest first
    }

    // What plugpass.ppsites holds (SiteStore).
    internal sealed class SiteState
    {
        internal bool Weekly;
        internal DateTime? LastValidRun;
        internal DateTime? LastAttempt;
        internal bool LastAttemptValid;
        internal Dictionary<string, HostHistory> Hosts = new Dictionary<string, HostHistory>(StringComparer.Ordinal);
    }

    // The result of one "Check now" or weekly run.
    internal sealed class SiteRunResult
    {
        internal bool Cancelled;
        internal bool Valid;
        internal int Checked;
        internal int Skipped;
        internal Dictionary<string, SiteResult> Results = new Dictionary<string, SiteResult>(StringComparer.Ordinal);
        internal SiteState State;
        internal SiteFileStatus FileStatus;
        internal string Problem; // the file couldn't be written, or a newer PlugPass owns it
    }

    // The rules (docs/spec-site-checks.md, "Looks gone rule"), and running a check.
    internal static class SiteCheck
    {
        internal const int GoneFailDays = 3;  // failed on at least this many different days...
        internal const int GoneSpanDays = 14; // ...the first at least this long before the latest
        internal const int MaxFailDays = 30;
        internal const int WeeklyDays = 7;
        internal const int RetryHours = 6;    // after a run that couldn't reach the internet
        internal const int Parallel = 4;

        // A run counts only when something answered and at most half of the sites failed: otherwise
        // the network (or a proxy, or a captive portal) is the likelier problem.
        internal static bool IsValidRun(int up, int failed, int probed)
        {
            return up >= 1 && failed * 2 <= probed;
        }

        // Records one run's results. Hosts no longer saved are dropped. Returns whether it counted.
        internal static bool Apply(SiteState s, IDictionary<string, SiteResult> results, ICollection<string> currentHosts, DateTime now)
        {
            List<string> stale = new List<string>();
            foreach (string host in s.Hosts.Keys)
            {
                if (!currentHosts.Contains(host))
                {
                    stale.Add(host);
                }
            }
            foreach (string host in stale)
            {
                s.Hosts.Remove(host);
            }
            int up = 0;
            int failed = 0;
            foreach (SiteResult r in results.Values)
            {
                if (r == SiteResult.Up)
                {
                    up++;
                }
                else if (r == SiteResult.Failed)
                {
                    failed++;
                }
            }
            bool valid = IsValidRun(up, failed, results.Count);
            s.LastAttempt = now;
            s.LastAttemptValid = valid;
            if (!valid)
            {
                return false;
            }
            DateTime day = now.Date;
            foreach (KeyValuePair<string, SiteResult> kv in results)
            {
                if (kv.Value == SiteResult.Up)
                {
                    s.Hosts.Remove(kv.Key); // it answered: the streak is over
                }
                else if (kv.Value == SiteResult.Failed)
                {
                    HostHistory h;
                    if (!s.Hosts.TryGetValue(kv.Key, out h))
                    {
                        h = new HostHistory();
                        h.FirstFail = now;
                        s.Hosts[kv.Key] = h;
                    }
                    if (!h.FailDays.Contains(day)) // one counted failure per day
                    {
                        h.FailDays.Add(day);
                        h.FailDays.Sort();
                        while (h.FailDays.Count > MaxFailDays)
                        {
                            h.FailDays.RemoveAt(1); // keep the first day: it dates the streak
                        }
                    }
                }
            }
            s.LastValidRun = now;
            return true;
        }

        // When the site started failing, if it looks gone; null otherwise.
        internal static DateTime? GoneSince(SiteState s, string host)
        {
            HostHistory h;
            if (host == null || !s.Hosts.TryGetValue(host, out h) || h.FailDays.Count < GoneFailDays)
            {
                return null;
            }
            DateTime first = h.FailDays[0];
            DateTime last = h.FailDays[h.FailDays.Count - 1];
            return (last - first).TotalDays >= GoneSpanDays ? (DateTime?)h.FirstFail : null;
        }

        // How many of these hosts look gone.
        internal static int GoneCount(SiteState s, IEnumerable<string> hosts)
        {
            int n = 0;
            foreach (string host in hosts)
            {
                if (GoneSince(s, host) != null)
                {
                    n++;
                }
            }
            return n;
        }

        // The weekly check is due: on, a week since the last run that counted, and not retried in the
        // last few hours after one that couldn't reach the internet.
        internal static bool IsDue(SiteState s, DateTime now)
        {
            if (!s.Weekly)
            {
                return false;
            }
            if (s.LastValidRun.HasValue && (now - s.LastValidRun.Value).TotalDays < WeeklyDays)
            {
                return false;
            }
            return !s.LastAttempt.HasValue || s.LastAttemptValid || (now - s.LastAttempt.Value).TotalHours >= RetryHours;
        }

        // Probes the hosts, Parallel at a time. Null when cancelled (nothing from it is kept).
        internal static Dictionary<string, SiteResult> Probe(IList<string> hosts, ISiteProbe probe, Func<bool> cancelled, Action<int, int> progress)
        {
            SiteResult[] results = new SiteResult[hosts.Count];
            int next = -1;
            int done = 0;
            ThreadStart work = delegate
            {
                while (true)
                {
                    int i = Interlocked.Increment(ref next);
                    if (i >= hosts.Count || cancelled())
                    {
                        return;
                    }
                    // Nothing thrown here may end the helper (it is also the browser's native host).
                    try
                    {
                        results[i] = probe.Probe(hosts[i]);
                    }
                    catch (Exception)
                    {
                        results[i] = SiteResult.Unknown;
                    }
                    int d = Interlocked.Increment(ref done);
                    if (progress != null)
                    {
                        try
                        {
                            progress(d, hosts.Count);
                        }
                        catch (Exception)
                        {
                            // a window closing mid-check: the results still count
                        }
                    }
                }
            };
            List<Thread> threads = new List<Thread>();
            for (int t = 0; t < Math.Min(Parallel, hosts.Count); t++)
            {
                Thread th = new Thread(work);
                th.IsBackground = true;
                th.Name = "PlugPass site check";
                th.Start();
                threads.Add(th);
            }
            foreach (Thread th in threads)
            {
                th.Join();
            }
            if (cancelled())
            {
                return null;
            }
            Dictionary<string, SiteResult> map = new Dictionary<string, SiteResult>(StringComparer.Ordinal);
            for (int i = 0; i < hosts.Count; i++)
            {
                map[hosts[i]] = results[i];
            }
            return map;
        }

        // One check of these saved origins: probes outside any lock, then records the results in the
        // drive's check file under KeyLock (re-read first, so another process's results are kept).
        // keys come from the unlocked vault (Vault.SiteKeys); the caller clears them.
        internal static SiteRunResult Run(string root, SiteKeys keys, IEnumerable<string> origins, ISiteProbe probe,
            Func<bool> cancelled, Action<int, int> progress)
        {
            SiteRunResult r = new SiteRunResult();
            int skipped;
            List<string> hosts = SiteHosts.Distinct(origins, out skipped);
            r.Skipped = skipped;
            r.Checked = hosts.Count;
            SiteFileStatus status;
            r.State = SiteStore.Load(root, keys, out status);
            r.FileStatus = status;
            if (status == SiteFileStatus.Newer)
            {
                r.Problem = SiteStore.NewerNotice;
                return r;
            }
            Dictionary<string, SiteResult> results = Probe(hosts, probe, cancelled, progress);
            if (results == null)
            {
                r.Cancelled = true;
                return r;
            }
            r.Results = results;
            bool valid = false;
            HashSet<string> current = new HashSet<string>(hosts, StringComparer.Ordinal);
            string problem = SiteStore.Update(root, keys, cancelled, delegate(SiteState s)
            {
                valid = Apply(s, results, current, Now());
            }, out r.State, out status);
            r.FileStatus = status;
            r.Problem = problem;
            r.Valid = valid;
            r.Cancelled = problem == null && r.State == null;
            return r;
        }

        // Turns the weekly check on or off. Null, or why it couldn't be saved.
        internal static string SetWeekly(string root, SiteKeys keys, bool on, out SiteState state)
        {
            SiteFileStatus status;
            return SiteStore.Update(root, keys, null, delegate(SiteState s) { s.Weekly = on; }, out state, out status);
        }

        internal static ISiteProbe DefaultProbe()
        {
#if TESTHOOKS
            string fake = Environment.GetEnvironmentVariable("PLUGPASS_FAKE_PROBE");
            if (!string.IsNullOrEmpty(fake))
            {
                return new FakeSiteProbe(fake);
            }
#endif
            return new HttpSiteProbe();
        }

        internal static DateTime Now()
        {
#if TESTHOOKS
            string fake = Environment.GetEnvironmentVariable("PLUGPASS_FAKE_NOW");
            if (!string.IsNullOrEmpty(fake))
            {
                return DateTime.ParseExact(fake, "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
            }
#endif
            return DateTime.UtcNow;
        }

        // "3 Dec 2026", as the Saved logins window shows dates.
        internal static string ShowDate(DateTime utc)
        {
            return utc.ToLocalTime().ToString("d MMM yyyy", CultureInfo.InvariantCulture);
        }
    }

#if TESTHOOKS
    // Test build only: answers from a JSON file { "host": "up" | "failed" | "unknown" } (missing:
    // unknown) and appends each host asked to <file>.log, so tests can see exactly what was probed.
    // PLUGPASS_FAKE_PROBE_DELAY_MS slows each probe down (to lock or cancel during a run).
    internal sealed class FakeSiteProbe : ISiteProbe
    {
        private readonly Dictionary<string, object> _answers;
        private readonly string _log;
        private readonly object _sync = new object();

        internal FakeSiteProbe(string file)
        {
            _answers = Json.Parse(File.ReadAllText(file)) ?? new Dictionary<string, object>();
            _log = file + ".log";
        }

        public SiteResult Probe(string host)
        {
            lock (_sync)
            {
                File.AppendAllText(_log, host + "\r\n");
            }
            string delay = Environment.GetEnvironmentVariable("PLUGPASS_FAKE_PROBE_DELAY_MS");
            if (!string.IsNullOrEmpty(delay))
            {
                Thread.Sleep(int.Parse(delay, CultureInfo.InvariantCulture));
            }
            object a;
            if (!_answers.TryGetValue(host, out a))
            {
                return SiteResult.Unknown;
            }
            if ((a as string) == "throw")
            {
                throw new ArgumentException("test: a probe that throws");
            }
            return (a as string) == "up" ? SiteResult.Up : (a as string) == "failed" ? SiteResult.Failed : SiteResult.Unknown;
        }
    }
#endif
}
