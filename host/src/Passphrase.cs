using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PlugPass
{
    // The vault passphrase: what is accepted, and "Suggest" (five random words). The passphrase is
    // what protects a copied drive offline, so the rules refuse what guessers try first. The lists are
    // embedded by build.ps1 (host/data, credited in host/data/README.md). "Suggest" makes five words.
    internal static class Passphrase
    {
        internal const int MinLength = 12;
        internal const int MaxLength = 1024;
        internal const int MinDistinct = 5;
        internal const int SuggestWords = 5; // about 52 bits (checkpoint B: 4 words were 41)
        internal const char Separator = '-';

        private static HashSet<string> _common;
        private static string[] _words;

        // Null when the passphrase is acceptable; otherwise what's wrong with it, in plain words.
        internal static string Check(string passphrase)
        {
            if (passphrase == null || passphrase.Length < MinLength)
            {
                return "The passphrase must have at least " + MinLength + " characters.";
            }
            if (passphrase.Length > MaxLength)
            {
                return "The passphrase can have at most " + MaxLength + " characters.";
            }
            foreach (char c in passphrase)
            {
                if (char.IsControl(c))
                {
                    return "The passphrase can't contain control characters.";
                }
            }
            string normalized;
            try
            {
                normalized = passphrase.Normalize(NormalizationForm.FormC);
            }
            catch (ArgumentException)
            {
                return "The passphrase contains characters that can't be used.";
            }
            string lower = normalized.ToLowerInvariant();
            if (Distinct(lower) < MinDistinct)
            {
                return "The passphrase uses too few different characters.";
            }
            if (IsRepeat(lower))
            {
                return "The passphrase is one short piece repeated. Use different words.";
            }
            if (IsCommon(lower))
            {
                return "That is one of the most common passwords. Choose something else, or click Suggest.";
            }
            return null;
        }

        // Five words picked uniformly at random (the system's secure generator), joined by '-'.
        internal static string Suggest()
        {
            string[] words = Words();
            string[] picked = new string[SuggestWords];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                for (int i = 0; i < picked.Length; i++)
                {
                    picked[i] = words[Uniform(rng, words.Length)];
                }
            }
            return string.Join(Separator.ToString(), picked);
        }

        // Entropy of a suggestion, in bits.
        internal static double SuggestBits
        {
            get { return SuggestWords * Math.Log(Words().Length, 2); }
        }

        internal static int WordCount
        {
            get { return Words().Length; }
        }

        // A number in [0, n) without modulo bias: draws that fall in the incomplete last range are
        // thrown away.
        private static int Uniform(RandomNumberGenerator rng, int n)
        {
            uint limit = uint.MaxValue - (uint.MaxValue % (uint)n);
            byte[] b = new byte[4];
            while (true)
            {
                rng.GetBytes(b);
                uint x = BitConverter.ToUInt32(b, 0);
                if (x < limit)
                {
                    return (int)(x % (uint)n);
                }
            }
        }

        private static int Distinct(string s)
        {
            HashSet<char> seen = new HashSet<char>();
            foreach (char c in s)
            {
                seen.Add(c);
            }
            return seen.Count;
        }

        // "abcabcabcabc", "passwordpassword": the whole text is one piece written 2+ times.
        private static bool IsRepeat(string s)
        {
            for (int len = 1; len <= s.Length / 2; len++)
            {
                if (s.Length % len != 0)
                {
                    continue;
                }
                bool repeats = true;
                for (int i = len; i < s.Length && repeats; i++)
                {
                    repeats = s[i] == s[i - len];
                }
                if (repeats)
                {
                    return true;
                }
            }
            return false;
        }

        // On the common list as typed, without spaces and separators, or with up to 6 digits or
        // symbols added at either end ("Password2024!", "!!iloveyou12").
        private static bool IsCommon(string lower)
        {
            HashSet<string> common = Common();
            StringBuilder squeezed = new StringBuilder(lower.Length);
            foreach (char c in lower)
            {
                if (!char.IsWhiteSpace(c) && c != '-' && c != '_' && c != '.')
                {
                    squeezed.Append(c);
                }
            }
            foreach (string candidate in new[] { lower, squeezed.ToString() })
            {
                if (common.Contains(candidate))
                {
                    return true;
                }
                int start = 0;
                int end = candidate.Length;
                while (start < candidate.Length && !char.IsLetter(candidate[start]))
                {
                    start++;
                }
                while (end > start && !char.IsLetter(candidate[end - 1]))
                {
                    end--;
                }
                if (start + (candidate.Length - end) <= 6 && end > start && common.Contains(candidate.Substring(start, end - start)))
                {
                    return true;
                }
            }
            return false;
        }

        private static HashSet<string> Common()
        {
            if (_common == null)
            {
                _common = new HashSet<string>(ReadLines("PlugPass.common-passwords.txt"), StringComparer.Ordinal);
            }
            return _common;
        }

        private static string[] Words()
        {
            if (_words == null)
            {
                _words = ReadLines("PlugPass.eff-short-words.txt").ToArray();
            }
            return _words;
        }

        // The embedded list's non-empty lines, lower case. A build without it is a broken build.
        private static List<string> ReadLines(string resource)
        {
            Stream s = typeof(Passphrase).Assembly.GetManifestResourceStream(resource);
            if (s == null)
            {
                throw new InvalidOperationException("PlugPass was built without " + resource + ".");
            }
            List<string> lines = new List<string>();
            using (StreamReader r = new StreamReader(s, new UTF8Encoding(false)))
            {
                string line;
                while ((line = r.ReadLine()) != null)
                {
                    line = line.Trim();
                    if (line.Length > 0)
                    {
                        lines.Add(line.ToLowerInvariant());
                    }
                }
            }
            return lines;
        }
    }
}
