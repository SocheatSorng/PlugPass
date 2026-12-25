using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace PlugPass
{
    // One PC's Windows sign-in key on the drive.
    internal sealed class WindowsKeyEntry
    {
        internal byte[] Id; // enrolment ID (16): names the PC's half in its registry
        internal byte[] K; // 32
        internal byte[] NameField; // 32, as stored: length in UTF-16 units (2, LE) | UTF-16LE, padded with 0

        // The PC's name, a label only. Empty when the stored length makes no sense.
        internal string Name
        {
            get
            {
                int length = BitConverter.ToUInt16(NameField, 0);
                return length > WindowsKeyList.MaxName ? "" : Encoding.Unicode.GetString(NameField, 2, length * 2);
            }
        }

        internal static WindowsKeyEntry Create(byte[] id, byte[] k, string name)
        {
            if (name.Length > WindowsKeyList.MaxName)
            {
                name = name.Substring(0, WindowsKeyList.MaxName);
            }
            byte[] field = new byte[32];
            field[0] = (byte)name.Length;
            Encoding.Unicode.GetBytes(name, 0, name.Length, field, 2);
            return new WindowsKeyEntry { Id = id, K = k, NameField = field };
        }
    }

    // One line of the PC list in the Windows sign-in window.
    internal sealed class WindowsPc
    {
        internal string Id; // enrolment ID (hex)
        internal string Name; // safe to show
        internal bool ThisPc;
    }

    // <drive>\PlugPass\windows.keys: the Windows sign-in keys of every PC this drive signs in to
    // (docs/spec-several-pcs.md):
    //   "PPWINKYS" (8) | version = 1 (1) | number of entries, 0-8 (1) | reserved = 0 (6)
    //   | per PC: enrolment ID (16) | K (32) | name length in UTF-16 units (2, LE) | name (30, UTF-16LE)
    // Exactly 16 + 80 * entries bytes. The C++ tile (credprov/) reads this format too: keep them in step.
    // It is a separate file from windows.key because PlugPass 1.1.1 and older overwrite that one.
    internal sealed class WindowsKeyList
    {
        internal enum FileState
        {
            Missing,
            Ok,
            Damaged,
            Newer // made by a newer PlugPass: never overwrite it
        }

        internal const string FileName = "windows.keys";
        internal const int MaxEntries = 8;
        internal const int MaxName = 15; // a Windows computer name
        private const byte FormatVersion = 1;
        private const int HeaderLength = 16;
        private const int EntryLength = 80;
        private const int MaxLength = HeaderLength + EntryLength * MaxEntries;
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("PPWINKYS");

        internal FileState State = FileState.Missing;
        internal readonly List<WindowsKeyEntry> Entries = new List<WindowsKeyEntry>();

        internal static string PathOn(string root)
        {
            return Path.Combine(Path.Combine(root, KeyFile.FolderName), FileName);
        }

        internal static WindowsKeyList Load(string root)
        {
            WindowsKeyList list = new WindowsKeyList();
            string path = PathOn(root);
            if (!File.Exists(path))
            {
                return list;
            }
            list.State = FileState.Damaged;
            if (DriveFile.IsLink(File.GetAttributes(path)))
            {
                return list;
            }
            byte[] d = new byte[MaxLength + 1]; // one more than allowed, so a longer file shows
            int length = 0;
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    int n;
                    while (length < d.Length && (n = fs.Read(d, length, d.Length - length)) > 0)
                    {
                        length += n;
                    }
                }
                list.Parse(d, length);
            }
            finally
            {
                Array.Clear(d, 0, d.Length);
            }
            return list;
        }

        private void Parse(byte[] d, int length)
        {
            if (length < HeaderLength)
            {
                return;
            }
            for (int i = 0; i < Magic.Length; i++)
            {
                if (d[i] != Magic[i])
                {
                    return;
                }
            }
            if (d[8] > FormatVersion)
            {
                State = FileState.Newer;
                return;
            }
            int count = d[9];
            if (d[8] != FormatVersion || count > MaxEntries || length != HeaderLength + EntryLength * count)
            {
                return;
            }
            for (int i = 0; i < count; i++)
            {
                int at = HeaderLength + EntryLength * i;
                Entries.Add(new WindowsKeyEntry
                {
                    Id = WindowsKey.Slice(d, at, 16),
                    K = WindowsKey.Slice(d, at + 16, 32),
                    NameField = WindowsKey.Slice(d, at + 48, 32)
                });
            }
            State = FileState.Ok;
        }

        // Atomic: a drive pulled out mid-write keeps the previous list.
        internal void Save(string root)
        {
            if (Entries.Count > MaxEntries)
            {
                throw new InvalidOperationException("Too many PCs in the list.");
            }
            byte[] d = new byte[HeaderLength + EntryLength * Entries.Count];
            Buffer.BlockCopy(Magic, 0, d, 0, Magic.Length);
            d[8] = FormatVersion;
            d[9] = (byte)Entries.Count;
            for (int i = 0; i < Entries.Count; i++)
            {
                int at = HeaderLength + EntryLength * i;
                Buffer.BlockCopy(Entries[i].Id, 0, d, at, 16);
                Buffer.BlockCopy(Entries[i].K, 0, d, at + 16, 32);
                Buffer.BlockCopy(Entries[i].NameField, 0, d, at + 48, 32);
            }
            try
            {
                DriveFile.Replace(PathOn(root), d, FileName);
            }
            finally
            {
                Array.Clear(d, 0, d.Length);
            }
        }

        // Wipes the keys from memory; the list is unusable afterwards.
        internal void Clear()
        {
            foreach (WindowsKeyEntry e in Entries)
            {
                Array.Clear(e.K, 0, e.K.Length);
            }
            Entries.Clear();
        }
    }
}
