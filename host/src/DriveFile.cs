using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace PlugPass
{
    // Writing files in the PlugPass folder on a drive that can be pulled out at any moment, and that
    // may hold planted links.
    internal static class DriveFile
    {
        internal static bool IsLink(FileAttributes a)
        {
            return (a & FileAttributes.ReparsePoint) != 0;
        }

        // Writes to a temp file next to path, flushes it to the drive, then swaps it in, so a drive
        // pulled out mid-write keeps the previous complete file. "what" names the file in errors.
        internal static void Replace(string path, byte[] all, string what)
        {
            string temp = path + ".tmp";
            WriteNew(temp, all);
            try
            {
                Move(temp, path, what);
            }
            catch (IOException)
            {
                DeleteQuietly(temp);
                throw;
            }
        }

        // Writes a brand-new file at path, flushed to the drive. Whatever was at path (a leftover, or
        // a planted link) is deleted first, which removes a link and not its target, so nothing is
        // ever written through a link.
        internal static void WriteNew(string path, byte[] all)
        {
            if (IsLink(File.GetAttributes(Path.GetDirectoryName(path))))
            {
                throw new IOException("The PlugPass folder on this drive is a link; refusing to write.");
            }
            if (Directory.Exists(path))
            {
                Directory.Delete(path, false); // a junction goes; a real non-empty folder throws: refuse
            }
            else if (File.Exists(path))
            {
                File.Delete(path);
            }
            bool created = false, written = false;
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    created = true;
                    fs.Write(all, 0, all.Length);
                    fs.Flush(true);
                }
                written = true;
            }
            finally
            {
                if (created && !written)
                {
                    DeleteQuietly(path); // e.g. the drive is full: leave no half-written keys behind
                }
            }
        }

        // The file's bytes, read up to one more than maxLength so that a longer file shows. Null when
        // there is no such file, empty for a link. Any other problem throws: "can't read" must never
        // look like "not there", or the caller would write over it.
        internal static byte[] ReadSmall(string path, int maxLength)
        {
            byte[] d = new byte[maxLength + 1];
            int length = 0;
            try
            {
                if (IsLink(File.GetAttributes(path)))
                {
                    return new byte[0];
                }
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    int n;
                    while (length < d.Length && (n = fs.Read(d, length, d.Length - length)) > 0)
                    {
                        length += n;
                    }
                }
                byte[] all = new byte[length];
                Buffer.BlockCopy(d, 0, all, 0, length);
                return all;
            }
            catch (FileNotFoundException)
            {
                return null;
            }
            catch (DirectoryNotFoundException)
            {
                return null;
            }
            finally
            {
                Array.Clear(d, 0, d.Length);
            }
        }

        // Renames from over to (replacing it), written through to the drive.
        internal static void Move(string from, string to, string what)
        {
            if (!MoveFileEx(from, to, MoveFileReplaceExisting | MoveFileWriteThrough))
            {
                throw new IOException("Couldn't save " + what + ".", new Win32Exception(Marshal.GetLastWin32Error()));
            }
        }

        internal static void DeleteQuietly(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        private const int MoveFileReplaceExisting = 0x1;
        private const int MoveFileWriteThrough = 0x8;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool MoveFileEx(string existing, string replacement, int flags);
    }
}
