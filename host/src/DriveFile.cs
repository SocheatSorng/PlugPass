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
            if (IsLink(File.GetAttributes(Path.GetDirectoryName(path))))
            {
                throw new IOException("The PlugPass folder on this drive is a link; refusing to write.");
            }
            // A leftover temp file may be a planted link: delete it (that removes the link, not its
            // target), then create a brand-new file so nothing is ever written through a link.
            if (Directory.Exists(temp))
            {
                Directory.Delete(temp, false); // a junction goes; a real non-empty folder throws: refuse
            }
            else if (File.Exists(temp))
            {
                File.Delete(temp);
            }
            using (FileStream fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                fs.Write(all, 0, all.Length);
                fs.Flush(true);
            }
            if (!MoveFileEx(temp, path, MoveFileReplaceExisting | MoveFileWriteThrough))
            {
                int err = Marshal.GetLastWin32Error();
                try
                {
                    File.Delete(temp);
                }
                catch (IOException)
                {
                }
                throw new IOException("Couldn't save " + what + ".", new Win32Exception(err));
            }
        }

        private const int MoveFileReplaceExisting = 0x1;
        private const int MoveFileWriteThrough = 0x8;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool MoveFileEx(string existing, string replacement, int flags);
    }
}
