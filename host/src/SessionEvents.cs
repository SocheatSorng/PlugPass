using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace PlugPass
{
    // Windows tells this hidden window about lock, sign-out and disconnect the moment they happen
    // (WTSRegisterSessionNotification -> WM_WTSSESSION_CHANGE), so the saved-logins session is forgotten
    // even when the lock lasts well under a second: with the PlugPass drive in, PlugPass's own Windows
    // sign-in unlocks the PC almost at once after Win+L, too fast for a periodic check to see.
    // The window lives on its own thread with its own message loop, never on the PIN window's thread.
    internal sealed class SessionEvents : NativeWindow
    {
        private const int WM_WTSSESSION_CHANGE = 0x02B1;
        private const int NOTIFY_FOR_THIS_SESSION = 0;
        private const int WTS_CONSOLE_DISCONNECT = 0x2;
        private const int WTS_REMOTE_DISCONNECT = 0x4;
        private const int WTS_SESSION_LOGOFF = 0x6;
        private const int WTS_SESSION_LOCK = 0x7;

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSRegisterSessionNotification(IntPtr hWnd, int flags);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool PostMessageW(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        private readonly Action _onLock;
        private volatile bool _registered;

        private SessionEvents(Action onLock)
        {
            _onLock = onLock;
        }

        // True once Windows has agreed to send this window the session notices. Without them a short
        // lock could go unseen, so the caller must not stay unlocked when this is false.
        internal bool Registered
        {
            get { return _registered; }
        }

        internal static SessionEvents Start(Action onLock)
        {
            SessionEvents w = new SessionEvents(onLock);
            ManualResetEvent ready = new ManualResetEvent(false);
            Thread t = new Thread(delegate()
            {
                try
                {
                    w.CreateHandle(new CreateParams()); // never shown
                    w._registered = WTSRegisterSessionNotification(w.Handle, NOTIFY_FOR_THIS_SESSION);
                }
                catch (Exception)
                {
                    w._registered = false;
                }
                ready.Set();
                if (w._registered)
                {
                    Application.Run(); // this thread's message loop; ends with the process
                }
            });
            t.IsBackground = true;
            t.Name = "PlugPass session events";
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
            ready.WaitOne(5000);
            return w;
        }

        internal static bool IsLockEvent(int code)
        {
            return code == WTS_SESSION_LOCK || code == WTS_SESSION_LOGOFF
                || code == WTS_CONSOLE_DISCONNECT || code == WTS_REMOTE_DISCONNECT;
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_WTSSESSION_CHANGE && IsLockEvent(m.WParam.ToInt32()))
            {
                _onLock();
            }
            base.WndProc(ref m);
        }

#if TESTHOOKS
        // Test build only: post a session notice to this window, as Windows does.
        internal void TestPost(int code)
        {
            PostMessageW(Handle, WM_WTSSESSION_CHANGE, new IntPtr(code), IntPtr.Zero);
        }
#endif
    }
}
