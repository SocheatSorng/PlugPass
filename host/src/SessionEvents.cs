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
    // Messages to it can only ever lock (forget the unlock), never unlock.
    internal sealed class SessionEvents : NativeWindow
    {
        private const int WM_DESTROY = 0x0002;
        private const int WM_CLOSE = 0x0010;
        private const int WM_WTSSESSION_CHANGE = 0x02B1;
        private const int NOTIFY_FOR_THIS_SESSION = 0;
        private const int WTS_CONSOLE_DISCONNECT = 0x2;
        private const int WTS_REMOTE_DISCONNECT = 0x4;
        private const int WTS_SESSION_LOGOFF = 0x6;
        private const int WTS_SESSION_LOCK = 0x7;
        private const int RegisterTries = 30; // about 30 s, if Windows' session service isn't ready yet

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSRegisterSessionNotification(IntPtr hWnd, int flags);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSUnRegisterSessionNotification(IntPtr hWnd);

        private readonly Action _onLock;
        private volatile bool _registered;

        private SessionEvents(Action onLock)
        {
            _onLock = onLock;
        }

        // True while Windows sends this window the session notices. Without them a short lock could go
        // unseen, so the caller must not stay unlocked (or unlock) while this is false.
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
                    Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException, false);
                    w.CreateHandle(new CreateParams()); // never shown
                    for (int i = 0; i < RegisterTries && !w._registered; i++)
                    {
                        if (i > 0)
                        {
                            Thread.Sleep(1000);
                        }
                        w._registered = Register(w.Handle);
                        ready.Set(); // the first answer is enough to start; a later success still counts
                    }
                }
                catch (Exception)
                {
                    w._registered = false;
                }
                ready.Set();
                if (w._registered)
                {
                    try
                    {
                        Application.Run(); // this thread's message loop; ends with the process
                    }
                    catch (Exception)
                    {
                        // the loop died: no more notices, so stop counting as registered
                    }
                    w._registered = false;
                    SafeLock(w);
                }
            });
            t.IsBackground = true;
            t.Name = "PlugPass session events";
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
            ready.WaitOne(5000);
            return w;
        }

        private static bool Register(IntPtr handle)
        {
#if TESTHOOKS
            if (TestRefuseRegistration)
            {
                return false;
            }
#endif
            return WTSRegisterSessionNotification(handle, NOTIFY_FOR_THIS_SESSION);
        }

        internal static bool IsLockEvent(int code)
        {
            return code == WTS_SESSION_LOCK || code == WTS_SESSION_LOGOFF
                || code == WTS_CONSOLE_DISCONNECT || code == WTS_REMOTE_DISCONNECT;
        }

        private static void SafeLock(SessionEvents w)
        {
            try
            {
                w._onLock();
            }
            catch (Exception)
            {
                w._registered = false; // can't lock reliably: never stay unlocked
            }
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_CLOSE)
            {
                return; // only this process ends this window: another program can't close it
            }
            if (m.Msg == WM_WTSSESSION_CHANGE && IsLockEvent(m.WParam.ToInt32()))
            {
                SafeLock(this);
            }
            if (m.Msg == WM_DESTROY)
            {
                // Destroyed anyway (for example by Windows at sign-out): no more notices.
                _registered = false;
                SafeLock(this);
                WTSUnRegisterSessionNotification(Handle);
            }
            base.WndProc(ref m);
        }

#if TESTHOOKS
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool PostMessageW(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        // Test build only: refuse registration, as if Windows' session service never answered.
        internal static bool TestRefuseRegistration;

        // Test build only: post a session notice to this window, as Windows does; "close" posts WM_CLOSE.
        internal void TestPost(string what)
        {
            if (what == "close")
            {
                PostMessageW(Handle, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                return;
            }
            PostMessageW(Handle, WM_WTSSESSION_CHANGE, new IntPtr(int.Parse(what)), IntPtr.Zero);
        }
#endif
    }
}
