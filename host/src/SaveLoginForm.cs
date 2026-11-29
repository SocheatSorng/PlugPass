using System;
using System.Text;
using System.Drawing;
using System.Windows.Forms;

namespace PlugPass
{
    // What the save window asks (phase 8, save after login).
    internal sealed class SaveQuestion
    {
        internal string Site;      // "github.com"
        internal string Inside;    // the address bar's site when the login was in a frame; null otherwise
        internal string Username;  // null or empty: the page had none, and the person may type one
        internal string ShownUsername; // Username as shown (Displayed()): no control characters, 64 at most
        internal bool IsUpdate;    // a login with this username is saved with another password
    }

    internal sealed class SaveAnswer
    {
        internal bool Save;        // false: "Not now"
        internal string Username;  // the username to save (typed when the page had none)
        internal bool TimedOut;    // nobody answered: counts as Not now, but isn't remembered as one
    }

    // "Save this login for github.com?" / "Update the saved password for <username> on github.com?",
    // in the helper's own topmost window, so a page can't click it. "Not now" is the default button:
    // an Enter meant for the page never saves. The password is never shown.
    internal sealed class SaveLoginForm : Form
    {
        internal const int TimeoutMs = 90 * 1000; // an unanswered window would block the helper
        internal const int ArmMs = 700; // Save stays disabled this long, so a click meant for the page can't land on it
        internal const int MaxShown = 64;
        private bool _armed;
        private bool _timedOut;
        private const int Width_ = 420; // the text column, as in PinForm and PassphraseForm
        private readonly TextBox _username; // only when the page had no username
        private readonly Button _save;
        private bool _accepted;
        private readonly string _pageUsername;

        internal SaveLoginForm(SaveQuestion q)
        {
            _pageUsername = q.Username;
            Text = "PlugPass";
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = true;
            StartPosition = FormStartPosition.CenterScreen;
            TopMost = true;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(16);

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.AutoSize = true;
            layout.ColumnCount = 1;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;

            Label title = Note(TitleFor(q), Width_, 12);
            title.Font = new Font("Segoe UI Semibold", 11f);
            layout.Controls.Add(title);

            if (!string.IsNullOrEmpty(q.Inside))
            {
                layout.Controls.Add(Note("This login form is inside " + q.Inside + ".", Width_, 8));
            }

            // "Username:" and its value (or the box to type one) side by side, so a long email wraps
            // in its own column instead of under the label.
            TableLayoutPanel user = new TableLayoutPanel();
            user.AutoSize = true;
            user.ColumnCount = 2;
            user.RowCount = 1;
            user.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            user.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            user.Margin = new Padding(0, 0, 0, 8);
            Label userLabel = new Label();
            userLabel.AutoSize = true;
            userLabel.UseMnemonic = false;
            userLabel.Text = "Username:";
            userLabel.Font = Font; // measured below, before it has a parent to inherit the font from
            userLabel.Margin = new Padding(0, 0, 4, 0); // + the label's own text padding: about 8 px
            int valueWidth = Width_ - userLabel.GetPreferredSize(Size.Empty).Width - 4;
            user.Controls.Add(userLabel, 0, 0);

            bool hasUsername = !string.IsNullOrEmpty(q.Username);
            if (hasUsername)
            {
                userLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left;
                user.Controls.Add(Note(q.ShownUsername ?? Displayed(q.Username), valueWidth, 0), 1, 0);
            }
            else
            {
                userLabel.Anchor = AnchorStyles.Left; // centred on the text box
                _username = new TextBox();
                _username.Width = valueWidth;
                _username.MaxLength = 1024;
                _username.Margin = Padding.Empty;
                _username.TextChanged += delegate { _save.Enabled = CanSave(); };
                user.Controls.Add(_username, 1, 0);
            }
            layout.Controls.Add(user);

            Label hint = Note(q.IsUpdate
                ? "The new password replaces the saved one on your PlugPass drive."
                : "PlugPass keeps it on your drive, encrypted. The password isn't shown here.", Width_, 0);
            if (!SystemInformation.HighContrast)
            {
                // Muted, but darker than GrayText so it doesn't read as disabled (about 5.5:1 here).
                hint.ForeColor = Color.FromArgb(96, 96, 96);
            }
            hint.Margin = new Padding(0, 4, 0, 0);
            layout.Controls.Add(hint);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 16, 0, 0);
            Button notNow = new Button();
            notNow.Text = "Not now";
            notNow.AutoSize = true;
            notNow.MinimumSize = new Size(88, 28);
            notNow.Margin = new Padding(8, 0, 0, 0);
            notNow.Click += delegate { Close(); };
            _save = new Button();
            _save.Text = q.IsUpdate ? "Update" : "Save";
            _save.AutoSize = true;
            _save.MinimumSize = new Size(88, 28);
            _save.Margin = new Padding(8, 0, 0, 0);
            _save.Enabled = false; // enabled ArmMs after the window shows (CanSave)
            _save.Click += delegate { _accepted = true; Close(); };
            PinForm.SameWidth(_save, notNow);
            buttons.Controls.Add(notNow);
            buttons.Controls.Add(_save);
            layout.Controls.Add(buttons);
            Controls.Add(layout);

            // Not now is the default: Enter and Esc both decline. Save needs a click (or Tab + Space).
            AcceptButton = notNow;
            CancelButton = notNow;
            Timer arm = new Timer();
            arm.Interval = ArmMs;
            arm.Tick += delegate { arm.Stop(); _armed = true; _save.Enabled = CanSave(); };
            Timer timeout = new Timer();
            timeout.Interval = TimeoutMs;
            timeout.Tick += delegate { timeout.Stop(); _timedOut = true; Close(); };
            FormClosed += delegate { arm.Dispose(); timeout.Dispose(); };
            Shown += delegate
            {
                arm.Start();
                timeout.Start();
                Activate();
                if (_username != null)
                {
                    _username.Focus();
                }
                else
                {
                    notNow.Focus();
                }
            };
        }

        internal static string TitleFor(SaveQuestion q)
        {
            if (q.IsUpdate)
            {
                return "Update the saved password for " + (q.ShownUsername ?? Displayed(q.Username)) + " on " + q.Site + "?";
            }
            return "Save this login for " + q.Site + "?";
        }

        private static Label Note(string text, int width, int bottom)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.UseMnemonic = false; // an & in a page's username is shown as it is
            l.MaximumSize = new Size(width, 0);
            l.Text = text;
            l.Margin = new Padding(0, 0, 0, bottom);
            return l;
        }

        private bool CanSave()
        {
            return _armed && (_username == null ? !string.IsNullOrEmpty(_pageUsername) : _username.Text.Trim().Length > 0);
        }

        // A page-chosen text as it may be shown: control and text-direction characters become spaces
        // (no fake second line, no reversed text), and at most MaxShown characters.
        internal static string Displayed(string s)
        {
            if (s == null)
            {
                return null;
            }
            StringBuilder b = new StringBuilder(Math.Min(s.Length, MaxShown + 1));
            foreach (char c in s)
            {
                bool hide = char.IsControl(c) || (c >= '\u200B' && c <= '\u200F') || (c >= '\u202A' && c <= '\u202E')
                    || (c >= '\u2066' && c <= '\u2069') || c == '\uFEFF';
                b.Append(hide ? ' ' : c);
            }
            string t = b.ToString();
            return t.Length > MaxShown ? t.Substring(0, MaxShown) + "\u2026" : t;
        }

        internal SaveAnswer Answer
        {
            get
            {
                SaveAnswer a = new SaveAnswer();
                a.Save = _accepted;
                a.TimedOut = _timedOut;
                a.Username = _accepted ? (_username != null ? _username.Text.Trim() : _pageUsername) : null;
                return a;
            }
        }
    }
}
