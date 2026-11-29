using System;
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
        internal bool IsUpdate;    // a login with this username is saved with another password
    }

    internal sealed class SaveAnswer
    {
        internal bool Save;        // false: "Not now"
        internal string Username;  // the username to save (typed when the page had none)
    }

    // "Save this login for github.com?" / "Update the saved password for <username> on github.com?",
    // in the helper's own topmost window, so a page can't click it. "Not now" is the default button:
    // an Enter meant for the page never saves. The password is never shown.
    internal sealed class SaveLoginForm : Form
    {
        private const int Width_ = 380;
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

            Label title = new Label();
            title.AutoSize = true;
            title.MaximumSize = new Size(Width_, 0);
            title.Font = new Font("Segoe UI Semibold", 11f);
            title.Text = TitleFor(q);
            title.Margin = new Padding(0, 0, 0, 8);
            layout.Controls.Add(title);

            if (!string.IsNullOrEmpty(q.Inside))
            {
                layout.Controls.Add(Note("This login form is inside " + q.Inside + "."));
            }

            bool hasUsername = !string.IsNullOrEmpty(q.Username);
            if (hasUsername)
            {
                layout.Controls.Add(Note("Username: " + q.Username));
            }
            else
            {
                Label label = new Label();
                label.AutoSize = true;
                label.Text = "Username for this login:";
                label.Margin = new Padding(0, 4, 0, 4);
                layout.Controls.Add(label);
                _username = new TextBox();
                _username.Width = Width_;
                _username.MaxLength = 1024;
                _username.Margin = new Padding(0, 0, 0, 4);
                _username.TextChanged += delegate { _save.Enabled = _username.Text.Trim().Length > 0; };
                layout.Controls.Add(_username);
            }
            layout.Controls.Add(Note(q.IsUpdate
                ? "The new password replaces the saved one on your PlugPass drive."
                : "PlugPass keeps it on your drive, encrypted. The password isn't shown here."));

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
            _save.Enabled = hasUsername;
            _save.Click += delegate { _accepted = true; Close(); };
            PinForm.SameWidth(_save, notNow);
            buttons.Controls.Add(notNow);
            buttons.Controls.Add(_save);
            layout.Controls.Add(buttons);
            Controls.Add(layout);

            // Not now is the default: Enter and Esc both decline. Save needs a click (or Tab + Space).
            AcceptButton = notNow;
            CancelButton = notNow;
            Shown += delegate
            {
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
                return "Update the saved password for " + q.Username + " on " + q.Site + "?";
            }
            return "Save this login for " + q.Site + "?";
        }

        private static Label Note(string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.MaximumSize = new Size(Width_, 0);
            l.Text = text;
            l.Margin = new Padding(0, 0, 0, 4);
            return l;
        }

        internal SaveAnswer Answer
        {
            get
            {
                SaveAnswer a = new SaveAnswer();
                a.Save = _accepted;
                a.Username = _accepted ? (_username != null ? _username.Text.Trim() : _pageUsername) : null;
                return a;
            }
        }
    }
}
