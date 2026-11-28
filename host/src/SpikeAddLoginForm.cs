using System;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Windows.Forms;

namespace PlugPass
{
    // PHASE 6 SPIKE ONLY: adds a test login to the spike store (SpikeLogins), so the password is typed
    // here and never on a command line. Phase 7 replaces it with the Saved logins window.
    internal sealed class SpikeAddLoginForm : Form
    {
        private readonly TextBox _site;
        private readonly TextBox _user;
        private readonly TextBox _password;
        private readonly Label _message;

        internal static int Run()
        {
            Application.EnableVisualStyles();
            using (SpikeAddLoginForm f = new SpikeAddLoginForm())
            {
                f.StartPosition = FormStartPosition.CenterScreen;
                Application.Run(f);
            }
            return 0;
        }

        // Null when the login can be saved, otherwise what's wrong with it.
        internal static string Check(string origin, string username, string password)
        {
            if (!LoginSession.IsFillOrigin(origin))
            {
                return "The site must be an https origin, like https://example.com (no path).";
            }
            if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password)
                || username.Length > SpikeLogins.MaxField || password.Length > SpikeLogins.MaxField)
            {
                return "Username and password can't be empty or longer than " + SpikeLogins.MaxField + " characters.";
            }
            return null;
        }

        private SpikeAddLoginForm()
        {
            Text = "PlugPass (test login)";
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(16);

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.AutoSize = true;
            layout.ColumnCount = 2;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;

            Label title = NewLabel("Add a test login (phase 6 test only, kept on this PC)");
            title.Font = new Font("Segoe UI Semibold", 11f);
            title.Margin = new Padding(0, 0, 0, 16);
            layout.Controls.Add(title);
            layout.SetColumnSpan(title, 2);

            layout.Controls.Add(NewLabel("Site:"));
            _site = NewBox(false);
            _site.Text = "https://";
            layout.Controls.Add(_site);
            layout.Controls.Add(NewLabel("Username:"));
            _user = NewBox(false);
            layout.Controls.Add(_user);
            layout.Controls.Add(NewLabel("Password:"));
            _password = NewBox(true);
            layout.Controls.Add(_password);

            _message = NewLabel("");
            _message.ForeColor = Color.FromArgb(196, 43, 28);
            layout.Controls.Add(_message);
            layout.SetColumnSpan(_message, 2);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 16, 0, 0);
            Button cancel = NewButton("Close");
            cancel.Click += delegate { Close(); };
            Button ok = NewButton("Save login");
            ok.Click += delegate { Save(); };
            PinForm.SameWidth(ok, cancel);
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(ok);
            layout.Controls.Add(buttons);
            layout.SetColumnSpan(buttons, 2);

            Controls.Add(layout);
            AcceptButton = ok;
            CancelButton = cancel;
            Shown += delegate
            {
                _site.Focus();
                _site.SelectionStart = _site.Text.Length;
            };
        }

        private void Save()
        {
            string origin = _site.Text.Trim().TrimEnd('/').ToLowerInvariant();
            _message.ForeColor = Color.FromArgb(196, 43, 28);
            string problem = Check(origin, _user.Text, _password.Text);
            if (problem != null)
            {
                _message.Text = problem;
                return;
            }
            string id;
            try
            {
                id = SpikeLogins.Add(origin, _user.Text, _password.Text);
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is UnauthorizedAccessException || ex is CryptographicException))
                {
                    throw;
                }
                _message.Text = "Couldn't save: " + ex.GetType().Name;
                return;
            }
            if (id == null)
            {
                _message.Text = "The saved test logins can't be read; nothing was changed.";
                return;
            }
            _password.Clear();
            _user.Clear();
            _message.ForeColor = Color.FromArgb(16, 124, 16);
            _message.Text = "Saved for " + origin + ". Add another, or close.";
            _user.Focus();
        }

        private static Label NewLabel(string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.MaximumSize = new Size(420, 0);
            l.Text = text;
            l.Margin = new Padding(0, 4, 8, 8);
            return l;
        }

        private static TextBox NewBox(bool secret)
        {
            TextBox t = new TextBox();
            t.UseSystemPasswordChar = secret;
            t.MaxLength = SpikeLogins.MaxField;
            t.Width = 260;
            t.Margin = new Padding(0, 0, 0, 8);
            return t;
        }

        private static Button NewButton(string text)
        {
            Button b = new Button();
            b.Text = text;
            b.AutoSize = true;
            b.MinimumSize = new Size(88, 28);
            b.Margin = new Padding(8, 0, 0, 0);
            return b;
        }
    }
}
