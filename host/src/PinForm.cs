using System;
using System.Drawing;
using System.Windows.Forms;

namespace PlugPass
{
    // "Touch your key" + PIN in one step: PlugPass never signs anything until the right PIN is typed
    // here. It names the site, so a sign-in started somewhere unexpected stands out. The PIN is typed
    // in this window, never in a web page.
    internal sealed class PinForm : Form
    {
        private readonly TextBox _pin;
        private readonly Label _error;
        private readonly Label _warn;
        private Decision _decision = Decision.Cancel;

        internal PinForm(PinQuestion q)
        {
            Text = "PlugPass";
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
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

            // No site: the Saved logins window in PlugPass setup asks.
            bool forWindow = q.RpId == null;
            Label title = NewLabel(forWindow ? "Open your saved logins?"
                : q.IsCreate ? "Add your PlugPass key to " + q.RpId + "?" : "Sign in to " + q.RpId + " with PlugPass?", 12);
            title.Font = new Font("Segoe UI Semibold", 11f);
            layout.Controls.Add(title);
            layout.Controls.Add(NewLabel(forWindow ? "Enter your PlugPass PIN:"
                : "Only continue if you started this yourself on " + q.RpId + ". Enter your PlugPass PIN:", 8));

            _pin = new TextBox();
            _pin.UseSystemPasswordChar = true;
            _pin.MaxLength = KeyFile.MaxPinLength;
            _pin.Width = 260;
            _pin.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            _pin.Margin = Padding.Empty;
            layout.Controls.Add(_pin);

            // One message under the PIN box. A wrong-PIN error already says how many tries are left, so
            // the orange "tries left" warning shows only when there is no such error.
            _error = NewLabel(q.Error ?? "", 0);
            _error.Margin = new Padding(0, 8, 0, 0);
            _error.ForeColor = Color.FromArgb(196, 43, 28);
            _error.Visible = !string.IsNullOrEmpty(q.Error);
            layout.Controls.Add(_error);

            if (q.TriesLeft <= 3)
            {
                _warn = NewLabel("After " + q.TriesLeft + " more wrong " + (q.TriesLeft == 1 ? "PIN" : "PINs")
                    + ", the key on this drive is erased.", 0);
                _warn.Margin = new Padding(0, 8, 0, 0);
                _warn.ForeColor = Color.FromArgb(157, 93, 0);
                _warn.Visible = !_error.Visible;
                layout.Controls.Add(_warn);
            }

            // After an upgrade: the browser still runs the old extension (a plain warning, not an error).
            if (!forWindow && NativeHost.ReloadNotice != null)
            {
                Label reload = NewLabel(NativeHost.ReloadNotice, 0);
                reload.Margin = new Padding(0, 8, 0, 0);
                reload.ForeColor = Color.FromArgb(157, 93, 0);
                layout.Controls.Add(reload);
            }

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 16, 0, 0);
            buttons.Padding = Padding.Empty;
            Button cancel = NewButton("Cancel", Decision.Cancel);
            Button other = NewButton("Use another key", Decision.Fallback);
            Button allow = NewButton(forWindow ? "Open" : q.IsCreate ? "Add" : "Sign in", Decision.Allow);
            other.Visible = !forWindow;
            SameWidth(allow, other, cancel);
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(other);
            buttons.Controls.Add(allow);
            layout.Controls.Add(buttons);

            Controls.Add(layout);
            AcceptButton = allow;
            CancelButton = cancel;
            Shown += delegate { Activate(); _pin.Focus(); };
        }

        internal Decision Decision
        {
            get { return _decision; }
        }

        internal string Pin
        {
            get { return _pin.Text; }
        }

        private static Label NewLabel(string text, int bottom)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.MaximumSize = new Size(420, 0);
            l.Text = text;
            l.Margin = new Padding(0, 0, 0, bottom);
            return l;
        }

        // Gives buttons in one row the width of the widest, so the row reads as one set.
        internal static void SameWidth(params Button[] row)
        {
            int width = 0;
            foreach (Button b in row)
            {
                width = Math.Max(width, Math.Max(b.MinimumSize.Width, b.GetPreferredSize(Size.Empty).Width));
            }
            foreach (Button b in row)
            {
                b.MinimumSize = new Size(width, b.MinimumSize.Height);
            }
        }

        private Button NewButton(string text, Decision d)
        {
            Button b = new Button();
            b.Text = text;
            b.AutoSize = true;
            b.MinimumSize = new Size(88, 28);
            b.Margin = new Padding(8, 0, 0, 0);
            b.Click += delegate
            {
                if (d == Decision.Allow && _pin.Text.Length < KeyFile.MinPinLength)
                {
                    // Too short to be the PIN: say so without spending one of the tries.
                    _error.Text = "Your PIN has at least " + KeyFile.MinPinLength + " characters.";
                    _error.Visible = true;
                    if (_warn != null)
                    {
                        // The wrong-PIN error was replaced: keep the tries-left warning in view.
                        _warn.Visible = true;
                    }
                    _pin.Focus();
                    return;
                }
                _decision = d;
                Close();
            };
            return b;
        }
    }

    // Shown when one site has several accounts' passkeys on the drive.
    internal sealed class AccountForm : Form
    {
        private readonly ListBox _list;
        private int _choice = -1;

        internal AccountForm(string rpId, string[] accounts)
        {
            Text = "PlugPass";
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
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
            title.MaximumSize = new Size(360, 0);
            title.Font = new Font("Segoe UI Semibold", 11f);
            title.Text = "Which account for " + rpId + "?";
            title.Margin = new Padding(0, 0, 0, 12);
            layout.Controls.Add(title);

            _list = new ListBox();
            _list.IntegralHeight = false;
            _list.HorizontalScrollbar = true;
            _list.Width = 360;
            _list.Height = 120;
            _list.Items.AddRange(accounts);
            _list.SelectedIndex = 0;
            _list.Margin = Padding.Empty;
            _list.DoubleClick += delegate { _choice = _list.SelectedIndex; Close(); };
            layout.Controls.Add(_list);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 16, 0, 0);
            Button cancel = new Button();
            cancel.Text = "Cancel";
            cancel.AutoSize = true;
            cancel.MinimumSize = new Size(88, 28);
            cancel.Margin = new Padding(8, 0, 0, 0);
            cancel.Click += delegate { Close(); };
            Button ok = new Button();
            ok.Text = "Continue";
            ok.AutoSize = true;
            ok.MinimumSize = new Size(88, 28);
            ok.Margin = new Padding(8, 0, 0, 0);
            ok.Click += delegate { _choice = _list.SelectedIndex; Close(); };
            PinForm.SameWidth(ok, cancel);
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(ok);
            layout.Controls.Add(buttons);
            Controls.Add(layout);
            AcceptButton = ok;
            CancelButton = cancel;
            Shown += delegate { Activate(); _list.Focus(); };
        }

        internal int Choice
        {
            get { return _choice; }
        }
    }

    internal sealed class DialogPrompt : IPinPrompt
    {
        internal DialogPrompt()
        {
            Application.EnableVisualStyles();
        }

        private Form _open; // the window showing right now, if any

        public PinAnswer AskPin(PinQuestion q)
        {
            using (PinForm f = new PinForm(q))
            {
                Show(f);
                PinAnswer a = new PinAnswer();
                a.Decision = f.Decision;
                a.Pin = f.Decision == Decision.Allow ? f.Pin : null;
                return a;
            }
        }

        public int ChooseAccount(string rpId, string[] accounts)
        {
            using (AccountForm f = new AccountForm(rpId, accounts))
            {
                f.ShowDialog();
                return f.Choice;
            }
        }

        public void Tell(string message)
        {
            MessageBox.Show(message, "PlugPass", MessageBoxButtons.OK, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button1, MessageBoxOptions.DefaultDesktopOnly);
        }

        public PassphraseAnswer AskPassphrase(PassphraseQuestion q)
        {
            using (PassphraseForm f = new PassphraseForm(q))
            {
                Show(f);
                PassphraseAnswer a = new PassphraseAnswer();
                a.Decision = f.Accepted ? Decision.Allow : Decision.Cancel;
                a.Passphrase = f.Accepted ? f.Typed : null;
                return a;
            }
        }

        public SaveAnswer AskSave(SaveQuestion q)
        {
            using (SaveLoginForm f = new SaveLoginForm(q))
            {
                Show(f);
                return f.Answer;
            }
        }

        public bool Confirm(string message)
        {
            return MessageBox.Show(message, "PlugPass", MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2, MessageBoxOptions.DefaultDesktopOnly) == DialogResult.Yes;
        }

        private void Show(Form f)
        {
            _open = f;
            try
            {
                f.ShowDialog();
            }
            finally
            {
                _open = null;
            }
        }

        public void CloseOpenWindow()
        {
            Form f = _open;
            if (f == null)
            {
                return;
            }
            try
            {
                if (f.IsHandleCreated)
                {
                    f.BeginInvoke((MethodInvoker)delegate { f.Close(); });
                }
            }
            catch (InvalidOperationException)
            {
                // it just closed
            }
        }
    }

#if TESTHOOKS
    // Test build only: answers without windows and logs every question to stderr for the tests.
    // PLUGPASS_TEST_PIN holds the PINs to type, in order, separated by '|'; --test-account N picks an account.
    internal sealed class ScriptedPrompt : IPinPrompt
    {
        private readonly Decision _answer;
        private readonly string[] _pins;
        private readonly int _account;
        private int _next;

        internal ScriptedPrompt(Decision answer, string[] args)
        {
            _answer = answer;
            string pins = Environment.GetEnvironmentVariable("PLUGPASS_TEST_PIN");
            _pins = string.IsNullOrEmpty(pins) ? new string[0] : pins.Split('|');
            string account = Drives.Option(args, "--test-account");
            _account = account == null ? 0 : int.Parse(account);
        }

        public PinAnswer AskPin(PinQuestion q)
        {
            Console.Error.WriteLine("pin:" + (q.IsCreate ? "create" : "get") + ":" + q.RpId + ":" + q.TriesLeft
                + (q.Error == null ? "" : ":" + q.Error));
            if (q.RpId != null && NativeHost.ReloadNotice != null)
            {
                Console.Error.WriteLine("notice:" + NativeHost.ReloadNotice);
            }
            // PLUGPASS_TEST_PIN_DELAY_MS: the "person" takes this long to type (things can happen meanwhile).
            string delay = Environment.GetEnvironmentVariable("PLUGPASS_TEST_PIN_DELAY_MS");
            if (!string.IsNullOrEmpty(delay))
            {
                System.Threading.Thread.Sleep(int.Parse(delay));
            }
            PinAnswer a = new PinAnswer();
            a.Decision = _next < _pins.Length ? _answer : Decision.Cancel;
            a.Pin = _next < _pins.Length ? _pins[_next++] : null;
            return a;
        }

        public int ChooseAccount(string rpId, string[] accounts)
        {
            Console.Error.WriteLine("choose:" + rpId + ":" + string.Join(",", accounts));
            return _account;
        }

        public void Tell(string message)
        {
            Console.Error.WriteLine("tell:" + message);
        }

        // PLUGPASS_TEST_PASSPHRASE holds the passphrases to type, in order, separated by '|'.
        public PassphraseAnswer AskPassphrase(PassphraseQuestion q)
        {
            Console.Error.WriteLine("passphrase:" + q.Host + ":wait=" + q.WaitSeconds + (q.Error == null ? "" : ":" + q.Error));
            if (_passphrases == null)
            {
                string all = Environment.GetEnvironmentVariable("PLUGPASS_TEST_PASSPHRASE");
                _passphrases = string.IsNullOrEmpty(all) ? new string[0] : all.Split('|');
            }
            PassphraseAnswer a = new PassphraseAnswer();
            a.Decision = _nextPassphrase < _passphrases.Length ? Decision.Allow : Decision.Cancel;
            a.Passphrase = _nextPassphrase < _passphrases.Length ? _passphrases[_nextPassphrase++] : null;
            return a;
        }

        public void CloseOpenWindow()
        {
        }

        // PLUGPASS_TEST_CONFIRM=no answers no; anything else yes.
        public bool Confirm(string message)
        {
            Console.Error.WriteLine("confirm:" + message);
            return Environment.GetEnvironmentVariable("PLUGPASS_TEST_CONFIRM") != "no";
        }

        // PLUGPASS_TEST_SAVE holds the answers to the save window, in order, separated by '|': "save"
        // clicks Save (or Update), "timeout" lets the window time out, anything else Not now; none left:
        // Not now.
        // PLUGPASS_TEST_SAVE_USERNAME is what the person types when the page had no username.
        public SaveAnswer AskSave(SaveQuestion q)
        {
            Console.Error.WriteLine("save:" + (q.IsUpdate ? "update" : "new") + ":" + q.Site + ":"
                + (q.Inside ?? "") + ":" + (q.ShownUsername ?? ""));
            if (_saves == null)
            {
                string all = Environment.GetEnvironmentVariable("PLUGPASS_TEST_SAVE");
                _saves = string.IsNullOrEmpty(all) ? new string[0] : all.Split('|');
            }
            SaveAnswer a = new SaveAnswer();
            a.Save = _nextSave < _saves.Length && _saves[_nextSave] == "save";
            a.TimedOut = _nextSave < _saves.Length && _saves[_nextSave] == "timeout";
            _nextSave++;
            string typed = Environment.GetEnvironmentVariable("PLUGPASS_TEST_SAVE_USERNAME");
            a.Username = !a.Save ? null : (string.IsNullOrEmpty(q.Username) ? typed : q.Username);
            return a;
        }

        private string[] _saves;
        private int _nextSave;
        private string[] _passphrases;
        private int _nextPassphrase;
    }
#endif
}
