using System;
using System.Drawing;
using System.Windows.Forms;

namespace PlugPass
{
    // "Save logins on this drive": makes the vault. The PIN (this PC opens the drive's key) links it to
    // the key; the passphrase opens it anywhere. On success the passphrase is shown once to write
    // down (PassphraseShownForm).
    internal sealed class CreateVaultForm : Form
    {
        private readonly string _root;
        private readonly TextBox _pin;
        private readonly TextBox _passphrase;
        private readonly TextBox _again;
        private readonly CheckBox _show;
        private readonly Label _message;

        internal CreateVaultForm(string root)
        {
            _root = root;
            Text = "PlugPass: saved logins";
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(16);

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.AutoSize = true;
            layout.ColumnCount = 3;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;

            Label title = NewLabel("Save logins on this drive");
            title.Font = new Font("Segoe UI Semibold", 11f);
            title.Margin = new Padding(0, 0, 0, 8);
            AddSpanning(layout, title);
            AddSpanning(layout, NewLabel("Your saved logins are kept encrypted on the drive. On this PC your PIN opens them; "
                + "on another PC, or if the drive's key is ever erased, the vault passphrase does."));

            layout.Controls.Add(NewLabel("PIN:"));
            _pin = NewSecretBox(KeyFile.MaxPinLength);
            layout.Controls.Add(_pin);
            layout.SetColumnSpan(_pin, 2);

            layout.Controls.Add(NewLabel("Passphrase:"));
            _passphrase = NewSecretBox(Passphrase.MaxLength);
            layout.Controls.Add(_passphrase);
            Button suggest = new Button();
            suggest.Text = "Suggest";
            suggest.AutoSize = true;
            suggest.MinimumSize = new Size(88, 0);
            suggest.Margin = new Padding(8, 0, 0, 8);
            suggest.Click += delegate { Suggest(); };
            layout.Controls.Add(suggest);

            layout.Controls.Add(NewLabel("Passphrase again:"));
            _again = NewSecretBox(Passphrase.MaxLength);
            layout.Controls.Add(_again);
            layout.SetColumnSpan(_again, 2);

            layout.Controls.Add(new Label { AutoSize = true });
            _show = new CheckBox();
            _show.Text = "Show passphrase";
            _show.AutoSize = true;
            _show.Margin = new Padding(0, 0, 0, 8);
            _show.CheckedChanged += delegate
            {
                _passphrase.UseSystemPasswordChar = !_show.Checked;
                _again.UseSystemPasswordChar = !_show.Checked;
            };
            layout.Controls.Add(_show);
            layout.SetColumnSpan(_show, 2);

            Label hint = NewLabel("At least " + Passphrase.MinLength + " characters; common passwords are refused. "
                + "Four random words (Suggest) are easy to write down and hard to guess. "
                + "PlugPass can't recover a forgotten passphrase.");
            hint.ForeColor = SystemColors.GrayText;
            AddSpanning(layout, hint);

            _message = NewLabel("");
            _message.ForeColor = Color.FromArgb(196, 43, 28);
            _message.Margin = new Padding(0, 8, 0, 0);
            AddSpanning(layout, _message);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 16, 0, 0);
            Button cancel = NewButton("Cancel");
            cancel.Click += delegate { Close(); };
            Button create = NewButton("Create");
            create.Click += delegate { Create(); };
            PinForm.SameWidth(create, cancel);
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(create);
            AddSpanning(layout, buttons);

            Controls.Add(layout);
            AcceptButton = create;
            CancelButton = cancel;
            Shown += delegate { _pin.Focus(); };
        }

        // The new, unlocked vault after a successful Create (DialogResult.OK).
        internal Vault Vault { get; private set; }

        private void Suggest()
        {
            string s = Passphrase.Suggest();
            _passphrase.Text = s;
            _again.Text = s;
            _show.Checked = true;
        }

        private void Create()
        {
            Vault vault;
            int code;
            string problem;
            try
            {
                Cursor = Cursors.WaitCursor;
                using (KeyLock held = KeyLock.Acquire(5000))
                {
                    if (held == null)
                    {
                        _message.Text = "A PlugPass window is open. Finish or close it first.";
                        return;
                    }
                    problem = VaultSetup.Create(_root, _pin.Text, _passphrase.Text, _again.Text, out vault, out code);
                }
            }
            finally
            {
                Cursor = Cursors.Default;
            }
            if (problem != null)
            {
                _message.Text = problem;
                if (code == 3)
                {
                    _pin.Clear();
                    _pin.Focus();
                }
                return;
            }
            string passphrase = _passphrase.Text;
            _pin.Clear();
            _passphrase.Clear();
            _again.Clear();
            Hide();
            using (PassphraseShownForm shown = new PassphraseShownForm(passphrase))
            {
                shown.ShowDialog(Owner);
            }
            Vault = vault;
            DialogResult = DialogResult.OK;
            Close();
        }

        private static void AddSpanning(TableLayoutPanel layout, Control c)
        {
            layout.Controls.Add(c);
            layout.SetColumnSpan(c, 3);
        }

        private static Label NewLabel(string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.MaximumSize = new Size(460, 0);
            l.Text = text;
            l.Margin = new Padding(0, 4, 8, 8);
            return l;
        }

        private static TextBox NewSecretBox(int maxLength)
        {
            TextBox t = new TextBox();
            t.UseSystemPasswordChar = true;
            t.MaxLength = maxLength;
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

    // Shown once, right after the vault is made: the passphrase to write down. Copy puts it on the
    // clipboard for 60 seconds (ClipboardGuard).
    internal sealed class PassphraseShownForm : Form
    {
        internal PassphraseShownForm(string passphrase)
        {
            Text = "PlugPass: your passphrase";
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(16);

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.AutoSize = true;
            layout.ColumnCount = 1;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;

            Label title = NewLabel("Write down your passphrase");
            title.Font = new Font("Segoe UI Semibold", 11f);
            layout.Controls.Add(title);
            layout.Controls.Add(NewLabel("You need it to open your saved logins on another PC, or if the drive's key is erased. "
                + "PlugPass shows it only now and can't recover it. Keep it somewhere safe, away from the drive."));

            TextBox box = new TextBox();
            box.ReadOnly = true;
            box.Text = passphrase;
            box.Font = new Font("Consolas", 12f);
            box.Width = 420;
            box.Margin = new Padding(0, 4, 0, 8);
            layout.Controls.Add(box);

            Label copied = NewLabel("");
            copied.ForeColor = SystemColors.GrayText;
            layout.Controls.Add(copied);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 8, 0, 0);
            Button done = NewButton("I've written it down");
            done.Click += delegate { Close(); };
            Button copy = NewButton("Copy");
            copy.Click += delegate
            {
                if (ClipboardGuard.Copy(passphrase))
                {
                    copied.Text = "Copied. PlugPass clears the clipboard in " + ClipboardGuard.Seconds + " seconds.";
                }
                else
                {
                    copied.Text = "The clipboard is in use by another program; try again.";
                }
            };
            buttons.Controls.Add(done);
            buttons.Controls.Add(copy);
            layout.Controls.Add(buttons);

            Controls.Add(layout);
            AcceptButton = done;
            Shown += delegate { done.Focus(); };
        }

        private static Label NewLabel(string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.MaximumSize = new Size(440, 0);
            l.Text = text;
            l.Margin = new Padding(0, 0, 0, 8);
            return l;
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

    // Copies a secret to the clipboard and clears it again after Seconds (or when PlugPass setup
    // closes), unless something else was copied meanwhile.
    internal static class ClipboardGuard
    {
        internal const int Seconds = 60;
        private static Timer _timer;
        private static string _text;

        internal static bool Copy(string text)
        {
            try
            {
                Clipboard.SetText(text);
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
                return false;
            }
            _text = text;
            if (_timer == null)
            {
                _timer = new Timer();
                _timer.Interval = Seconds * 1000;
                _timer.Tick += delegate { ClearIfOurs(); };
                Application.ApplicationExit += delegate { ClearIfOurs(); };
            }
            _timer.Stop();
            _timer.Start();
            return true;
        }

        private static void ClearIfOurs()
        {
            if (_timer != null)
            {
                _timer.Stop();
            }
            if (_text == null)
            {
                return;
            }
            try
            {
                if (Clipboard.ContainsText() && Clipboard.GetText() == _text)
                {
                    Clipboard.Clear();
                }
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
                // The clipboard is busy; nothing more PlugPass can do.
            }
            _text = null;
        }
    }
}
