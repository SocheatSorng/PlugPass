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
        private readonly Label _restoreNote;
        private readonly Button _restore;
        private BackupContents _backup; // chosen with "Restore a backup...", restored by Create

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
            AddSpanning(layout, title);
            Label intro = NewLabel("Your saved logins are kept encrypted on the drive. On this PC your PIN opens them; "
                + "on another PC, or if the drive's key is ever erased, your passphrase does.");
            intro.Margin = new Padding(0, 0, 0, 16);
            AddSpanning(layout, intro);

            layout.Controls.Add(NewFieldLabel("PIN:"));
            _pin = NewSecretBox(KeyFile.MaxPinLength);
            layout.Controls.Add(_pin);
            layout.SetColumnSpan(_pin, 2);

            layout.Controls.Add(NewFieldLabel("Passphrase:"));
            _passphrase = NewSecretBox(Passphrase.MaxLength);
            layout.Controls.Add(_passphrase);
            layout.Controls.Add(NewSideButton("Suggest", Font, _passphrase, delegate { Suggest(); }));

            layout.Controls.Add(NewFieldLabel("Passphrase again:"));
            _again = NewSecretBox(Passphrase.MaxLength);
            layout.Controls.Add(_again);
            layout.SetColumnSpan(_again, 2);

            layout.Controls.Add(new Label { AutoSize = true, Margin = Padding.Empty });
            _show = new CheckBox();
            _show.Text = "Show passphrase";
            _show.AutoSize = true;
            _show.Margin = new Padding(0, 0, 0, 12);
            _show.CheckedChanged += delegate
            {
                _passphrase.UseSystemPasswordChar = !_show.Checked;
                _again.UseSystemPasswordChar = !_show.Checked;
            };
            layout.Controls.Add(_show);
            layout.SetColumnSpan(_show, 2);

            Label hint = NewLabel("Use at least " + Passphrase.MinLength + " characters; common passwords are refused. "
                + "Suggest gives you five random words: easy to write down, hard to guess. "
                + "PlugPass can't recover a forgotten passphrase.");
            hint.ForeColor = SystemColors.GrayText;
            AddSpanning(layout, hint);

            // Which backup Create will restore, once one is chosen.
            _restoreNote = NewLabel("");
            _restoreNote.Name = "restoreNote";
            _restoreNote.Visible = false;
            AddSpanning(layout, _restoreNote);

            // Keeps its line even when empty, so the window doesn't jump when a message appears.
            _message = NewLabel("");
            _message.ForeColor = Color.FromArgb(196, 43, 28);
            _message.Margin = Padding.Empty;
            AddSpanning(layout, _message);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 16, 0, 0);
            Button cancel = NewButton("Cancel");
            cancel.Click += delegate { Close(); };
            Button create = NewButton("Create");
            // Decision 2 (phase 9): a new drive can start from a backup. The backup is opened with
            // its code first; Create then makes the vault and restores it.
            _restore = NewButton("Restore a backup...");
            _restore.Click += delegate { ChooseBackup(create); };
            create.Click += delegate
            {
                create.Enabled = false; // PBKDF2 takes a moment: no second click meanwhile
                try
                {
                    Create();
                }
                finally
                {
                    if (!IsDisposed)
                    {
                        create.Enabled = true;
                    }
                }
            };
            PinForm.SameWidth(create, cancel);
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(create);
            buttons.Margin = Padding.Empty;
            // The secondary "Restore a backup..." on the row's left edge, apart from Create and Cancel
            // on the right (same tab order as before: Cancel, Create, Restore a backup...).
            TableLayoutPanel row = new TableLayoutPanel();
            row.AutoSize = true;
            row.ColumnCount = 2;
            row.RowCount = 1;
            row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            row.Dock = DockStyle.Fill;
            row.Margin = new Padding(0, 16, 0, 0);
            _restore.Margin = new Padding(0, 0, 16, 0);
            row.Controls.Add(buttons, 1, 0);
            row.Controls.Add(_restore, 0, 0);
            AddSpanning(layout, row);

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

        private void ChooseBackup(Button create)
        {
            using (RestoreForm f = new RestoreForm("Your saved logins on this drive start with the logins in the backup. "
                + "You still choose a new passphrase for them in this window."))
            {
                if (f.ShowDialog(this) != DialogResult.OK)
                {
                    return;
                }
                _backup = f.Contents;
                int n = _backup.Entries.Count;
                _restoreNote.Text = "Create will also restore " + n + (n == 1 ? " login" : " logins") + " from "
                    + System.IO.Path.GetFileName(f.FilePath) + ".";
                _restoreNote.Visible = true;
                _message.Text = "";
                create.Text = "Create and restore";
                _restore.Text = "Another backup...";
                _pin.Focus();
            }
        }

        private void Create()
        {
            Vault vault;
            int code;
            string problem;
            MergeResult restored = null;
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
                    problem = _backup == null
                        ? VaultSetup.Create(_root, _pin.Text, _passphrase.Text, _again.Text, out vault, out code)
                        : VaultSetup.CreateFromBackup(_root, _pin.Text, _passphrase.Text, _again.Text, _backup, out vault, out restored, out code);
                }
            }
            finally
            {
                Cursor = Cursors.Default;
            }
            if (problem != null && vault != null)
            {
                // The vault was made but the restore failed: carry on with the (empty) vault and say so.
                MessageBox.Show(this, problem, "PlugPass", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                problem = null;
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
            if (restored != null)
            {
                MessageBox.Show(Owner, BackupUi.RestoreMessage(restored), "PlugPass: restored", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            _backup = null;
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
            l.Margin = new Padding(0, 0, 0, 8);
            return l;
        }

        // A label in the left column, centred on its box's line (the box has the same 8 px below).
        private static Label NewFieldLabel(string text)
        {
            Label l = NewLabel(text);
            l.Anchor = AnchorStyles.Left;
            l.Margin = new Padding(0, 0, 12, 8);
            return l;
        }

        // A button beside a text box, kept exactly as tall as the box (also after DPI scaling, where
        // the box follows its font and the button would follow the scale factor). Shared with
        // PassphraseShownForm (Copy).
        internal static Button NewSideButton(string text, Font font, TextBox box, EventHandler click)
        {
            Button b = new Button();
            b.Text = text;
            b.AutoSize = false;
            b.Size = new Size(Math.Max(88, TextRenderer.MeasureText(text, font).Width + 24), box.Height);
            b.Anchor = AnchorStyles.Left | AnchorStyles.Top;
            b.Margin = new Padding(8, 0, 0, 8);
            b.Click += click;
            box.SizeChanged += delegate { b.Height = box.Height; };
            b.SizeChanged += delegate
            {
                if (b.Height != box.Height)
                {
                    b.Height = box.Height;
                }
            };
            return b;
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
            layout.ColumnCount = 2;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;

            Label title = NewLabel("Write down your passphrase");
            title.Font = new Font("Segoe UI Semibold", 11f);
            AddSpanning(layout, title);
            Label intro = NewLabel("You need it to open your saved logins on another PC, or if the drive's key is erased. "
                + "PlugPass shows it only now and can't recover it. Keep it somewhere safe, away from the drive.");
            intro.Margin = new Padding(0, 0, 0, 16);
            AddSpanning(layout, intro);

            // The passphrase and Copy side by side, together as wide as the text above.
            Label copied = NewLabel("");
            copied.Name = "copied";
            copied.ForeColor = SystemColors.GrayText;
            TextBox box = new TextBox();
            box.ReadOnly = true;
            box.ShortcutsEnabled = false; // no Ctrl+C or copy menu: Copy (cleared after 60 s) is the way
            box.BackColor = SystemColors.Window; // read-only boxes default to grey, which looks disabled
            box.Text = passphrase;
            box.Font = new Font("Consolas", 12f);
            box.Margin = new Padding(0, 0, 0, 8);
            Button copy = CreateVaultForm.NewSideButton("Copy", Font, box, delegate
            {
                if (ClipboardGuard.Copy(passphrase))
                {
                    copied.Text = "Copied. PlugPass clears the clipboard in " + ClipboardGuard.Seconds + " seconds.";
                }
                else
                {
                    copied.Text = "The clipboard is in use by another program; try again.";
                }
            });
            box.Width = TextWidth - copy.Width - copy.Margin.Left;
            layout.Controls.Add(box);
            layout.Controls.Add(copy);

            // Keeps its line even when empty, so the window doesn't jump after Copy.
            AddSpanning(layout, copied);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 8, 0, 0);
            Button done = NewButton("I've written it down");
            done.Click += delegate { Close(); };
            buttons.Controls.Add(done);
            AddSpanning(layout, buttons);

            Controls.Add(layout);
            AcceptButton = done;
            Shown += delegate { done.Focus(); };
        }

        private const int TextWidth = 440;

        private static void AddSpanning(TableLayoutPanel layout, Control c)
        {
            layout.Controls.Add(c);
            layout.SetColumnSpan(c, 2);
        }

        private static Label NewLabel(string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.MaximumSize = new Size(TextWidth, 0);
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

    // Copies a secret to the clipboard and clears it again after Seconds (or when Windows locks or
    // PlugPass setup closes), unless something else was copied meanwhile. The copy asks Windows to
    // keep it out of clipboard history (Win+V), cloud clipboard sync and clipboard monitors.
    internal static class ClipboardGuard
    {
        internal const int Seconds = 60;
        private const int ClearRetries = 5;
        private static Timer _timer;
        private static string _text;
        private static int _retries;

        // The formats Windows reads to leave a copy out of history, cloud sync and monitors.
        internal static readonly string[] PrivateFormats =
        {
            "ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard",
        };

        internal static DataObject PrivateText(string text)
        {
            DataObject data = new DataObject();
            data.SetData(DataFormats.UnicodeText, text);
            foreach (string format in PrivateFormats)
            {
                data.SetData(format, new System.IO.MemoryStream(new byte[4])); // DWORD 0: "no"
            }
            return data;
        }

        internal static bool Copy(string text)
        {
            try
            {
                Clipboard.SetDataObject(PrivateText(text), false);
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
                return false;
            }
            _text = text;
            _retries = 0;
            if (_timer == null)
            {
                _timer = new Timer();
                _timer.Tick += delegate { ClearIfOurs(); };
                Application.ApplicationExit += delegate { ClearIfOurs(); };
                Microsoft.Win32.SystemEvents.SessionSwitch += delegate(object sender, Microsoft.Win32.SessionSwitchEventArgs e)
                {
                    if (e.Reason == Microsoft.Win32.SessionSwitchReason.SessionLock)
                    {
                        // SessionSwitch comes on another thread; the clipboard wants the UI thread.
                        Form any = Application.OpenForms.Count > 0 ? Application.OpenForms[0] : null;
                        if (any != null && any.IsHandleCreated)
                        {
                            any.BeginInvoke((MethodInvoker)delegate { ClearIfOurs(); });
                        }
                    }
                };
            }
            _timer.Stop();
            _timer.Interval = Seconds * 1000;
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
                _text = null;
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
                // The clipboard is busy: try again in a second, a few times.
                if (++_retries <= ClearRetries && _timer != null)
                {
                    _timer.Interval = 1000;
                    _timer.Start();
                }
                else
                {
                    _text = null;
                }
            }
        }
    }
}
