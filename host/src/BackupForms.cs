using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace PlugPass
{
    // Shown once, right after a backup is written: the recovery code that opens it, to write down.
    // Copy puts it on the clipboard for 60 seconds, kept out of clipboard history and cloud sync
    // (ClipboardGuard, as for the vault passphrase; decision 3 as changed by the owner on 2026-11-29).
    // The box itself can't be copied from, so Copy (which clears itself) is the only way.
    internal sealed class RecoveryCodeForm : Form
    {
        private const int TextWidth = 440;

        internal RecoveryCodeForm(string file, string code, bool sameDrive)
        {
            Text = "PlugPass: your recovery code";
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ControlBox = false; // closed only by "I've written it down"
            StartPosition = FormStartPosition.CenterParent;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(16);

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.AutoSize = true;
            layout.ColumnCount = 1;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;

            Label title = BackupUi.NewLabel("Write down the recovery code", TextWidth);
            title.Font = new Font("Segoe UI Semibold", 11f);
            layout.Controls.Add(title);
            Label intro = BackupUi.NewLabel("PlugPass saved your logins in " + Path.GetFileName(file) + ". Only this code opens "
                + "that file: write it down with the file's date and keep it away from the drive. PlugPass shows it only now "
                + "and can't recover it.", TextWidth);
            intro.Margin = new Padding(0, 0, 0, 16);
            layout.Controls.Add(intro);

            // The code and Copy side by side, together as wide as the text above.
            TableLayoutPanel codeRow = new TableLayoutPanel();
            codeRow.AutoSize = true;
            codeRow.ColumnCount = 2;
            codeRow.RowCount = 1;
            codeRow.Margin = Padding.Empty;
            TextBox box = new TextBox();
            box.Name = "code";
            box.ReadOnly = true;
            box.ShortcutsEnabled = false; // no Ctrl+C or copy menu: Copy (cleared after 60 s) is the way
            box.BackColor = SystemColors.Window;
            box.TextAlign = HorizontalAlignment.Center;
            box.Font = new Font("Consolas", 14f);
            box.Text = RecoveryCode.Format(code);
            box.Margin = new Padding(0, 0, 0, 8);
            Label copied = BackupUi.NewLabel("", TextWidth);
            copied.Name = "copied";
            copied.ForeColor = SystemColors.GrayText;
            string formatted = RecoveryCode.Format(code);
            Button copy = CreateVaultForm.NewSideButton("Copy", Font, box, delegate
            {
                copied.Text = ClipboardGuard.Copy(formatted)
                    ? "Copied. Paste it into a password manager, not a file next to the backup. PlugPass clears the clipboard in "
                        + ClipboardGuard.Seconds + " seconds."
                    : "The clipboard is in use by another program; try again.";
            });
            copy.Name = "copy";
            box.Width = TextWidth - copy.Width - copy.Margin.Left;
            codeRow.Controls.Add(box, 0, 0);
            codeRow.Controls.Add(copy, 1, 0);
            layout.Controls.Add(codeRow);
            // Keeps its line even when empty, so the window doesn't jump after Copy.
            layout.Controls.Add(copied);

            Label where = BackupUi.NewLabel("Saved in " + Path.GetDirectoryName(file), TextWidth);
            where.ForeColor = SystemColors.GrayText;
            layout.Controls.Add(where);
            if (sameDrive)
            {
                Label warn = BackupUi.NewLabel("This backup is on the same drive as your saved logins, so it is lost with the drive. "
                    + "Copy it to another drive or a cloud folder too.", TextWidth);
                warn.ForeColor = BackupUi.Warning; // a warning, not an error (phase 10, decision 5)
                layout.Controls.Add(warn);
            }

            FlowLayoutPanel buttons = BackupUi.ButtonRow();
            Button done = BackupUi.NewButton("I've written it down");
            done.Click += delegate { Close(); };
            buttons.Controls.Add(done);
            layout.Controls.Add(buttons);

            Controls.Add(layout);
            AcceptButton = done;
            Shown += delegate
            {
                box.Select(0, 0);
                done.Focus();
            };
        }
    }

    // Choose a .ppbackup file and type its recovery code. The file is opened with the code here, so
    // a typo or a wrong code is said before anything on the drive changes; Contents is the backup's
    // logins after OK. Used by Saved logins (Restore...) and by the setup of a new vault (decision 2).
    internal sealed class RestoreForm : Form
    {
        private const int BoxWidth = 360;
        private readonly TextBox _file;
        private readonly TextBox _code;
        private readonly Label _message;

        internal RestoreForm(string intro)
        {
            Text = "PlugPass: restore a backup";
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

            Label title = BackupUi.NewLabel("Restore a backup", 0);
            title.Font = new Font("Segoe UI Semibold", 11f);
            Span(layout, title);
            Label about = BackupUi.NewLabel(intro, 0);
            about.Margin = new Padding(0, 0, 0, 16);
            Span(layout, about);

            layout.Controls.Add(BackupUi.FieldLabel("Backup file:"));
            _file = new TextBox();
            _file.Name = "file";
            _file.Width = BoxWidth;
            _file.Margin = new Padding(0, 0, 0, 8);
            layout.Controls.Add(_file);
            Button browse = CreateVaultForm.NewSideButton("Browse...", Font, _file, delegate { Browse(); });
            layout.Controls.Add(browse);

            layout.Controls.Add(BackupUi.FieldLabel("Recovery code:"));
            _code = new TextBox();
            _code.Name = "code";
            _code.Width = BoxWidth;
            _code.MaxLength = 64;
            _code.CharacterCasing = CharacterCasing.Upper;
            _code.Font = new Font("Consolas", 11f);
            _code.Margin = new Padding(0, 0, 0, 8);
            layout.Controls.Add(_code);
            layout.SetColumnSpan(_code, 2);

            layout.Controls.Add(new Label { AutoSize = true, Margin = Padding.Empty });
            Label hint = BackupUi.NewLabel("The 25 characters you wrote down for this file. Dashes and spaces don't matter.", BoxWidth);
            hint.ForeColor = SystemColors.GrayText;
            hint.Margin = new Padding(0, 0, 0, 8);
            layout.Controls.Add(hint);
            layout.SetColumnSpan(hint, 2);

            // Keeps its line even when empty, so the window doesn't jump when a message appears. It sits
            // on the boxes' left edge, like the hint, and wraps within the boxes and Browse...
            layout.Controls.Add(new Label { AutoSize = true, Margin = Padding.Empty });
            _message = BackupUi.NewLabel("", BoxWidth + browse.Margin.Left + browse.Width);
            _message.Name = "message";
            _message.ForeColor = BackupUi.Red;
            _message.Margin = Padding.Empty;
            layout.Controls.Add(_message);
            layout.SetColumnSpan(_message, 2);

            FlowLayoutPanel buttons = BackupUi.ButtonRow();
            Button cancel = BackupUi.NewButton("Cancel");
            cancel.Click += delegate { Close(); };
            Button ok = BackupUi.NewButton("Restore");
            ok.Click += delegate
            {
                ok.Enabled = false; // opening the file takes a moment: no second click meanwhile
                try
                {
                    Open();
                }
                finally
                {
                    if (!IsDisposed)
                    {
                        ok.Enabled = true;
                    }
                }
            };
            PinForm.SameWidth(ok, cancel);
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(ok);
            Span(layout, buttons);

            Controls.Add(layout);
            AcceptButton = ok;
            CancelButton = cancel;
            Shown += delegate { _file.Focus(); };
            FormClosed += delegate { _code.Clear(); };
        }

        // The backup's logins after DialogResult.OK.
        internal BackupContents Contents { get; private set; }

        // The chosen file, for the summary.
        internal string FilePath { get; private set; }

        private void Browse()
        {
            using (OpenFileDialog d = new OpenFileDialog())
            {
                d.Title = "Choose a PlugPass backup";
                d.Filter = "PlugPass backups (*.ppbackup)|*.ppbackup|All files (*.*)|*.*";
                d.CheckFileExists = true;
                d.Multiselect = false;
                if (d.ShowDialog(this) == DialogResult.OK)
                {
                    _file.Text = d.FileName;
                    _file.Select(_file.Text.Length, 0); // show the end of a long path: the file name
                    _message.Text = "";
                    _code.Focus();
                }
            }
        }

        private void Open()
        {
            string path = _file.Text.Trim();
            if (path.Length == 0 || !File.Exists(path))
            {
                _message.Text = "Choose the backup file (Browse...).";
                return;
            }
            BackupContents contents;
            string codeProblem;
            BackupStatus status;
            try
            {
                Cursor = Cursors.WaitCursor;
                status = Backup.Read(path, _code.Text, out contents, out codeProblem);
            }
            catch (IOException ex)
            {
                _message.Text = "Couldn't read that file: " + ex.Message;
                return;
            }
            catch (UnauthorizedAccessException ex)
            {
                _message.Text = "Couldn't read that file: " + ex.Message;
                return;
            }
            catch (ArgumentException ex)
            {
                _message.Text = "Couldn't read that file: " + ex.Message; // an odd path or device name
                return;
            }
            catch (NotSupportedException ex)
            {
                _message.Text = "Couldn't read that file: " + ex.Message;
                return;
            }
            finally
            {
                Cursor = Cursors.Default;
            }
            if (status != BackupStatus.Ok)
            {
                _message.Text = Backup.Describe(status, codeProblem);
                if (status == BackupStatus.BadCode || status == BackupStatus.WrongCode)
                {
                    _code.Focus();
                    _code.SelectAll();
                }
                return;
            }
            Contents = contents;
            FilePath = path;
            DialogResult = DialogResult.OK;
            Close();
        }

        private static void Span(TableLayoutPanel layout, Control c)
        {
            layout.Controls.Add(c);
            layout.SetColumnSpan(c, 3);
        }
    }

    // Shared look of the backup windows, and the summaries shown after a restore or an import.
    internal static class BackupUi
    {
        internal static readonly Color Red = Color.FromArgb(196, 43, 28); // errors only
        internal static readonly Color Warning = Color.FromArgb(157, 93, 0); // as the PIN window's warnings

        // "Added 12, updated 3, ..." and which logins were added and which passwords were replaced.
        internal static string RestoreMessage(MergeResult r)
        {
            string s = r.RestoreSummary();
            s += Logins("Added from the backup:", r.AddedLogins);
            s += Logins("Updated with the backup's newer password:", r.UpdatedLogins);
            if (!r.Changed)
            {
                s += "\n\nNothing on the drive was changed.";
            }
            return s;
        }

        // A titled list of at most 12 logins, then "and N more"; empty when there are none.
        private static string Logins(string title, System.Collections.Generic.List<string> logins)
        {
            if (logins.Count == 0)
            {
                return "";
            }
            string s = "\n\n" + title;
            int shown = Math.Min(logins.Count, 12);
            for (int i = 0; i < shown; i++)
            {
                s += "\n  " + logins[i];
            }
            if (logins.Count > shown)
            {
                s += "\n  and " + (logins.Count - shown) + " more";
            }
            return s;
        }

        internal static Label NewLabel(string text, int maxWidth)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.MaximumSize = new Size(maxWidth > 0 ? maxWidth : 540, 0);
            l.Text = text;
            l.Margin = new Padding(0, 0, 0, 8);
            return l;
        }

        // A label in the left column, centred on its box's line (the box has the same 8 px below).
        internal static Label FieldLabel(string text)
        {
            Label l = NewLabel(text, 0);
            l.Anchor = AnchorStyles.Left;
            l.Margin = new Padding(0, 0, 12, 8);
            return l;
        }

        internal static FlowLayoutPanel ButtonRow()
        {
            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 16, 0, 0);
            return buttons;
        }

        internal static Button NewButton(string text)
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
