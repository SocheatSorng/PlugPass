using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Win32;

namespace PlugPass
{
    // "Saved logins": the unlocked vault, to look up, add, edit and delete logins. Every change takes
    // KeyLock and the vault re-reads the drive first, so the helper behind the browser and this window
    // never undo each other. The window closes (and forgets the vault key) when Windows locks or the
    // drive is pulled out.
    internal sealed class SavedLoginsForm : Form
    {
        private readonly string _root;
        private readonly Vault _vault;
        private readonly TextBox _search;
        private readonly ListView _list;
        private readonly Button _edit;
        private readonly Button _delete;
        private readonly Label _status;
        private readonly Timer _watch;
        private readonly SessionSwitchEventHandler _onSessionSwitch;
        private bool _lockedOut; // Windows locked or the drive went: the vault key is already gone

        internal SavedLoginsForm(string root, Vault vault)
        {
            _root = root;
            _vault = vault;
            Text = "PlugPass: saved logins";
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.Sizable;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            Padding = new Padding(16);
            ClientSize = new Size(640, 460);
            MinimumSize = new Size(520, 420);

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.ColumnCount = 2;
            layout.RowCount = 3;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            // The search box runs the full width of the list, so both share their left and right edges.
            TableLayoutPanel searchRow = new TableLayoutPanel();
            searchRow.AutoSize = true;
            searchRow.ColumnCount = 2;
            searchRow.RowCount = 1;
            searchRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            searchRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            searchRow.Dock = DockStyle.Fill;
            searchRow.Margin = new Padding(0, 0, 0, 8);
            Label searchLabel = new Label();
            searchLabel.Text = "Search:";
            searchLabel.AutoSize = true;
            searchLabel.Anchor = AnchorStyles.Left;
            searchLabel.Margin = new Padding(0, 0, 8, 0);
            _search = new TextBox();
            _search.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            _search.Margin = Padding.Empty;
            _search.TextChanged += delegate { Fill(); };
            searchRow.Controls.Add(searchLabel, 0, 0);
            searchRow.Controls.Add(_search, 1, 0);
            layout.Controls.Add(searchRow, 0, 0);

            _list = new ListView();
            _list.View = View.Details;
            _list.FullRowSelect = true;
            _list.MultiSelect = false;
            _list.HideSelection = false;
            _list.HeaderStyle = ColumnHeaderStyle.Nonclickable; // the headers don't sort
            _list.Dock = DockStyle.Fill;
            _list.Margin = Padding.Empty;
            _list.Columns.Add("Site");
            _list.Columns.Add("Username");
            _list.Columns.Add("Changed");
            _list.Resize += delegate
            {
                FitColumns();
                if (_list.IsHandleCreated)
                {
                    // Again once the list has finished resizing: after shrinking, the list keeps a stale
                    // sideways scroll bar until a column width really changes, hence the nudge.
                    _list.BeginInvoke((MethodInvoker)delegate
                    {
                        if (!_list.IsDisposed && _list.Columns.Count == 3 && _list.Columns[2].Width > 1)
                        {
                            _list.Columns[2].Width -= 1;
                            FitColumns();
                        }
                    });
                }
            };
            _list.SelectedIndexChanged += delegate { UpdateButtons(); };
            _list.DoubleClick += delegate { EditSelected(); };
            _list.KeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Delete)
                {
                    DeleteSelected();
                }
                else if (e.KeyCode == Keys.Enter)
                {
                    EditSelected();
                }
            };
            layout.Controls.Add(_list, 0, 1);

            FlowLayoutPanel side = new FlowLayoutPanel();
            side.FlowDirection = FlowDirection.TopDown;
            side.AutoSize = true;
            side.WrapContents = false;
            side.Margin = new Padding(12, 0, 0, 0);
            Button add = NewButton("Add...");
            add.Click += delegate { AddLogin(); };
            _edit = NewButton("Edit...");
            _edit.Click += delegate { EditSelected(); };
            _delete = NewButton("Delete");
            _delete.Click += delegate { DeleteSelected(); };
            // Phase 9: backup, restore and import, set apart from the buttons for one login.
            Button backUp = NewButton("Back up...");
            backUp.Margin = new Padding(0, 16, 0, 8);
            backUp.Click += delegate { BackUp(); };
            Button restore = NewButton("Restore...");
            restore.Click += delegate { Restore(); };
            Button import = NewButton("Import...");
            import.Click += delegate { Import(); };
            // Stretched to the widest of them, so the column keeps one right edge at any display scale
            // (text grows a little faster than the buttons' minimum width when scaled).
            foreach (Button b in new[] { add, _edit, _delete, backUp, restore, import })
            {
                b.Anchor = AnchorStyles.Left | AnchorStyles.Right;
                side.Controls.Add(b);
            }
            layout.Controls.Add(side, 1, 1);

            _status = new Label();
            _status.AutoSize = true;
            _status.Anchor = AnchorStyles.Left;
            _status.Margin = new Padding(0, 12, 0, 0);
            layout.Controls.Add(_status, 0, 2);
            Button close = NewButton("Close");
            close.Margin = new Padding(12, 12, 0, 0);
            close.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right; // as wide as the side buttons
            close.Click += delegate { Close(); };
            layout.Controls.Add(close, 1, 2);
            PinForm.SameWidth(add, _edit, _delete, backUp, restore, import, close);

            Controls.Add(layout);
            CancelButton = close;

            // Forget the vault when Windows locks, the user signs out or the drive goes away.
            _onSessionSwitch = delegate(object sender, SessionSwitchEventArgs e)
            {
                if (e.Reason == SessionSwitchReason.SessionLock || e.Reason == SessionSwitchReason.SessionLogoff
                    || e.Reason == SessionSwitchReason.ConsoleDisconnect || e.Reason == SessionSwitchReason.RemoteDisconnect)
                {
                    BeginInvoke((MethodInvoker)delegate { LockOut(); });
                }
            };
            SystemEvents.SessionSwitch += _onSessionSwitch;
            _watch = new Timer();
            _watch.Interval = 1000;
            _watch.Tick += delegate
            {
                if (!Vault.Exists(_root))
                {
                    LockOut();
                }
            };
            _watch.Start();
            FormClosed += delegate
            {
                SystemEvents.SessionSwitch -= _onSessionSwitch;
                _watch.Stop();
                _watch.Dispose();
                _vault.Lock();
            };

            Fill();
            Shown += delegate { _search.Focus(); };
        }

        // Forgets the vault key straight away and closes the window, also when an edit dialog (maybe
        // showing a password) or a question is open on top of it: Close alone would wait for those.
        internal void LockOut()
        {
            if (_lockedOut)
            {
                return;
            }
            _lockedOut = true;
            _vault.Lock();
            _list.Items.Clear();
            _search.Enabled = false;
            foreach (Form owned in OwnedForms)
            {
                owned.Close();
            }
            Close();
        }

        private void Fill()
        {
            if (_lockedOut || _vault.Entries == null)
            {
                return;
            }
            string selectedId = SelectedId();
            _list.BeginUpdate();
            _list.Items.Clear();
            foreach (LoginEntry e in VaultSetup.Search(_vault.Entries, _search.Text))
            {
                ListViewItem item = new ListViewItem(new[] { VaultSetup.SiteName(e.Origin), e.Username, ShortDate(e.Updated) });
                item.Tag = e.Id;
                _list.Items.Add(item);
                if (e.Id == selectedId)
                {
                    item.Selected = true;
                }
            }
            _list.EndUpdate();
            FitColumns(); // the vertical scroll bar may have come or gone
            int total = _vault.Entries.Count;
            _status.Text = _search.Text.Trim().Length == 0
                ? total + (total == 1 ? " saved login" : " saved logins")
                : _list.Items.Count + " of " + total + " shown";
            _status.ForeColor = SystemColors.ControlText;
            UpdateButtons();
        }

        // Shares the list's width between the columns, so there is no sideways scrolling at any size or
        // display scale: "Changed" gets what a date needs, Site and Username split the rest. Long
        // problem messages in the status line wrap under the list instead of running off.
        private void FitColumns()
        {
            if (_status != null) // null while the constructor is still building the window
            {
                _status.MaximumSize = new Size(Math.Max(1, _list.Width), 0);
            }
            int width = _list.ClientSize.Width;
            if (width <= 0 || _list.Columns.Count != 3)
            {
                return;
            }
            int pad = _list.Font.Height;
            int changed = Math.Max(TextRenderer.MeasureText("Changed", _list.Font).Width,
                TextRenderer.MeasureText(new DateTime(2026, 12, 28).ToShortDateString(), _list.Font).Width) + pad;
            int rest = Math.Max(2 * pad, width - changed);
            int site = rest * 55 / 100;
            _list.Columns[0].Width = site;
            _list.Columns[1].Width = rest - site;
            // A hair less than the full width: exactly full can bring a sideways scroll bar.
            _list.Columns[2].Width = Math.Max(pad, width - rest - 2);
        }

        private void UpdateButtons()
        {
            bool one = _list.SelectedItems.Count == 1;
            _edit.Enabled = one;
            _delete.Enabled = one;
        }

        private string SelectedId()
        {
            return _list.SelectedItems.Count == 1 ? _list.SelectedItems[0].Tag as string : null;
        }

        private LoginEntry SelectedEntry()
        {
            string id = SelectedId();
            if (id == null || _vault.Entries == null)
            {
                return null;
            }
            foreach (LoginEntry e in _vault.Entries)
            {
                if (e.Id == id)
                {
                    return e;
                }
            }
            return null;
        }

        private void AddLogin()
        {
            using (LoginEditForm f = new LoginEditForm(null))
            {
                if (f.ShowDialog(this) == DialogResult.OK && !AfterDialogLockedOut())
                {
                    Change(delegate { _vault.Add(f.Origin, f.Username, f.Password); return null; });
                }
            }
        }

        private void EditSelected()
        {
            LoginEntry e = SelectedEntry();
            if (e == null)
            {
                return;
            }
            using (LoginEditForm f = new LoginEditForm(e))
            {
#if TESTHOOKS
                TestEditOpened(f);
#endif
                if (f.ShowDialog(this) == DialogResult.OK && !AfterDialogLockedOut())
                {
                    string id = e.Id;
                    Change(delegate
                    {
                        return _vault.Update(id, f.Origin, f.Username, f.Password) ? null : "That login was deleted meanwhile.";
                    });
                }
            }
        }

        private void DeleteSelected()
        {
            LoginEntry e = SelectedEntry();
            if (e == null)
            {
                return;
            }
            if (MessageBox.Show(this, "Delete the login for " + e.Username + " on " + VaultSetup.SiteName(e.Origin) + "?\n\n"
                    + "This can't be undone.", "PlugPass", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2) != DialogResult.Yes || AfterDialogLockedOut())
            {
                return;
            }
            string id = e.Id;
            Change(delegate { return _vault.Remove(id) ? null : "That login was deleted meanwhile."; });
        }

        // Back up...: a folder (a second drive, a cloud folder), then the new recovery code, shown once.
        private void BackUp()
        {
            string folder;
            using (FolderBrowserDialog d = new FolderBrowserDialog())
            {
                d.Description = "Choose where to save the backup: another drive or a cloud folder, not this PlugPass drive.";
                d.ShowNewFolderButton = true;
                if (d.ShowDialog(this) != DialogResult.OK || AfterDialogLockedOut())
                {
                    return;
                }
                folder = d.SelectedPath;
            }
            bool sameDrive = Backup.OnSameDrive(folder, _root);
            if (sameDrive && (MessageBox.Show(this, "That folder is on this PlugPass drive, so the backup would be lost with the drive.\n\n"
                    + "Save it there anyway?", "PlugPass", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2) != DialogResult.Yes || AfterDialogLockedOut()))
            {
                return;
            }
            // The key lock only to read what is on the drive now; the slow part (key derivation, a
            // cloud or network folder) runs without it, so the browser's sign-in never waits on it.
            List<LoginEntry> entries = null;
            Change(delegate
            {
                _vault.Refresh();
                entries = new List<LoginEntry>(_vault.Entries);
                return null;
            });
            if (entries == null || _lockedOut)
            {
                return;
            }
            string file;
            string code;
            try
            {
                Cursor = Cursors.WaitCursor;
                file = Backup.Write(folder, entries, out code);
            }
            catch (Exception ex)
            {
                if (!(ex is System.IO.IOException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is NotSupportedException))
                {
                    throw;
                }
                SetStatus("No backup was made: " + ex.Message, true);
                return;
            }
            finally
            {
                Cursor = Cursors.Default;
            }
            using (RecoveryCodeForm f = new RecoveryCodeForm(file, code, sameDrive))
            {
                f.ShowDialog(this);
            }
            code = null;
            if (!AfterDialogLockedOut())
            {
                SetStatus("Backed up " + _vault.Entries.Count + (_vault.Entries.Count == 1 ? " login" : " logins")
                    + " to " + System.IO.Path.GetFileName(file) + ".", false);
            }
        }

        // Restore...: a backup file and its code, merged in (newer passwords win, nothing deleted).
        private void Restore()
        {
            using (RestoreForm f = new RestoreForm("Adds the backup's logins to this drive. For a login saved in both, the newer password "
                + "is kept. Nothing on the drive is deleted."))
            {
                if (f.ShowDialog(this) != DialogResult.OK || AfterDialogLockedOut())
                {
                    return;
                }
                MergeResult result = null;
                BackupContents contents = f.Contents;
                Change(delegate { result = _vault.Merge(contents.Entries, true); return null; });
                if (result != null && !_lockedOut)
                {
                    MessageBox.Show(this, BackupUi.RestoreMessage(result), "PlugPass: restored", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    AfterDialogLockedOut();
                }
            }
        }

        // Import...: the browser's "Export passwords" CSV, once. PlugPass never deletes the file.
        private void Import()
        {
            string path;
            using (OpenFileDialog d = new OpenFileDialog())
            {
                d.Title = "Choose the passwords file exported from Chrome, Edge or Brave";
                d.Filter = "Passwords files (*.csv)|*.csv|All files (*.*)|*.*";
                d.CheckFileExists = true;
                d.Multiselect = false;
                if (d.ShowDialog(this) != DialogResult.OK || AfterDialogLockedOut())
                {
                    return;
                }
                path = d.FileName;
            }
            // Read and parse without the key lock; only the merge (one save) takes it.
            CsvResult result = new CsvResult();
            List<LoginEntry> logins;
            try
            {
                Cursor = Cursors.WaitCursor;
                logins = CsvImport.Read(path, result);
            }
            catch (Exception ex)
            {
                if (!(ex is System.IO.IOException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is NotSupportedException))
                {
                    throw;
                }
                SetStatus("Couldn't read that file: " + ex.Message, true);
                return;
            }
            finally
            {
                Cursor = Cursors.Default;
            }
            if (logins == null)
            {
                SetStatus(result.Problem, true);
                return;
            }
            bool merged = false;
            Change(delegate
            {
                CsvImport.Merge(_vault, logins, result);
                merged = true;
                return null;
            });
            logins.Clear();
            if (!merged || _lockedOut)
            {
                return;
            }
            MessageBox.Show(this, result.Summary() + "\n\n" + CsvImport.DeleteNotice(path), "PlugPass: imported",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            AfterDialogLockedOut();
        }

        private void SetStatus(string text, bool problem)
        {
            _status.Text = text;
            _status.ForeColor = problem ? Color.FromArgb(196, 43, 28) : SystemColors.ControlText;
        }

        // After a dialog: true (and the window closes) when a lock happened while it was open.
        private bool AfterDialogLockedOut()
        {
            if (_lockedOut)
            {
                Close();
            }
            return _lockedOut;
        }

        // Runs one change while holding KeyLock and shows what happened.
        private void Change(Func<string> change)
        {
            if (_lockedOut || _vault.Entries == null)
            {
                return;
            }
            string problem;
            try
            {
                Cursor = Cursors.WaitCursor;
                using (KeyLock held = KeyLock.Acquire(5000))
                {
                    problem = held == null ? "A PlugPass window is busy. Try again in a moment." : change();
                }
            }
            catch (ArgumentException ex)
            {
                problem = ex.Message;
            }
            catch (System.IO.IOException ex)
            {
                problem = ex.Message;
            }
            catch (UnauthorizedAccessException ex)
            {
                problem = "Couldn't save to the drive: " + ex.Message;
            }
            catch (InvalidOperationException)
            {
                problem = "The saved logins were closed (the PC was locked or the drive removed).";
            }
            finally
            {
                Cursor = Cursors.Default;
            }
            Fill();
            if (problem != null)
            {
                _status.Text = problem;
                _status.ForeColor = Color.FromArgb(196, 43, 28);
            }
        }

#if TESTHOOKS
        // Test build only (vault-window-lock-test): when the edit dialog opens, lock out from
        // another thread, as Windows' lock notice does.
        internal bool TestLockWhileEditing;
        internal bool TestEditWasOpen;

        private void TestEditOpened(LoginEditForm f)
        {
            if (!TestLockWhileEditing)
            {
                return;
            }
            f.Shown += delegate
            {
                TestEditWasOpen = true;
                System.Threading.ThreadPool.QueueUserWorkItem(delegate
                {
                    System.Threading.Thread.Sleep(300);
                    BeginInvoke((MethodInvoker)delegate { LockOut(); });
                });
            };
        }

        internal void TestEditFirst()
        {
            if (_list.Items.Count > 0)
            {
                _list.Items[0].Selected = true;
                EditSelected();
            }
        }
#endif

        private static string ShortDate(string iso)
        {
            DateTime d;
            return DateTime.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out d)
                ? d.ToLocalTime().ToShortDateString() : "";
        }

        private static Button NewButton(string text)
        {
            Button b = new Button();
            b.Text = text;
            b.AutoSize = true;
            b.MinimumSize = new Size(88, 28);
            b.Margin = new Padding(0, 0, 0, 8);
            return b;
        }
    }

    // Add or edit one login. The password stays hidden until "Show password" is ticked.
    internal sealed class LoginEditForm : Form
    {
        private readonly TextBox _site;
        private readonly TextBox _user;
        private readonly TextBox _password;
        private readonly Label _message;
        private const int BoxWidth = 380; // the text boxes, and the hint and problem lines under them

        internal LoginEditForm(LoginEntry e)
        {
            Text = e == null ? "PlugPass: add a login" : "PlugPass: edit login";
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
            layout.ColumnCount = 2;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;

            layout.Controls.Add(NewLabel("Site:"));
            _site = NewBox(Vault.MaxField);
            _site.Text = e == null ? "https://" : e.Origin;
            layout.Controls.Add(_site);

            // The hint sits right under the box it explains, on the boxes' left edge.
            layout.Controls.Add(new Label { AutoSize = true, Margin = Padding.Empty });
            Label hint = NewLabel("The website this login is for, like https://github.com (https only).");
            hint.ForeColor = SystemColors.GrayText;
            hint.MaximumSize = new Size(BoxWidth, 0);
            hint.Margin = new Padding(0, 0, 0, 12);
            layout.Controls.Add(hint);

            layout.Controls.Add(NewLabel("Username:"));
            _user = NewBox(Vault.MaxField);
            _user.Text = e == null ? "" : e.Username;
            layout.Controls.Add(_user);
            layout.Controls.Add(NewLabel("Password:"));
            _password = NewBox(Vault.MaxField);
            _password.UseSystemPasswordChar = true;
            _password.Text = e == null ? "" : e.Password;
            layout.Controls.Add(_password);

            layout.Controls.Add(new Label { AutoSize = true });
            CheckBox show = new CheckBox();
            show.Text = "Show password";
            show.AutoSize = true;
            show.Margin = new Padding(0, 0, 0, 8);
            show.CheckedChanged += delegate { _password.UseSystemPasswordChar = !show.Checked; };
            layout.Controls.Add(show);

            // Problems show on the boxes' left edge too; the empty line keeps the window from jumping.
            layout.Controls.Add(new Label { AutoSize = true, Margin = Padding.Empty });
            _message = NewLabel("");
            _message.ForeColor = Color.FromArgb(196, 43, 28);
            _message.MaximumSize = new Size(BoxWidth, 0);
            _message.Margin = new Padding(0, 4, 0, 0);
            layout.Controls.Add(_message);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 12, 0, 0);
            Button cancel = NewButton("Cancel");
            cancel.Click += delegate { Close(); };
            Button save = NewButton("Save");
            save.Click += delegate { Save(); };
            PinForm.SameWidth(save, cancel);
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(save);
            layout.Controls.Add(buttons);
            layout.SetColumnSpan(buttons, 2);

            Controls.Add(layout);
            AcceptButton = save;
            CancelButton = cancel;
            Shown += delegate
            {
                if (e == null)
                {
                    _site.Focus();
                    _site.SelectionStart = _site.Text.Length;
                }
                else
                {
                    _site.Select(0, 0); // show the start of a long site, not its end
                    _password.Focus();
                }
            };
        }

        internal string Origin { get; private set; }

        internal string Username
        {
            get { return _user.Text; }
        }

        internal string Password
        {
            get { return _password.Text; }
        }

        private void Save()
        {
            string origin = VaultSetup.NormalizeSite(_site.Text);
            string problem = Vault.CheckLogin(origin, _user.Text, _password.Text);
            if (problem != null)
            {
                _message.Text = problem;
                return;
            }
            Origin = origin;
            DialogResult = DialogResult.OK;
            Close();
        }

        private static Label NewLabel(string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.MaximumSize = new Size(400, 0);
            l.Text = text;
            l.Margin = new Padding(0, 4, 8, 8);
            return l;
        }

        private static TextBox NewBox(int maxLength)
        {
            TextBox t = new TextBox();
            t.MaxLength = maxLength;
            t.Width = BoxWidth;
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
