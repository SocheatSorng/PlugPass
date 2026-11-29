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
            ClientSize = new Size(640, 420);
            MinimumSize = new Size(520, 320);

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

            FlowLayoutPanel searchRow = new FlowLayoutPanel();
            searchRow.AutoSize = true;
            searchRow.WrapContents = false;
            searchRow.Margin = new Padding(0, 0, 0, 8);
            Label searchLabel = new Label();
            searchLabel.Text = "Search:";
            searchLabel.AutoSize = true;
            searchLabel.Anchor = AnchorStyles.Left;
            searchLabel.Margin = new Padding(0, 4, 8, 0);
            _search = new TextBox();
            _search.Width = 260;
            _search.Margin = Padding.Empty;
            _search.TextChanged += delegate { Fill(); };
            searchRow.Controls.Add(searchLabel);
            searchRow.Controls.Add(_search);
            layout.Controls.Add(searchRow, 0, 0);
            layout.SetColumnSpan(searchRow, 2);

            _list = new ListView();
            _list.View = View.Details;
            _list.FullRowSelect = true;
            _list.MultiSelect = false;
            _list.HideSelection = false;
            _list.Dock = DockStyle.Fill;
            _list.Margin = Padding.Empty;
            _list.Columns.Add("Site", 240);
            _list.Columns.Add("Username", 200);
            _list.Columns.Add("Changed", 100);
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
            side.Margin = new Padding(8, 0, 0, 0);
            Button add = NewButton("Add...");
            add.Click += delegate { AddLogin(); };
            _edit = NewButton("Edit...");
            _edit.Click += delegate { EditSelected(); };
            _delete = NewButton("Delete");
            _delete.Click += delegate { DeleteSelected(); };
            PinForm.SameWidth(add, _edit, _delete);
            side.Controls.Add(add);
            side.Controls.Add(_edit);
            side.Controls.Add(_delete);
            layout.Controls.Add(side, 1, 1);

            _status = new Label();
            _status.AutoSize = true;
            _status.Anchor = AnchorStyles.Left;
            _status.Margin = new Padding(0, 12, 0, 0);
            layout.Controls.Add(_status, 0, 2);
            Button close = NewButton("Close");
            close.Margin = new Padding(8, 8, 0, 0);
            close.Click += delegate { Close(); };
            layout.Controls.Add(close, 1, 2);
            PinForm.SameWidth(add, _edit, _delete, close);

            Controls.Add(layout);
            CancelButton = close;

            // Forget the vault when Windows locks, the user signs out or the drive goes away.
            _onSessionSwitch = delegate(object sender, SessionSwitchEventArgs e)
            {
                if (e.Reason == SessionSwitchReason.SessionLock || e.Reason == SessionSwitchReason.SessionLogoff
                    || e.Reason == SessionSwitchReason.ConsoleDisconnect || e.Reason == SessionSwitchReason.RemoteDisconnect)
                {
                    BeginInvoke((MethodInvoker)delegate { Close(); });
                }
            };
            SystemEvents.SessionSwitch += _onSessionSwitch;
            _watch = new Timer();
            _watch.Interval = 1000;
            _watch.Tick += delegate
            {
                if (!Vault.Exists(_root))
                {
                    Close();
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

        private void Fill()
        {
            if (_vault.Entries == null)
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
            int total = _vault.Entries.Count;
            _status.Text = _search.Text.Trim().Length == 0
                ? total + (total == 1 ? " saved login" : " saved logins")
                : _list.Items.Count + " of " + total + " shown";
            _status.ForeColor = SystemColors.ControlText;
            UpdateButtons();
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
                if (f.ShowDialog(this) == DialogResult.OK)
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
                if (f.ShowDialog(this) == DialogResult.OK)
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
                    MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            {
                return;
            }
            string id = e.Id;
            Change(delegate { return _vault.Remove(id) ? null : "That login was deleted meanwhile."; });
        }

        // Runs one change while holding KeyLock and shows what happened.
        private void Change(Func<string> change)
        {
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

            Label hint = NewLabel("The site is the address PlugPass fills on, like https://github.com. "
                + "It must start with https:// and has no path.");
            hint.ForeColor = SystemColors.GrayText;
            layout.Controls.Add(hint);
            layout.SetColumnSpan(hint, 2);

            _message = NewLabel("");
            _message.ForeColor = Color.FromArgb(196, 43, 28);
            layout.Controls.Add(_message);
            layout.SetColumnSpan(_message, 2);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 8, 0, 0);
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
            t.Width = 300;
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
