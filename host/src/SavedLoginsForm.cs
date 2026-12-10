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
        private volatile bool _lockedOut; // Windows locked or the drive went: the vault key is already gone

        // Site checks (phase 11): off until the owner turns them on; nothing here deletes a login.
        private readonly Label _goneLine;
        private readonly LinkLabel _goneFilter;
        private readonly FlowLayoutPanel _goneRow;
        private readonly CheckBox _weekly;
        private readonly Button _checkNow;
        private readonly Label _siteLine;
        private SiteState _sites = new SiteState();
        private SiteFileStatus _siteStatus = SiteFileStatus.Missing;
        private bool _goneOnly;
        private bool _settingWeekly; // the box is being set from the file, not clicked
        private volatile bool _checkCancel;
        private bool _checking;

        internal const string SiteCheckNote = "Each check asks your DNS provider and each saved site whether the site still exists. "
            + "It never sends your usernames or passwords.";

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
            ClientSize = new Size(720, 560);
            // Tall enough for the whole button column next to the list, with the "sites look gone"
            // warning and the site-check block shown; wide enough for "Looks gone since 28 Dec 2026".
            // On a screen too small for it, FitToScreen lowers it and the button column scrolls.
            MinimumSize = new Size(640, 560);

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.ColumnCount = 2;
            layout.RowCount = 6;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // search
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // "N sites look gone"
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); // the list
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // weekly box, Check now
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // last check, privacy note
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // status, Close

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

            // Shown only when some sites look gone. A hint, never a verdict: the owner checks the site.
            // The warning wraps at the list's width and its link sits right under it, on the same left
            // edge, so the action reads as part of the message.
            _goneRow = new FlowLayoutPanel();
            _goneRow.AutoSize = true;
            _goneRow.AutoSizeMode = AutoSizeMode.GrowAndShrink; // one line again when the window widens
            _goneRow.FlowDirection = FlowDirection.TopDown;
            _goneRow.WrapContents = false;
            _goneRow.Dock = DockStyle.Fill;
            _goneRow.Margin = new Padding(0, 0, 0, 8);
            _goneRow.Visible = false;
            _goneLine = new Label();
            _goneLine.AutoSize = true;
            _goneLine.ForeColor = Color.FromArgb(157, 93, 0); // warning orange, readable on the window colour
            _goneLine.Margin = Padding.Empty;
            _goneFilter = new LinkLabel();
            _goneFilter.AutoSize = true;
            _goneFilter.Margin = new Padding(0, 4, 0, 0);
            _goneFilter.LinkClicked += delegate
            {
                _goneOnly = !_goneOnly;
                Fill();
            };
            _goneRow.Controls.Add(_goneLine);
            _goneRow.Controls.Add(_goneFilter);
            layout.Controls.Add(_goneRow, 0, 1);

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
            _list.Columns.Add("Site check");
            _list.Resize += delegate
            {
                FitColumns();
                if (_list.IsHandleCreated)
                {
                    // Again once the list has finished resizing: after shrinking, the list keeps a stale
                    // sideways scroll bar until a column width really changes, hence the nudge.
                    _list.BeginInvoke((MethodInvoker)delegate
                    {
                        if (!_list.IsDisposed && _list.Columns.Count == 4 && _list.Columns[3].Width > 1)
                        {
                            _list.Columns[3].Width -= 1;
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
            layout.Controls.Add(_list, 0, 2);

            FlowLayoutPanel side = new FlowLayoutPanel();
            side.FlowDirection = FlowDirection.TopDown;
            side.AutoSize = true;
            side.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            side.WrapContents = false;
            side.Margin = Padding.Empty;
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
            // In a scrolling holder, so on a short screen (150% on 768 pixels) the list row can be
            // shorter than the button column: the column scrolls instead of losing Import... .
            ScrollColumn sideHolder = new ScrollColumn(side);
            sideHolder.Dock = DockStyle.Fill;
            sideHolder.Margin = new Padding(12, 0, 0, 0);
            layout.Controls.Add(sideHolder, 1, 2);

            // Site checks: the weekly box on the list's left edge, centred on the Check now button beside
            // it; the last check and the privacy note under the box, wrapping at the list's width.
            _weekly = new CheckBox();
            _weekly.Text = "Check every week whether saved sites still exist (while unlocked)";
            _weekly.AutoSize = true;
            _weekly.Anchor = AnchorStyles.Left;
            _weekly.Margin = new Padding(0, 12, 0, 0);
            _weekly.CheckedChanged += delegate { SetWeekly(); };
            layout.Controls.Add(_weekly, 0, 3);
            _checkNow = NewButton("Check now");
            _checkNow.Margin = new Padding(12, 12, 0, 0);
            // Same width as the side buttons (SameWidth below), not stretched: when the side column
            // scrolls, its scroll bar sits right of the buttons and Check now keeps their edges.
            _checkNow.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            _checkNow.Click += delegate { CheckNow(); };
            layout.Controls.Add(_checkNow, 1, 3);

            FlowLayoutPanel siteBox = new FlowLayoutPanel();
            siteBox.AutoSize = true;
            siteBox.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            siteBox.FlowDirection = FlowDirection.TopDown;
            siteBox.WrapContents = false;
            siteBox.Dock = DockStyle.Fill;
            siteBox.Margin = new Padding(0, 4, 0, 0);
            _siteLine = new Label();
            _siteLine.AutoSize = true;
            _siteLine.Margin = Padding.Empty;
            Label note = new Label();
            note.Text = SiteCheckNote;
            note.AutoSize = true;
            note.ForeColor = SystemColors.GrayText;
            note.Margin = new Padding(0, 4, 0, 0);
            siteBox.Controls.Add(_siteLine);
            siteBox.Controls.Add(note);
            layout.Controls.Add(siteBox, 0, 4);

            _status = new Label();
            _status.AutoSize = true;
            _status.Anchor = AnchorStyles.Left;
            _status.Margin = new Padding(0, 16, 0, 0);
            layout.Controls.Add(_status, 0, 5);
            Button close = NewButton("Close");
            close.Margin = new Padding(12, 16, 0, 0);
            close.Anchor = AnchorStyles.Top | AnchorStyles.Left; // as wide as the side buttons (SameWidth)
            close.Click += delegate { Close(); };
            layout.Controls.Add(close, 1, 5);
            PinForm.SameWidth(add, _edit, _delete, backUp, restore, import, _checkNow, close);
            // Again once the window is scaled for the display: text can grow a little faster than the
            // buttons, and the column must keep one left and one right edge from Add... down to Close.
            Load += delegate { PinForm.SameWidth(add, _edit, _delete, backUp, restore, import, _checkNow, close); };
            _siteNote = note;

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
                _checkCancel = true; // a running check stops and keeps nothing
                SystemEvents.SessionSwitch -= _onSessionSwitch;
                _watch.Stop();
                _watch.Dispose();
                _vault.Lock();
            };

            LoadSites();
            Fill();
            Shown += delegate { _search.Focus(); };
        }

        // Never bigger than the screen's working area, once the window is scaled for the display: at
        // 150% on a 1366x768 screen the minimum size above would be taller than the screen and push
        // the bottom rows off it. Before the base call so centring on the owner uses the fitted size,
        // and again after the Load handlers.
        protected override void OnLoad(EventArgs e)
        {
            FitToScreen();
            base.OnLoad(e);
            FitToScreen();
        }

        private void FitToScreen()
        {
            Rectangle area = Screen.FromControl(Owner != null ? (Control)Owner : this).WorkingArea;
            if (area.Width <= 0 || area.Height <= 0)
            {
                return;
            }
            MinimumSize = new Size(Math.Min(MinimumSize.Width, area.Width), Math.Min(MinimumSize.Height, area.Height));
            Size = new Size(Math.Min(Width, area.Width), Math.Min(Height, area.Height));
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
            _checkCancel = true;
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
            HashSet<string> goneHosts = new HashSet<string>(StringComparer.Ordinal);
            foreach (LoginEntry e in _vault.Entries)
            {
                string host = SiteHosts.For(e.Origin);
                if (host != null && SiteCheck.GoneSince(_sites, host) != null)
                {
                    goneHosts.Add(host);
                }
            }
            if (goneHosts.Count == 0)
            {
                _goneOnly = false;
            }
            _list.BeginUpdate();
            _list.Items.Clear();
            foreach (LoginEntry e in VaultSetup.Search(_vault.Entries, _search.Text))
            {
                string host = SiteHosts.For(e.Origin);
                if (_goneOnly && (host == null || !goneHosts.Contains(host)))
                {
                    continue;
                }
                ListViewItem item = new ListViewItem(new[] { VaultSetup.SiteName(e.Origin), e.Username, ShortDate(e.Updated), SiteCell(host) });
                item.Tag = e.Id;
                if (host != null && goneHosts.Contains(host))
                {
                    item.UseItemStyleForSubItems = false;
                    item.SubItems[3].ForeColor = _goneLine.ForeColor;
                }
                _list.Items.Add(item);
                if (e.Id == selectedId)
                {
                    item.Selected = true;
                }
            }
            _list.EndUpdate();
            FitColumns(); // the vertical scroll bar may have come or gone
            int total = _vault.Entries.Count;
            _status.Text = _goneOnly ? _list.Items.Count + " of " + total + " shown (sites that look gone)"
                : _search.Text.Trim().Length == 0
                ? total + (total == 1 ? " saved login" : " saved logins")
                : _list.Items.Count + " of " + total + " shown";
            _status.ForeColor = SystemColors.ControlText;
            ShowGone(goneHosts.Count);
            UpdateButtons();
        }

        // The "Site check" cell: when the site started failing if it looks gone; "Not checked" for a
        // site checks skip (local, http, odd ports) once checks have been used; otherwise empty.
        private string SiteCell(string host)
        {
            if (host == null)
            {
                return _sites.LastAttempt.HasValue ? "Not checked" : "";
            }
            DateTime? since = SiteCheck.GoneSince(_sites, host);
            return since.HasValue ? "Looks gone since " + SiteCheck.ShowDate(since.Value) : "";
        }

        private void ShowGone(int count)
        {
            _goneRow.Visible = count > 0;
            if (count == 0)
            {
                return;
            }
            _goneLine.Text = (count == 1 ? "1 site looks gone" : count + " sites look gone")
                + ": no answer for 2 weeks or more. Open the site to check before you delete a login you no longer need.";
            _goneFilter.Text = _goneOnly ? "Show all logins" : (count == 1 ? "Show only that one" : "Show only those");
            _goneLine.MaximumSize = new Size(Math.Max(1, _list.Width), 0);
        }

        // Reads the drive's check file with keys from the unlocked vault (cleared at once).
        private void LoadSites()
        {
            SiteKeys keys = _vault.SiteKeys();
            if (keys == null)
            {
                _sites = new SiteState();
                _siteStatus = SiteFileStatus.Missing;
            }
            else
            {
                try
                {
                    _sites = SiteStore.Load(_root, keys, out _siteStatus);
                }
                finally
                {
                    keys.Clear();
                }
            }
            ShowSiteChecks();
        }

        private void ShowSiteChecks()
        {
            bool newer = _siteStatus == SiteFileStatus.Newer;
            _settingWeekly = true;
            _weekly.Checked = _sites.Weekly;
            _settingWeekly = false;
            _weekly.Enabled = !newer && !_checking;
            _checkNow.Enabled = !newer;
            _checkNow.Text = _checking ? "Cancel" : "Check now";
            _siteNote.Visible = !newer;
            _siteLine.ForeColor = newer ? Color.FromArgb(196, 43, 28) : SystemColors.ControlText;
            _siteLine.MaximumSize = new Size(Math.Max(1, _list.Width), 0);
            _siteNote.MaximumSize = _siteLine.MaximumSize;
            if (newer)
            {
                _siteLine.Text = SiteStore.NewerNotice;
            }
            else if (_checking)
            {
                // set by the progress callback
            }
            else if (_sites.LastAttempt.HasValue && !_sites.LastAttemptValid
                && (!_sites.LastValidRun.HasValue || _sites.LastAttempt.Value > _sites.LastValidRun.Value))
            {
                _siteLine.Text = "The last check couldn't reach the internet (" + SiteCheck.ShowDate(_sites.LastAttempt.Value)
                    + "), so nothing was marked.";
            }
            else if (_sites.LastValidRun.HasValue)
            {
                _siteLine.Text = "Last checked " + SiteCheck.ShowDate(_sites.LastValidRun.Value) + ".";
            }
            else
            {
                _siteLine.Text = "Sites haven't been checked yet.";
            }
        }

        private void SetWeekly()
        {
            if (_settingWeekly || _lockedOut)
            {
                return;
            }
            SiteKeys keys = _vault.SiteKeys();
            if (keys == null)
            {
                return;
            }
            string problem;
            SiteState state;
            try
            {
                Cursor = Cursors.WaitCursor;
                problem = SiteCheck.SetWeekly(_root, keys, _weekly.Checked, out state);
            }
            finally
            {
                keys.Clear();
                Cursor = Cursors.Default;
            }
            if (problem != null)
            {
                SetStatus(problem, true);
            }
            else
            {
                _sites = state;
                _siteStatus = SiteFileStatus.Ok;
            }
            ShowSiteChecks(); // back to what the file says when it couldn't be saved
        }

        // "Check now", or Cancel while one runs. Probes on a background thread; a lock, Cancel or
        // closing the window stops it and nothing from it is kept.
        private void CheckNow()
        {
            if (_checking)
            {
                _checkCancel = true;
                _checkNow.Enabled = false;
                return;
            }
            if (_lockedOut || _vault.Entries == null)
            {
                return;
            }
            SiteKeys keys = _vault.SiteKeys();
            if (keys == null)
            {
                SetStatus("Save a login first, then check the sites.", true);
                return;
            }
            List<string> origins = new List<string>();
            foreach (LoginEntry e in _vault.Entries)
            {
                origins.Add(e.Origin);
            }
            _checking = true;
            _checkCancel = false;
            _siteLine.Text = "Checking the saved sites...";
            ShowSiteChecks();
            System.Threading.Thread t = new System.Threading.Thread(delegate()
            {
                SiteRunResult r = null;
                try
                {
                    r = SiteCheck.Run(_root, keys, origins, SiteCheck.DefaultProbe(),
                        delegate { return _checkCancel || _lockedOut; },
                        delegate(int done, int all)
                        {
                            OnUi(delegate { _siteLine.Text = "Checking " + done + " of " + all + " sites..."; });
                        });
                }
                catch (System.IO.IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
                finally
                {
                    keys.Clear();
                }
                OnUi(delegate { CheckDone(r); });
            });
            t.IsBackground = true;
            t.Name = "PlugPass site check";
            t.Start();
        }

        private void CheckDone(SiteRunResult r)
        {
            _checking = false;
            if (r != null && r.State != null)
            {
                _sites = r.State;
                _siteStatus = SiteFileStatus.Ok;
            }
            ShowSiteChecks();
            Fill();
            if (r == null)
            {
                SetStatus("The check stopped: the drive couldn't be read.", true);
            }
            else if (r.Problem != null)
            {
                SetStatus(r.Problem, true);
            }
            else if (r.Cancelled || r.State == null)
            {
                SetStatus("Check cancelled. Nothing was changed.", false);
            }
            else if (!r.Valid)
            {
                SetStatus("Couldn't reach the internet, so nothing was marked. Try again later.", true);
            }
            else
            {
                int gone = 0;
                foreach (string host in r.Results.Keys)
                {
                    if (SiteCheck.GoneSince(_sites, host) != null)
                    {
                        gone++;
                    }
                }
                SetStatus("Checked " + r.Checked + (r.Checked == 1 ? " site" : " sites")
                    + (r.Skipped > 0 ? " (" + r.Skipped + " not checked)" : "") + ". "
                    + (gone == 0 ? "None look gone." : gone + (gone == 1 ? " looks gone." : " look gone.")), false);
            }
        }

        // Runs on the window's thread, unless the window is gone already.
        private void OnUi(MethodInvoker action)
        {
            try
            {
                if (!IsDisposed && IsHandleCreated)
                {
                    BeginInvoke(action);
                }
            }
            catch (InvalidOperationException)
            {
            }
        }

        private Label _siteNote;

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
            if (width <= 0 || _list.Columns.Count != 4)
            {
                return;
            }
            int pad = _list.Font.Height;
            int changed = Math.Max(TextRenderer.MeasureText("Changed", _list.Font).Width,
                TextRenderer.MeasureText(new DateTime(2026, 12, 28).ToShortDateString(), _list.Font).Width) + pad;
            // The site-check column gets what its texts need (the longest date when a site looks gone),
            // so it never cuts a date off; Site and Username keep at least ten lines' height of width.
            bool anyGone = false;
            bool anyNotChecked = false;
            for (int i = 0; i < _list.Items.Count; i++)
            {
                ListViewItem item = _list.Items[i];
                string cell = item != null && item.SubItems.Count > 3 && item.SubItems[3] != null ? item.SubItems[3].Text : null;
                if (string.IsNullOrEmpty(cell))
                {
                    continue;
                }
                bool gone = cell.StartsWith("Looks gone since ", StringComparison.Ordinal);
                anyGone |= gone;
                anyNotChecked |= !gone;
            }
            string longest = anyGone ? "Looks gone since 28 Dec 2026" : anyNotChecked ? "Not checked" : "Site check";
            int need = Math.Max(TextRenderer.MeasureText("Site check", _list.Font).Width,
                TextRenderer.MeasureText(longest, _list.Font).Width) + pad;
            int check = Math.Max(Math.Min(need, width / 3), Math.Min(need, width - changed - 10 * pad));
            int rest = Math.Max(2 * pad, width - changed - check);
            int site = rest * 55 / 100;
            _list.Columns[0].Width = site;
            _list.Columns[1].Width = rest - site;
            _list.Columns[2].Width = changed;
            // A hair less than the full width: exactly full can bring a sideways scroll bar.
            _list.Columns[3].Width = Math.Max(pad, width - rest - changed - 2);
            if (_goneLine != null && _siteLine != null) // null while the constructor is still building
            {
                Size wrap = new Size(Math.Max(1, _list.Width), 0);
                if (wrap != _goneLine.MaximumSize && IsHandleCreated && _goneRow.Parent != null)
                {
                    // The table sized its rows for the old wrap width while laying out; once that is
                    // over, again for the new one, so a wider window leaves no gaps above and below
                    // the list.
                    Control table = _goneRow.Parent;
                    BeginInvoke((MethodInvoker)delegate
                    {
                        if (!table.IsDisposed)
                        {
                            table.PerformLayout();
                        }
                    });
                }
                _goneLine.MaximumSize = wrap;
                _siteLine.MaximumSize = _goneLine.MaximumSize;
                if (_siteNote != null)
                {
                    _siteNote.MaximumSize = _goneLine.MaximumSize;
                }
            }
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

        // Test build only (vault-window-site-test): what the site checks show, one fact per line.
        internal bool TestChecking
        {
            get { return _checking; }
        }

        internal void TestCheckNow()
        {
            CheckNow();
        }

        internal void TestToggleGoneOnly()
        {
            _goneOnly = !_goneOnly;
            Fill();
        }

        internal string TestSiteReport()
        {
            System.Text.StringBuilder s = new System.Text.StringBuilder();
            s.AppendLine("weekly " + _weekly.Checked);
            s.AppendLine("check-now " + _checkNow.Enabled + " " + _checkNow.Text);
            s.AppendLine("site-line " + _siteLine.Text);
            s.AppendLine("gone-line " + (_goneRow.Visible ? _goneLine.Text : "-"));
            s.AppendLine("filter " + (_goneRow.Visible ? _goneFilter.Text : "-"));
            s.AppendLine("status " + _status.Text);
            foreach (ListViewItem item in _list.Items)
            {
                s.AppendLine("row " + item.SubItems[0].Text + "|" + item.SubItems[3].Text);
            }
            return s.ToString();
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
            // Shrinks back too: with GrowOnly a stretched button reports its stretched width as its
            // preferred width, and the button column would keep growing into the list.
            b.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            b.MinimumSize = new Size(88, 28);
            b.Margin = new Padding(0, 0, 0, 8);
            return b;
        }

        // The button column's holder: as wide as the buttons (plus a scroll bar when one is needed)
        // and as tall as its table cell, scrolling when the cell is shorter than the buttons.
        private sealed class ScrollColumn : Panel
        {
            private readonly Control _inner;
            private bool _scrolls;

            internal ScrollColumn(Control inner)
            {
                _inner = inner;
                AutoScroll = true;
                AutoSize = true;
                AutoSizeMode = AutoSizeMode.GrowAndShrink;
                inner.Location = Point.Empty;
                Controls.Add(inner);
            }

            public override Size GetPreferredSize(Size proposedSize)
            {
                Size inner = _inner.PreferredSize;
                return new Size(inner.Width + (_scrolls ? SystemInformation.VerticalScrollBarWidth : 0), inner.Height);
            }

            protected override void OnSizeChanged(EventArgs e)
            {
                base.OnSizeChanged(e);
                bool scrolls = Height < _inner.PreferredSize.Height;
                if (scrolls == _scrolls)
                {
                    return;
                }
                _scrolls = scrolls;
                // The table asks for the new width once its own layout is over.
                if (IsHandleCreated)
                {
                    BeginInvoke((MethodInvoker)delegate
                    {
                        if (!IsDisposed && Parent != null)
                        {
                            Parent.PerformLayout();
                        }
                    });
                }
            }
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
