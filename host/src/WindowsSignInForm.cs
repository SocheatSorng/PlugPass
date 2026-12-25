using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace PlugPass
{
    // "Sign in to Windows with this drive": runs elevated (the setup window starts it with a UAC
    // prompt). Turn on = check the Windows password with Windows, install the sign-in tile, enrol the
    // drive. Turn off = remove this drive's enrolment, and the tile when no drive uses it any more.
    internal sealed class WindowsSignInForm : Form
    {
        private const int ContentWidth = 440; // the widest button row; every state keeps this width

        private readonly string _root;
        private readonly string _user;
        private readonly Label _status;
        private readonly TextBox _password;
        private readonly Label _message;
        private readonly Button _turnOn;
        private readonly Button _turnOff;
        private readonly Button _turnOffAll;
        private readonly Label _passwordLabel;
        private readonly Label _pcsTitle;
        private readonly TableLayoutPanel _pcs;
        private readonly Label _warn;
        private List<string> _own = new List<string>(); // this PC's enrolments on the drive, as shown
        private bool _damaged; // the drive's list: Turn on asks before replacing it

        internal WindowsSignInForm(string root, string user)
        {
            _root = root;
            _user = user;
            Text = "PlugPass: Windows sign-in";
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(16);

            TableLayoutPanel layout = new TableLayoutPanel();
            layout.AutoSize = true;
            layout.ColumnCount = 1;
            layout.Dock = DockStyle.Fill;
            layout.Margin = Padding.Empty;
            layout.MinimumSize = new Size(ContentWidth, 0);

            Label title = NewLabel(root == null ? "Windows sign-in with PlugPass" : "Sign in to Windows with drive " + root.TrimEnd('\\'));
            title.Font = new Font("Segoe UI Semibold", 11f);
            title.Margin = new Padding(0, 0, 0, 12);
            layout.Controls.Add(title);
            layout.Controls.Add(NewLabel("With this drive plugged in, Windows signs in " + user
                + " without typing, also on the lock screen. Without the drive, your password works as always."));
            _status = NewLabel("");
            _status.Font = new Font("Segoe UI Semibold", 9f);
            _status.Margin = new Padding(0, 4, 0, 12);
            layout.Controls.Add(_status);

            // The PCs this drive signs in to, on the background of a list. UpdateState fills it.
            _pcsTitle = NewLabel("This drive signs in to:");
            _pcsTitle.Margin = new Padding(0, 0, 0, 4);
            layout.Controls.Add(_pcsTitle);
            _pcs = new TableLayoutPanel();
            _pcs.AutoSize = true;
            _pcs.ColumnCount = 2;
            _pcs.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            _pcs.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            _pcs.Dock = DockStyle.Fill;
            _pcs.BackColor = SystemColors.Window;
            _pcs.ForeColor = SystemColors.WindowText;
            _pcs.Padding = new Padding(8, 4, 8, 4);
            _pcs.Margin = new Padding(0, 0, 0, 8);
            _pcs.AccessibleName = "PCs this drive signs in to";
            layout.Controls.Add(_pcs);

            _warn = NewLabel("");
            _warn.ForeColor = Color.FromArgb(157, 93, 0);
            _warn.Margin = new Padding(0, 0, 0, 12);
            layout.Controls.Add(_warn);

            _passwordLabel = NewLabel("Windows password for " + user + ":");
            layout.Controls.Add(_passwordLabel);
            _password = new TextBox();
            _password.UseSystemPasswordChar = true;
            _password.Width = 260;
            _password.Margin = new Padding(0, 0, 0, 8);
            layout.Controls.Add(_password);

            // Keeps its line even when empty, so the window doesn't jump when a message appears.
            _message = NewLabel("");
            _message.ForeColor = Color.FromArgb(196, 43, 28);
            _message.Margin = Padding.Empty;
            layout.Controls.Add(_message);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = Padding.Empty;
            buttons.WrapContents = false; // one row, also when the left group takes room
            Button close = NewButton("Close");
            close.Click += delegate { Close(); };
            _turnOff = NewButton("Turn off");
            _turnOff.Click += delegate { TurnOff(); };
            _turnOn = NewButton("Turn on");
            _turnOn.Click += delegate { TurnOn(); };
            _turnOffAll = NewButton("Turn off for all drives");
            _turnOffAll.Click += delegate { TurnOffAll(); };
            PinForm.SameWidth(close, _turnOff, _turnOn);
            buttons.Controls.Add(close);
            buttons.Controls.Add(_turnOff);
            buttons.Controls.Add(_turnOn);
            // The lost-drive rescue on the row's left edge, apart from this drive's actions on the right
            // (as the new-vault window does). Same tab order as before.
            _turnOffAll.Margin = new Padding(0, 0, 16, 0);
            TableLayoutPanel row = new TableLayoutPanel();
            row.AutoSize = true;
            row.ColumnCount = 2;
            row.RowCount = 1;
            row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            row.Dock = DockStyle.Fill;
            row.Margin = new Padding(0, 16, 0, 0);
            row.Controls.Add(buttons, 1, 0);
            row.Controls.Add(_turnOffAll, 0, 0);
            layout.Controls.Add(row);

            Controls.Add(layout);
            AcceptButton = _turnOn;
            CancelButton = close;
            Shown += delegate
            {
                Activate();
                (_password.Visible ? (Control)_password : close).Focus(); // never on a Remove button
            };
            UpdateState();
        }

        private void UpdateState()
        {
            bool any = WindowsKey.AnyEnrolments() || TileInstaller.IsInstalled;
            _turnOffAll.Visible = any;
            _damaged = false;
            _own = new List<string>();
            if (_root == null)
            {
                ShowPcs(new List<WindowsPc>(), false);
                _status.Text = any ? "Windows sign-in is on for at least one drive." : "Windows sign-in is off.";
                AllowTurnOn(false);
                _turnOff.Visible = false;
                return;
            }
            bool on, rejected, full;
            WindowsKeyList.FileState state;
            List<WindowsPc> pcs;
            try
            {
                _own = WindowsKey.OwnIds(_root);
                on = _own.Count > 0 && TileInstaller.IsInstalled;
                rejected = on && WindowsKey.IsRejected(_root);
                full = !on && WindowsKey.IsFull(_root);
                state = WindowsKeyList.StateOf(_root);
                pcs = WindowsKey.ListPcs(_root);
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is UnauthorizedAccessException))
                {
                    throw;
                }
                // "Turn off for all drives" stays: it never needs the drive.
                _status.ForeColor = Color.FromArgb(157, 93, 0);
                _status.Text = "PlugPass can't read this drive. Close other programs that use it, or plug it in again. "
                    + "Then open this window again.";
                ShowPcs(new List<WindowsPc>(), false);
                AllowTurnOn(false);
                _turnOff.Visible = false;
                return;
            }
            _damaged = state == WindowsKeyList.FileState.Damaged;
            bool newer = state == WindowsKeyList.FileState.Newer;
            ShowPcs(pcs, !newer);
            AllowTurnOn(!newer && !full);
            // States that need the user to act get a warning colour; plain text otherwise.
            _status.ForeColor = rejected || newer || full || _damaged ? Color.FromArgb(157, 93, 0) : SystemColors.ControlText;
            _status.Text = newer ? "This drive's list of PCs was made by a newer PlugPass. Update PlugPass on this PC."
                : full ? "Windows sign-in is off on this PC for this drive. It already signs in to " + WindowsKeyList.MaxEntries
                    + " PCs. Remove one first."
                : _damaged && !on ? "This drive's list of PCs is damaged, so it can't sign in to Windows. Turn it on again to start a new list."
                : !on ? "Windows sign-in is off on this PC for this drive."
                : rejected
                    ? "Windows rejected the saved password (did you change it?). Type your current password and click Update."
                    : "Windows sign-in is ON for this drive.";
            _turnOn.Text = on ? "Update" : "Turn on";
            _turnOff.Visible = on;
        }

        private void AllowTurnOn(bool allow)
        {
            _passwordLabel.Visible = allow;
            _password.Visible = allow;
            _turnOn.Visible = allow;
            AcceptButton = allow ? _turnOn : null;
        }

        // One line per PC: the name, then "(this PC)" or a Remove button in a column of its own, so a name
        // on the drive can't pass for this PC.
        private void ShowPcs(List<WindowsPc> pcs, bool canTurnOn)
        {
            _pcs.SuspendLayout();
            while (_pcs.Controls.Count > 0)
            {
                _pcs.Controls[0].Dispose(); // also takes it out of the list
            }
            _pcs.RowStyles.Clear();
            _pcs.RowCount = pcs.Count;
            for (int i = 0; i < pcs.Count; i++)
            {
                WindowsPc pc = pcs[i];
                _pcs.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                Label name = NewLabel(pc.Name);
                name.Anchor = AnchorStyles.Left;
                name.Margin = new Padding(0, 4, 16, 3); // as high as a line with a button
                _pcs.Controls.Add(name, 0, i);
                if (pc.ThisPc)
                {
                    Label mine = NewLabel("(this PC)");
                    mine.ForeColor = SystemColors.GrayText; // PlugPass' own note, unlike the name
                    mine.Anchor = AnchorStyles.Right;
                    mine.Margin = new Padding(0, 4, 0, 3);
                    _pcs.Controls.Add(mine, 1, i);
                }
                else
                {
                    Button remove = NewButton("Remove...");
                    remove.AccessibleName = "Remove " + pc.Name;
                    remove.AutoSize = false;
                    remove.MinimumSize = Size.Empty;
                    remove.Size = new Size(88, 24); // lower than the window's own buttons: 8 PCs must fit the screen
                    remove.UseVisualStyleBackColor = true; // a normal button, not the list's white
                    remove.Margin = new Padding(0, 2, 0, 2);
                    // After the click is over: removing rebuilds this list, the button included.
                    remove.Click += delegate { BeginInvoke(new Action(delegate { RemovePc(pc); })); };
                    _pcs.Controls.Add(remove, 1, i);
                }
            }
            _pcs.ResumeLayout();
            _pcs.Visible = pcs.Count > 0;
            _pcsTitle.Visible = pcs.Count > 0;
            _warn.Text = (pcs.Count == 0 && !canTurnOn ? "" : pcs.Count > 0 ? "Anyone who has this drive can sign in to every PC in this list. Keep it safe.\n"
                    : "Anyone who has this drive will be able to sign in to this PC as " + _user + ". Keep it safe.\n")
                + "Lost a drive? Click \"Turn off for all drives\" on each PC it signs in to: works without any drive.";
        }

        // Takes another PC off this drive. Nothing changes on this PC.
        private void RemovePc(WindowsPc pc)
        {
            if (!Ask("This drive will no longer sign in to " + pc.Name + ". If someone may have a copy of this drive, "
                + "also click \"Turn off for all drives\" on that PC.", MessageBoxIcon.Warning))
            {
                return;
            }
            string problem = "";
            try
            {
                Cursor = Cursors.WaitCursor;
                WindowsKey.RemoveOtherPc(_root, pc.Id);
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is System.Security.SecurityException))
                {
                    throw;
                }
                problem = "Couldn't remove it: " + ex.Message;
            }
            finally
            {
                Cursor = Cursors.Default;
            }
            _message.Text = problem;
            UpdateState();
        }

        private bool Ask(string question, MessageBoxIcon icon)
        {
#if TESTHOOKS
            if (TestAnswer != null)
            {
                return TestAnswer(question);
            }
#endif
            return MessageBox.Show(this, question, "PlugPass", MessageBoxButtons.OKCancel, icon,
                MessageBoxDefaultButton.Button2) == DialogResult.OK;
        }

        private bool PasswordIsCorrect(string password)
        {
#if TESTHOOKS
            if (TestAnswer != null)
            {
                return password == "fake-password";
            }
#endif
            return WindowsKey.PasswordIsCorrect(_user, password);
        }

        // Lost a drive: removes this PC's halves of every enrolment and the sign-in tile.
        private void TurnOffAll()
        {
            if (!Ask("Turn off Windows sign-in with every PlugPass drive on this PC? "
                    + "A lost drive can't sign in after this. You can turn it on again for a drive you have.",
                    MessageBoxIcon.Warning))
            {
                return;
            }
            try
            {
                Cursor = Cursors.WaitCursor;
                WindowsKey.RemoveAll(_root);
                TileInstaller.Uninstall();
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException))
                {
                    throw;
                }
                _message.Text = "Couldn't turn it off: " + ex.Message;
                return;
            }
            finally
            {
                Cursor = Cursors.Default;
            }
            _message.Text = "";
            UpdateState();
        }

        private void TurnOn()
        {
            string password = _password.Text;
            if (!PasswordIsCorrect(password))
            {
                _message.Text = "That isn't the Windows password for " + _user + ".";
                return;
            }
            if (_damaged && !Ask("This drive's list of PCs is damaged. PlugPass will start a new list: turn Windows sign-in on "
                + "again on your other PCs that use this drive. If someone may have an old copy of this drive, cancel and click "
                + "\"Turn off for all drives\" first.", MessageBoxIcon.Warning))
            {
                return;
            }
            try
            {
                Cursor = Cursors.WaitCursor;
                TileInstaller.Install();
                WindowsKey.Enrol(_root, _user, password, _damaged);
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is System.Security.SecurityException))
                {
                    throw;
                }
                _message.Text = "Couldn't turn it on: " + ex.Message;
                return;
            }
            finally
            {
                Cursor = Cursors.Default;
                _password.Clear();
            }
            _message.Text = "";
            UpdateState();
#if TESTHOOKS
            if (TestAnswer != null)
            {
                return;
            }
#endif
            MessageBox.Show(this, "Done. To try it, lock your PC (Win+L) with the drive plugged in: it should unlock by itself. "
                + "Your password keeps working in any case.", "PlugPass", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void TurnOff()
        {
            string problem = "";
            try
            {
                Cursor = Cursors.WaitCursor;
                try
                {
                    WindowsKey.Remove(_root, _own);
                }
                catch (KeyLeftOnDriveException ex)
                {
                    problem = ex.Message; // off on this PC all the same, so carry on
                }
                if (!WindowsKey.AnyEnrolments())
                {
                    TileInstaller.Uninstall();
                }
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException))
                {
                    throw;
                }
                _message.Text = "Couldn't turn it off: " + ex.Message;
                return;
            }
            finally
            {
                Cursor = Cursors.Default;
            }
            _message.Text = problem;
            UpdateState();
        }

#if TESTHOOKS
        // Test build only: answers the window's questions instead of a message box, and accepts only the
        // tests' fake password.
        internal Func<string, bool> TestAnswer;

        // "turn-on <password>", "turn-off", "turn-off-all" or "remove <n>": a real click on that button.
        internal void TestStep(string step)
        {
            string[] parts = step.Split(new[] { ' ' }, 2);
            if (parts[0] == "turn-on")
            {
                _password.Text = parts[1];
                _turnOn.PerformClick();
            }
            else if (parts[0] == "remove")
            {
                ((Button)_pcs.GetControlFromPosition(1, int.Parse(parts[1]) - 1)).PerformClick();
            }
            else
            {
                (parts[0] == "turn-off" ? _turnOff : _turnOffAll).PerformClick();
            }
        }

        // What the window shows now.
        internal Dictionary<string, object> TestReport()
        {
            List<object> pcs = new List<object>();
            for (int i = 0; _pcs.Visible && i < _pcs.RowCount; i++)
            {
                Control side = _pcs.GetControlFromPosition(1, i);
                pcs.Add(new Dictionary<string, object> { { "name", _pcs.GetControlFromPosition(0, i).Text },
                    { "thisPc", side.Text == "(this PC)" }, { "remove", side is Button } });
            }
            return new Dictionary<string, object> { { "status", _status.Text }, { "message", _message.Text }, { "warning", _warn.Text },
                { "pcs", pcs }, { "turnOn", _turnOn.Visible && _password.Visible ? _turnOn.Text : null },
                { "turnOff", _turnOff.Visible }, { "turnOffAll", _turnOffAll.Visible }, { "tile", TileInstaller.IsInstalled },
                { "focus", ActiveControl == _password ? "password" : ActiveControl == null ? "" : ActiveControl.Text } };
        }
#endif

        private static Label NewLabel(string text)
        {
            Label l = new Label();
            l.AutoSize = true;
            l.MaximumSize = new Size(ContentWidth, 0);
            l.UseMnemonic = false; // "&" in a user or PC name is an "&"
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

        internal static int Run(string root, string user)
        {
            Application.EnableVisualStyles();
            Application.Run(new WindowsSignInForm(root, user));
            return 0;
        }
    }
}
