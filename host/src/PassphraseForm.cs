using System;
using System.Drawing;
using System.Windows.Forms;

namespace PlugPass
{
    // The vault passphrase, typed in the helper's own window, never in a web page. Shown when this PC
    // can't use the drive's PIN for the saved logins (the drive was set up on another PC, or its key
    // was erased). After wrong tries, Open stays disabled for the wait the helper asked for.
    internal sealed class PassphraseForm : Form
    {
        private readonly TextBox _passphrase;
        private readonly Label _error;
        private readonly Button _open;
        private readonly Timer _timer;
        private readonly string _openText;
        private DateTime _openAt;
        private bool _accepted;

        internal PassphraseForm(PassphraseQuestion q)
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

            Label title = NewLabel(q.Host == null ? "Open your saved logins?" : "Open your saved logins for " + q.Host + "?", 12);
            title.Font = new Font("Segoe UI Semibold", 11f);
            layout.Controls.Add(title);
            string drive = string.IsNullOrEmpty(q.Drive) ? "this drive" : "drive " + q.Drive.TrimEnd('\\');
            // Why, then the safety check on its own line so it isn't lost, then the field's own label.
            layout.Controls.Add(NewLabel("This PC can't use your PlugPass PIN for the saved logins on " + drive
                + " (it was set up on another PC, or its key was erased).", 8));
            layout.Controls.Add(NewLabel("Only continue if you clicked PlugPass yourself.", 16));
            layout.Controls.Add(NewLabel("Enter the vault passphrase:", 4));

            _passphrase = new TextBox();
            _passphrase.UseSystemPasswordChar = true;
            _passphrase.MaxLength = Passphrase.MaxLength;
            _passphrase.Width = 320;
            _passphrase.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            _passphrase.Margin = Padding.Empty;
            layout.Controls.Add(_passphrase);

            _error = NewLabel(q.Error ?? "", 0);
            _error.Margin = new Padding(0, 8, 0, 0);
            _error.ForeColor = Color.FromArgb(196, 43, 28);
            _error.Visible = !string.IsNullOrEmpty(q.Error);
            layout.Controls.Add(_error);

            FlowLayoutPanel buttons = new FlowLayoutPanel();
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Dock = DockStyle.Fill;
            buttons.Margin = new Padding(0, 16, 0, 0);
            buttons.Padding = Padding.Empty;
            Button cancel = NewButton("Cancel");
            cancel.Click += delegate { Close(); };
            _openText = "Open";
            _open = NewButton(_openText);
            _open.Click += delegate
            {
                if (DateTime.UtcNow < _openAt)
                {
                    return;
                }
                if (_passphrase.Text.Length < Passphrase.MinLength)
                {
                    // Too short to be the passphrase: say so without spending a try.
                    _error.Text = "Your passphrase has at least " + Passphrase.MinLength + " characters.";
                    _error.Visible = true;
                    _passphrase.Focus();
                    return;
                }
                _accepted = true;
                Close();
            };
            PinForm.SameWidth(_open, cancel);
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(_open);
            layout.Controls.Add(buttons);

            Controls.Add(layout);
            AcceptButton = _open;
            CancelButton = cancel;

            _openAt = DateTime.UtcNow.AddSeconds(Math.Max(0, q.WaitSeconds));
            _timer = new Timer();
            _timer.Interval = 250;
            _timer.Tick += delegate { UpdateWait(); };
            UpdateWait();
            if (q.WaitSeconds > 0)
            {
                _timer.Start();
            }
            Shown += delegate { Activate(); _passphrase.Focus(); };
            FormClosed += delegate { _timer.Stop(); _timer.Dispose(); };
        }

        internal bool Accepted
        {
            get { return _accepted; }
        }

        internal string Typed
        {
            get { return _passphrase.Text; }
        }

        private void UpdateWait()
        {
            int left = (int)Math.Ceiling((_openAt - DateTime.UtcNow).TotalSeconds);
            if (left > 0)
            {
                _open.Enabled = false;
                _open.Text = "Wait " + left + " s";
            }
            else
            {
                _open.Enabled = true;
                _open.Text = _openText;
                _timer.Stop();
            }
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
