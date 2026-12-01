using System;
using System.Drawing;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Windows.Forms;

using EpiSource.KeePass.Ekf.Crypto.Windows;
using EpiSource.KeePass.Ekf.Plugin;

using Episource.KeePass.EKF.Resources;

using EpiSource.KeePass.Ekf.UI.Util;
using EpiSource.KeePass.Ekf.Util;

using KeePass.UI;

using ContentAlignment = System.Drawing.ContentAlignment;

namespace EpiSource.KeePass.Ekf.UI {
    public sealed partial class EditEncryptedKeyFileDialogFactory {
        private partial class EditEncryptedKeyFileDialog : Form, IGwmWindow {
            private const FontStyle actionFont = FontStyle.Bold;
            
            private static readonly string noChangeCaption = Strings.EditEncryptedKeyFileDialog_KeyActionNoChange;
            private static readonly string newKeyAction = Strings.EditEncryptedKeyFileDialog_KeyActionAuthorize;
            private static readonly string delKeyAction = Strings.EditEncryptedKeyFileDialog_KeyActionUnauthorize;
            
            private readonly TableLayoutPanel layout = new TableLayoutPanel();
            private readonly CustomListViewEx keyListView = new CustomListViewEx();

            private TextBox txtKeySource;

            private Label lblValidationError;
            private CheckBox chkAnyKeyUsage;
            private Button btnOk;

            // ReSharper disable once InconsistentNaming
            private void InitializeUI() {
                this.SuspendLayout();

                this.AutoSize = true;
                this.AutoScaleMode = UIConstants.AutoScaleMode;
                this.AutoScaleDimensions = UIConstants.AutoScaleDimensions;
                this.Padding = new Padding(12);
                this.MinimumSize = new Size(520, 150);
                this.Size = new Size(this.MinimumSize.Width, 300); // width autosized depending on content
                this.Text = SmartcardEncryptedKeyProvider.ProviderName;

                this.layout.Top = 0;
                this.layout.Left = 0;
                this.layout.AutoSize = true;
                this.layout.AutoSizeMode = AutoSizeMode.GrowAndShrink;
                this.layout.Dock = DockStyle.Fill;
                this.layout.ColumnCount = 5;
                this.layout.RowCount = 6;
                this.layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
                this.layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, width: 100.0f));
                this.layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
                this.layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
                this.layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
                this.layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                this.layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                this.layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                this.layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                this.layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                this.layout.RowStyles.Add(new RowStyle(SizeType.Percent, height: 100.0f));
                this.layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                this.Controls.Add(this.layout);

                this.InitializeTopBar();
                //this.InitializeSeparator();
                this.InitializeKeyList();
                this.InitializeDialogButtons();

                this.OnContentChanged();
                this.ResumeLayout();
            }

            private void InitializeTopBar() {
                var lblDb = new Label {
                    Text = Strings.EditEncryptedKeyFileDialog_LabelDatabase,
                    AutoSize = true,
                    Anchor = AnchorStyles.Left | AnchorStyles.Top | AnchorStyles.Bottom,
                    TextAlign = ContentAlignment.MiddleLeft
                };
                this.layout.Controls.Add(lblDb, column: 0, row: 0);

                var dbPathWithEkfHint = this.dbPath.Path + " (" +
                    (this.currentStore != null && this.storePrecedence != this.currentStore
                    ? (FormatStore(this.currentStore.Value) + " 🠊 ") : "") +
                    FormatStore(this.storePrecedence) + ")";
                var txtDb = new TextBox {
                    ReadOnly = true,
                    Text = dbPathWithEkfHint,
                    AutoSize = true,
                    Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top | AnchorStyles.Bottom,
                    TabStop = false
                };
                this.layout.Controls.Add(txtDb, column: 1, row: 0);
                this.layout.SetColumnSpan(txtDb, value: 4);

                var lblKeySource = new Label {
                    Text = Strings.EditEncryptedKeyFileDialog_LabelKeySource,
                    AutoSize = true,
                    Anchor = AnchorStyles.Left | AnchorStyles.Top | AnchorStyles.Bottom,
                    TextAlign = ContentAlignment.MiddleLeft
                };
                this.layout.Controls.Add(lblKeySource, column: 0, row: 1);

                this.txtKeySource = new TextBox {
                    ReadOnly = true,
                    AutoSize = true,
                    Anchor = AnchorStyles.Left | AnchorStyles.Right,
                    TabStop = false
                };

                this.layout.Controls.Add(this.txtKeySource, column: 1, row: 1);
                this.layout.SetColumnSpan(this.txtKeySource, value: 3);

                // TODO: SplitButtonEx currently supports windows only! DropDown not shown on other platforms.
                var btnExport = new SplitButtonEx {
                    Text = Strings.EditEncryptedKeyFileDialog_ButtonExport,
                    AutoSize = true,
                    AutoSizeMode = AutoSizeMode.GrowOnly,
                    Height = UIConstants.DefaultButtonHeight,
                    Width = UIConstants.DefaultButtonWidth,
                    UseVisualStyleBackColor = true,
                    SplitDropDownMenu = new CustomContextMenuStripEx()
                };
                btnExport.Click += (sender, args) => this.ExportKey();

                var btnActiveKey = new ToolStripMenuItem(Strings.EditEncryptedKeyFileDialog_ButtonSelectActiveDbKeyFile);
                btnActiveKey.Enabled = this.permitNewKey && this.activeDbKey != null;
                btnActiveKey.Click += (sender, args) => this.RevertToActiveKey();
                btnExport.SplitDropDownMenu.Items.Add(btnActiveKey);

                var btnRandomKey = new ToolStripMenuItem(Strings.EditEncryptedKeyFileDialog_ButtonGenerateRandomKey);
                btnRandomKey.Enabled = this.permitNewKey;
                btnRandomKey.Click += (sender, args) => this.GenerateRandomKey();
                btnExport.SplitDropDownMenu.Items.Add(btnRandomKey);

                var btnImportKey = new ToolStripMenuItem(Strings.EditEncryptedKeyFileDialog_ButtonImportKey);
                btnImportKey.Enabled = this.permitNewKey;
                btnImportKey.Click += (sender, args) => this.ImportKey();
                btnExport.SplitDropDownMenu.Items.Add(btnImportKey);

                this.layout.Controls.Add(btnExport, 4, 1);

                if (this.warnUntrustedAuthCandidates) {
                    var lblWarning = new Label {
                        Text = Strings.EditEncryptedKeyFileDialog_WarningUntrustedCertsDisabled,
                        AutoSize = true,
                        Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top | AnchorStyles.Bottom,
                        TextAlign = ContentAlignment.MiddleLeft,
                        BackColor = Color.Gold,
                        Padding = new Padding(3)
                    };
                    this.layout.Controls.Add(lblWarning, column: 0, row: 2);
                    this.layout.SetColumnSpan(lblWarning, this.layout.ColumnCount);
                }
            }

            // ReSharper disable once UnusedMember.Local
            private void InitializeSeparator() {
                var hLine = new Label {
                    AutoSize = false,
                    Height = 2,
                    BorderStyle = BorderStyle.Fixed3D,
                    Anchor = AnchorStyles.Left | AnchorStyles.Right
                };
                this.layout.Controls.Add(hLine, column: 0, row: 3);
                this.layout.SetColumnSpan(hLine, this.layout.ColumnCount);
            }

            private void InitializeDialogButtons() {
                this.lblValidationError = new Label {
                    AutoSize = true,
                    ForeColor = SystemColors.GrayText,
                    TabStop = false,
                    Anchor = AnchorStyles.Left
                };
                this.layout.Controls.Add(this.lblValidationError, column: 0, row: 6);
                this.layout.SetColumnSpan(this.lblValidationError, value: 2);

                this.chkAnyKeyUsage = new CheckBox {
                    Text = Strings.EditEncryptedKeyFileDialog_CheckBoxShowOtherUsage,
                    AutoSize = true,
                    Anchor = AnchorStyles.Left,
                    TextAlign = ContentAlignment.MiddleLeft
                };
                this.chkAnyKeyUsage.CheckedChanged += (sender, args) => {
                    this.RefreshKeyListView();
                };
                this.layout.Controls.Add(this.chkAnyKeyUsage, column: 2, row: 6);

                this.btnOk = new Button {
                    Text = Strings.AnyUI_ButtonOK,
                    DialogResult = DialogResult.OK,
                    Height = UIConstants.DefaultButtonHeight,
                    Width = UIConstants.DefaultButtonWidth,
                    TabIndex = 0
                };
                this.layout.Controls.Add(this.btnOk, column: 3, row: 6);
                this.AcceptButton = this.btnOk;

                var btnCancel = new Button {
                    Text = Strings.AnyUI_ButtonCancel,
                    DialogResult = DialogResult.Cancel,
                    Height = UIConstants.DefaultButtonHeight,
                    Width = UIConstants.DefaultButtonWidth,
                    TabIndex = 1
                };
                this.layout.Controls.Add(btnCancel, column: 4, row: 6);
                this.CancelButton = btnCancel;
            }

            private static string FormatStore(EkfStorePrecedence store) {
                return store == EkfStorePrecedence.EXTERNAL
                    ? Strings.EditEncryptedKeyFileDialog_HintExternalEkf
                    : Strings.EditEncryptedKeyFileDialog_HintEmbeddedEkf;
            }

            private void InitializeKeyList() {
                this.keyListView.Dock = DockStyle.Fill;
                this.keyListView.AutoSize = true;
                this.keyListView.FullRowSelect = true;
                this.keyListView.CheckBoxes = true;
                this.keyListView.View = View.Details;
                this.keyListView.HeaderStyle = ColumnHeaderStyle.Nonclickable;
                this.keyListView.ShowItemToolTips = false;
                this.keyListView.TabIndex = 4;

                // width "-2" -> auto size respecting header width
                const int autoSizeHeader = -2;
                this.keyListView.Columns.Add(Strings.EditEncryptedKeyFileDialog_ColumnChange, autoSizeHeader);
                this.keyListView.Columns.Add(Strings.EditEncryptedKeyFileDialog_ColumnState, autoSizeHeader);
                this.keyListView.Columns.Add(Strings.EditEncryptedKeyFileDialog_ColumnSubject, autoSizeHeader);
                this.keyListView.Columns.Add(Strings.EditEncryptedKeyFileDialog_ColumnSerial, autoSizeHeader);
                this.keyListView.Columns.Add(Strings.EditEncryptedKeyFileDialog_ColumnAlgorithm, autoSizeHeader);
                this.keyListView.Columns.Add(Strings.EditEncryptedKeyFileDialog_ColumnProvider, autoSizeHeader);

                UIUtil.SetExplorerTheme(this.keyListView, false);
                this.layout.Controls.Add(this.keyListView, 0, 5);
                this.layout.SetColumnSpan(this.keyListView, this.layout.ColumnCount);

                // Add every possible change/state value for proper sizing
                // Dummy items will be deleted after size has been calculated (form load event)
                this.keyListView.Items.Add(newKeyAction).Font = new Font(this.keyListView.Font, actionFont);
                this.keyListView.Items.Add(delKeyAction).Font = new Font(this.keyListView.Font, actionFont);
                this.keyListView.Items.Add(noChangeCaption);

                // prevent changing column width
                this.keyListView.ColumnWidthChanging += (sender, args) => {
                    args.Cancel = true;
                    args.NewWidth = this.keyListView.Columns[args.ColumnIndex].Width;
                };

                // don't highlight selection
                this.keyListView.ItemSelectionChanged += (sender, args) => {
                    if (args.IsSelected) {
                        args.Item.Selected = false;
                    }
                };

                // check on click
                this.keyListView.MouseClick += (sender, args) => {
                    var hitTest = this.keyListView.HitTest(args.Location);
                    if (hitTest.Item != null && hitTest.Location != ListViewHitTestLocations.StateImage) {
                        hitTest.Item.Checked = !hitTest.Item.Checked;
                    }
                };

                // handle state change of checkbox
                this.keyListView.ItemCheck += (sender, args) => {
                    var item = this.keyListView.Items[args.Index];
                    var model = (KeyPairModel) item.Tag;
                    model.NextAuthorization = args.NewValue == CheckState.Checked ?
                        KeyPairModel.Authorization.Authorized : KeyPairModel.Authorization.Rejected;

                    this.UpdateItemAction(item);

                    this.OnContentChanged();
                };

                // show tooltip for all columns
                ToolTip listViewTooltip = null;
                this.keyListView.MouseMove += (sender, args) => {
                    var hitTest = this.keyListView.HitTest(args.Location);
                    if (listViewTooltip != null) {
                        if (hitTest == null || hitTest.Item == null || hitTest.Item != listViewTooltip.Tag) {
                            listViewTooltip.Hide(this.keyListView);
                            listViewTooltip.RemoveAll();
                            listViewTooltip.Dispose();
                            listViewTooltip = null;
                        }
                    } else if (hitTest.Item != null) {
                        listViewTooltip = new ToolTip {
                            Tag = hitTest.Item,
                            Active = true,
                            ShowAlways = true
                        };
                        listViewTooltip.SetToolTip(this.keyListView, hitTest.Item.ToolTipText);
                    }
                };

                // make sure the last columns spans all the remaining width
                this.Resize += (sender, args) => {
                    if (this.keyListView.Columns.Count == 0) {
                        return;
                    }
                    
                    // -2: auto size using header and content & last column stretches
                    this.keyListView.Columns[this.keyListView.Columns.Count - 1].Width = -2;
                };

                this.Load += (sender, args) => {
                    // remove dummy items used for autosizing
                    for (var i = this.keyListView.Items.Count - 1; i >= 0; --i) {
                        var item = this.keyListView.Items[i];
                        if (item.Tag == null) { // dummy for width calculation
                            this.keyListView.Items.Remove(item);
                        }
                    }

                    // autosize width depending on content
                    var wantedSize = this.keyListView.Columns.OfType<ColumnHeader>().Sum(c => c.Width);
                    var maxDelta = Math.Max(0, UIConstants.MaxAutoWidth - this.Width);
                    this.Width += Math.Min(maxDelta,
                        wantedSize - this.keyListView.Width + 3 * SystemInformation.VerticalScrollBarWidth / 2);
                };
            }

            private void OnContentChanged() {
                this.txtKeySource.Text = this.DescribeKeySource();
                this.btnOk.Enabled = this.ValidateInput();
                if (this.btnOk.Enabled) {
                    this.lblValidationError.Text = "";
                }
            }

            private void ShowValidationError(string message) {
                this.lblValidationError.Text = message;
            }

            private void RefreshKeyListView() {
                this.keyListView.BeginUpdate();
                
                var changedAuthorizations = this.keyListView.ItemTags<KeyPairModel>()
                    .Where(kpm => kpm.CurrentAuthorization != kpm.NextAuthorization)
                    .ToDictionary(kpm => kpm.KeyPair.Certificate.Thumbprint, kpm => kpm.NextAuthorization);
                this.keyListView.Items.Clear();
                this.keyListView.AutoResizeColumns(ColumnHeaderAutoResizeStyle.None);
                this.keyListView.AutoResizeColumns(ColumnHeaderAutoResizeStyle.None);

                this.updatingKeyPairProvider.KeyPairProvider.GetAvailableKeyPairs()
                    .OrderBy(m => String.IsNullOrWhiteSpace(m.KeyPair.Certificate.Subject))
                    .ThenBy(m => m.KeyPair.Certificate.Subject)
                    .ThenBy(m => m.KeyPair.Certificate.SerialNumber)
                    .ForEach(m => {
                        var thumbprint = m.KeyPair.Certificate.Thumbprint;
                        KeyPairModel.Authorization authorization;
                        if (changedAuthorizations.TryGetValue(thumbprint, out authorization)) {
                            m.NextAuthorization = authorization;
                        } else if (this.warnUntrustedAuthCandidates && m.Provider == KeyPairModel.KeyProvider.EkfAuthorizationList) {
                            // This key-pair was read from an untrusted EKF file and is not available locally:
                            // The unencrypted content of an external EKF file can be tampered with. In contrast,
                            // the content of an embedded EKF file (default starting from plugin version v4.1.0)
                            // loaded from a fully unlocked database is protected against such modifications by
                            // the KeePass header HMAC.
                            // A malicious entry in the authorization list of an external EKF file can't be used
                            // to decrypt the key file, but it could fool the user to authorize it on next update
                            // of the authorization list. 
                            // => warn the user about untrusted key-pairs and don't authorize them per default
                            m.NextAuthorization = KeyPairModel.Authorization.Rejected;
                        }
                        
                        if (!this.chkAnyKeyUsage.Checked 
                                && m.NextAuthorization != KeyPairModel.Authorization.Authorized
                                && m.NextAuthorization == m.CurrentAuthorization
                                && !m.KeyPair.Certificate.AllowsKeyUsageAnyOf(
                                    X509KeyUsageFlags.DataEncipherment, X509KeyUsageFlags.KeyAgreement, X509KeyUsageFlags.KeyEncipherment)) {
                            return;
                        }
                        
                        var item = new ListViewItem(noChangeCaption);
                        item.UseItemStyleForSubItems = false;
                        item.Tag = m;
                        item.Checked = m.NextAuthorization == KeyPairModel.Authorization.Authorized;
                        
                        this.UpdateItemAction(item);
                        
                        var cert = m.KeyPair.Certificate;
                        item.SubItems.Add(m.DescribePrivateKeyState());
                        item.SubItems.Add(cert.Subject);
                        item.SubItems.Add(cert.SerialNumber);
                        item.SubItems.Add(cert.PublicKey.Oid.FriendlyName);
                        item.SubItems.Add(m.ProviderName);
                        item.ToolTipText = string.Format(Strings.Culture, Strings.EditEncryptedKeyFileDialog_LabelThumbprint, cert.Thumbprint);
                
                        this.keyListView.Items.Add(item);
                    });
                
                // autosize (inbetween Begin/End Update for much better performance!)
                this.keyListView.AutoResizeColumns(ColumnHeaderAutoResizeStyle.ColumnContent);
                this.keyListView.AutoResizeColumns(ColumnHeaderAutoResizeStyle.HeaderSize);
                
                this.keyListView.EndUpdate();
                this.ValidateInput();
            }

            private void UpdateItemAction(ListViewItem item) {
                var model = (KeyPairModel) item.Tag;
                if (model.CurrentAuthorization != model.NextAuthorization) {
                    item.Font = new Font(item.Font, actionFont);

                    if (model.NextAuthorization == KeyPairModel.Authorization.Authorized) {
                        item.Text = newKeyAction;
                    } else {
                        item.Text = delKeyAction;
                    }
                } else {
                    item.Font = null;
                    item.Text = noChangeCaption;
                }
            }

            protected override void OnShown(EventArgs e) {
                base.OnShown(e);

                GlobalWindowManager.AddWindow(this, this);
                
                this.updatingKeyPairProvider.StartUpdates();
            }

            protected override void OnClosed(EventArgs e) {
                base.OnClosed(e);

                GlobalWindowManager.RemoveWindow(this);
                
                this.updatingKeyPairProvider.Dispose();
            }

            bool IGwmWindow.CanCloseWithoutDataLoss { get { return false; } }

        }
    }
}