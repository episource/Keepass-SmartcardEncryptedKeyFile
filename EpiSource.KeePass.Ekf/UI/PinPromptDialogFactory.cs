using System.Windows.Forms;

using EpiSource.KeePass.Ekf.Plugin;

namespace EpiSource.KeePass.Ekf.UI {
    public sealed partial class PinPromptDialogFactory {
        
        private readonly RememberPinMode rememberPinMode;

        public PinPromptDialogFactory(PluginConfiguration configuration) {
            this.rememberPinMode = configuration.RememberPinMode;
        }
        
        public PinPromptDialogResult ShowDialog(Form owner = null, string description = "", bool isRetry = false) {
            var pinPromptDialog = new PinPromptDialog(owner, description, isRetry, this.rememberPinMode);
            pinPromptDialog.ShowDialog();
            return pinPromptDialog.result;
        }
    }
}