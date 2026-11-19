namespace EpiSource.KeePass.Ekf.Plugin {
    public enum RememberPinMode {
        /// <summary>
        /// Enables the remember pin option of smartcard pin prompt (default).
        /// </summary>
        ENABLED,
        
        /// <summary>
        /// Disables the remember pin option of smartcard pin prompt.
        /// </summary>
        DISABLED,
        
        /// <summary>
        /// Disables the remember pin option of smartcard pin prompt. On KeePass start, any credentials previously
        /// stored by this plugin on the current host are deleted.
        /// </summary>
        DISABLED_CLEAR_ON_START
    }
}