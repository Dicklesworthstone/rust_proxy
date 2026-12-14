use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use owo_colors::OwoColorize;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

// =============================================================================
// Shell Detection
// =============================================================================

/// Supported shell types for completion installation.
#[allow(dead_code)]
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    /// GNU Bash shell
    Bash,
    /// Z shell
    Zsh,
    /// Fish shell
    Fish,
    /// PowerShell (Windows/cross-platform)
    PowerShell,
    /// Elvish shell
    Elvish,
    /// Unknown or unsupported shell
    Unknown,
}

#[allow(dead_code)]
impl Shell {
    /// Returns the canonical name of the shell.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::PowerShell => "powershell",
            Self::Elvish => "elvish",
            Self::Unknown => "unknown",
        }
    }

    /// Returns a human-readable display name for the shell.
    #[must_use]
    pub const fn display_name(&self) -> &'static str {
        match self {
            Self::Bash => "Bash",
            Self::Zsh => "Zsh",
            Self::Fish => "Fish",
            Self::PowerShell => "PowerShell",
            Self::Elvish => "Elvish",
            Self::Unknown => "Unknown",
        }
    }

    /// Returns true if this is a known, supported shell.
    #[must_use]
    pub const fn is_known(&self) -> bool {
        !matches!(self, Self::Unknown)
    }

    /// Convert to clap_complete::Shell if supported.
    #[must_use]
    pub fn to_clap_shell(self) -> Option<clap_complete::Shell> {
        match self {
            Self::Bash => Some(clap_complete::Shell::Bash),
            Self::Zsh => Some(clap_complete::Shell::Zsh),
            Self::Fish => Some(clap_complete::Shell::Fish),
            Self::PowerShell => Some(clap_complete::Shell::PowerShell),
            Self::Elvish => Some(clap_complete::Shell::Elvish),
            Self::Unknown => None,
        }
    }

    /// Returns the standard installation path for completions for this shell.
    ///
    /// Respects XDG_DATA_HOME and XDG_CONFIG_HOME environment variables where applicable.
    ///
    /// # Paths by shell
    ///
    /// - **Bash**: `$XDG_DATA_HOME/bash-completion/completions/rust_proxy`
    ///   (defaults to `~/.local/share/bash-completion/completions/rust_proxy`)
    /// - **Zsh**: `~/.zsh/completions/_rust_proxy`
    /// - **Fish**: `$XDG_CONFIG_HOME/fish/completions/rust_proxy.fish`
    ///   (defaults to `~/.config/fish/completions/rust_proxy.fish`)
    /// - **PowerShell**: `~/.config/powershell/completions/rust_proxy.ps1`
    /// - **Elvish**: `~/.config/elvish/lib/rust_proxy.elv`
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The home directory cannot be determined
    /// - The shell is `Shell::Unknown`
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use rust_proxy::util::Shell;
    ///
    /// let path = Shell::Bash.completion_path()?;
    /// println!("Install bash completions to: {}", path.display());
    /// ```
    pub fn completion_path(self) -> Result<PathBuf> {
        let base_dirs = directories::BaseDirs::new()
            .ok_or_else(|| anyhow::anyhow!("Could not determine home directory"))?;
        let home = base_dirs.home_dir();

        match self {
            Self::Bash => {
                // XDG spec: ~/.local/share/bash-completion/completions/
                let xdg_data = base_dirs.data_dir();
                Ok(xdg_data
                    .join("bash-completion")
                    .join("completions")
                    .join("rust_proxy"))
            }
            Self::Zsh => {
                // Standard user completions directory
                // Note: User should ensure ~/.zsh/completions is in fpath
                Ok(home.join(".zsh").join("completions").join("_rust_proxy"))
            }
            Self::Fish => {
                // Fish XDG: ~/.config/fish/completions/
                let xdg_config = base_dirs.config_dir();
                Ok(xdg_config
                    .join("fish")
                    .join("completions")
                    .join("rust_proxy.fish"))
            }
            Self::PowerShell => {
                // PowerShell completions in config directory
                let xdg_config = base_dirs.config_dir();
                Ok(xdg_config
                    .join("powershell")
                    .join("completions")
                    .join("rust_proxy.ps1"))
            }
            Self::Elvish => {
                // Elvish lib directory for modules
                let xdg_config = base_dirs.config_dir();
                Ok(xdg_config.join("elvish").join("lib").join("rust_proxy.elv"))
            }
            Self::Unknown => {
                bail!("Cannot determine completion path for unknown shell")
            }
        }
    }

    /// Returns shell-specific instructions for activating the completions after installation.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use rust_proxy::util::Shell;
    ///
    /// let shell = Shell::Zsh;
    /// println!("{}", shell.activation_hint());
    /// // Prints: "Add to ~/.zshrc: fpath=(~/.zsh/completions $fpath); autoload -Uz compinit && compinit"
    /// ```
    #[must_use]
    pub const fn activation_hint(self) -> &'static str {
        match self {
            Self::Bash => "Restart your shell or run: source ~/.bashrc",
            Self::Zsh => "Add to ~/.zshrc: fpath=(~/.zsh/completions $fpath); autoload -Uz compinit && compinit",
            Self::Fish => "Completions are active automatically on next shell start",
            Self::PowerShell => "Add to your PowerShell profile: . ~/.config/powershell/completions/rust_proxy.ps1",
            Self::Elvish => "Add to ~/.config/elvish/rc.elv: use rust_proxy",
            Self::Unknown => "",
        }
    }
}

impl std::fmt::Display for Shell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.display_name())
    }
}

// =============================================================================
// Completion Script Generation
// =============================================================================

/// Generate shell completion script for the given shell.
///
/// Returns the completion script as a String, which can be written to a file
/// or printed to stdout.
///
/// # Arguments
///
/// * `shell` - The shell to generate completions for (must be a known shell)
/// * `cmd` - The clap Command to generate completions from
/// * `bin_name` - The binary name to use in the completions
///
/// # Panics
///
/// Panics if the shell is `Shell::Unknown` as we cannot generate completions
/// for an unknown shell type.
///
/// # Example
///
/// ```rust,ignore
/// use clap::CommandFactory;
/// use rust_proxy::util::{generate_completions, Shell};
///
/// let mut cmd = Cli::command();
/// let script = generate_completions(Shell::Bash, &mut cmd, "rust_proxy");
/// println!("{}", script);
/// ```
#[allow(dead_code)]
pub fn generate_completions(shell: Shell, cmd: &mut clap::Command, bin_name: &str) -> String {
    let clap_shell = shell
        .to_clap_shell()
        .expect("Cannot generate completions for unknown shell");

    let mut buf = Vec::new();
    clap_complete::generate(clap_shell, cmd, bin_name, &mut buf);
    String::from_utf8(buf).expect("clap_complete generates valid UTF-8")
}

// =============================================================================
// Completion Installation
// =============================================================================

/// Result of a completion installation operation.
#[derive(Debug)]
#[allow(dead_code)]
pub struct InstallResult {
    /// Path where completions were installed (or would be installed in dry-run mode)
    pub path: PathBuf,
    /// Whether the parent directory was created
    pub created_dir: bool,
    /// Warning message if any (e.g., zsh fpath warning)
    pub warning: Option<String>,
}

#[derive(Debug)]
pub struct CompletionRemoval {
    pub path: PathBuf,
    pub removed: bool,
}

/// Install shell completions to the standard location for the given shell.
///
/// Creates parent directories as needed and writes the completion script.
///
/// # Arguments
///
/// * `shell` - The shell to install completions for
/// * `cmd` - The clap Command to generate completions from
/// * `bin_name` - The binary name to use in the completions
/// * `dry_run` - If true, return the planned destination without making changes
///
/// # Returns
///
/// Returns an `InstallResult` containing the installation path and any warnings.
///
/// # Errors
///
/// Returns an error if:
/// - The shell is `Shell::Unknown`
/// - Home directory cannot be determined
/// - Parent directory creation fails
/// - Writing the completion script fails
///
/// # Example
///
/// ```rust,ignore
/// use rust_proxy::util::{install_completions, Shell};
/// use clap::CommandFactory;
///
/// let mut cmd = Cli::command();
/// let result = install_completions(Shell::Bash, &mut cmd, "rust_proxy", false)?;
/// println!("Installed completions to: {}", result.path.display());
/// if let Some(warning) = result.warning {
///     println!("Warning: {}", warning);
/// }
/// println!("Activation: {}", Shell::Bash.activation_hint());
/// ```
#[allow(dead_code)]
pub fn install_completions(
    shell: Shell,
    cmd: &mut clap::Command,
    bin_name: &str,
    dry_run: bool,
) -> Result<InstallResult> {
    let path = shell.completion_path()?;
    let script = generate_completions(shell, cmd, bin_name);

    // Check for zsh fpath warning before any modifications
    let warning = if shell == Shell::Zsh {
        check_zsh_fpath_warning(&path)
    } else {
        None
    };

    if dry_run {
        return Ok(InstallResult {
            path,
            created_dir: false,
            warning,
        });
    }

    // Create parent directory if needed
    let created_dir = if let Some(parent) = path.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create directory {}", parent.display()))?;
            true
        } else {
            false
        }
    } else {
        false
    };

    // Publish the entire script atomically so another shell cannot source a
    // partially written file. Retain existing permissions and managed symlinks.
    let mutation = PersistenceLock::acquire(&path)?;
    mutation
        .write(script.as_bytes())
        .with_context(|| format!("Failed to write completions to {}", path.display()))?;

    Ok(InstallResult {
        path,
        created_dir,
        warning,
    })
}

/// Uninstall shell completions by removing the completion file.
///
/// # Arguments
///
/// * `shell` - The shell whose completions should be removed
/// * `dry_run` - If true, return the planned destination without making changes
///
/// # Returns
///
/// Returns the selected path and whether a file was actually removed.
///
/// # Errors
///
/// Returns an error if:
/// - The shell is `Shell::Unknown`
/// - Home directory cannot be determined
/// - File removal fails (except for file not found, which is ok)
#[allow(dead_code)]
pub fn uninstall_completions(shell: Shell, dry_run: bool) -> Result<CompletionRemoval> {
    let path = shell.completion_path()?;

    if dry_run {
        return Ok(CompletionRemoval {
            path,
            removed: false,
        });
    }

    // Do not create a missing installation directory merely to uninstall.
    // Removing the directory entry also removes a dangling completion symlink
    // without following it or deleting its managed target.
    let parent = nonempty_parent(&path);
    let _mutation = if parent.is_dir() {
        Some(PersistenceLock::acquire_directory(parent)?)
    } else {
        None
    };
    let removed = match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to remove completions from {}", path.display()))
        }
    };

    Ok(CompletionRemoval { path, removed })
}

/// Check if the zsh completion directory is in the user's fpath.
///
/// Returns a warning message if the directory is not in fpath, or None if it is.
#[allow(dead_code)]
fn check_zsh_fpath_warning(completion_path: &Path) -> Option<String> {
    let completion_dir = completion_path.parent()?;

    // Try to get fpath from environment (it's set by zsh as an array)
    // Note: This won't work reliably from a non-zsh context, but we try anyway
    if let Ok(fpath) = std::env::var("fpath") {
        if fpath.split(':').any(|p| Path::new(p) == completion_dir) {
            return None; // Directory is in fpath, no warning needed
        }
    }

    // Also check FPATH (colon-separated string version)
    if let Ok(fpath) = std::env::var("FPATH") {
        if fpath.split(':').any(|p| Path::new(p) == completion_dir) {
            return None;
        }
    }

    // Directory is likely not in fpath, return a warning
    Some(format!(
        "The directory {} may not be in your zsh fpath. \
        Add this to ~/.zshrc: fpath=(~/.zsh/completions $fpath)",
        completion_dir.display()
    ))
}

/// Check if zsh completions directory is properly configured.
///
/// This is a public version of the fpath check that can be called independently.
///
/// # Returns
///
/// `true` if the completion directory appears to be in fpath, `false` otherwise.
/// Note: This check may return false positives when not running from zsh.
#[allow(dead_code)]
#[must_use]
pub fn is_zsh_fpath_configured() -> bool {
    let Ok(path) = Shell::Zsh.completion_path() else {
        return false;
    };
    let Some(completion_dir) = path.parent() else {
        return false;
    };

    // Check FPATH environment variable
    if let Ok(fpath) = std::env::var("FPATH") {
        if fpath.split(':').any(|p| Path::new(p) == completion_dir) {
            return true;
        }
    }

    // Also check lowercase fpath (some environments export this)
    if let Ok(fpath) = std::env::var("fpath") {
        if fpath.split(':').any(|p| Path::new(p) == completion_dir) {
            return true;
        }
    }

    false
}

/// Detect the user's current shell using multiple fallback methods.
///
/// Detection order:
/// 1. `$SHELL` environment variable (most reliable)
/// 2. Parent process name on Linux (via `/proc`)
/// 3. Common shell config files in home directory
///
/// Returns `Shell::Unknown` if detection fails rather than guessing.
///
/// # Example
///
/// ```rust,ignore
/// use rust_proxy::util::detect_shell;
///
/// let shell = detect_shell();
/// if shell.is_known() {
///     println!("Detected shell: {}", shell.display_name());
/// } else {
///     println!("Could not detect shell");
/// }
/// ```
#[allow(dead_code)]
#[must_use]
pub fn detect_shell() -> Shell {
    // Method 1: Check $SHELL environment variable (most common and reliable)
    if let Some(shell) = detect_from_shell_env() {
        return shell;
    }

    // Method 2: Check parent process name (Linux only)
    #[cfg(target_os = "linux")]
    if let Some(shell) = detect_from_parent_process() {
        return shell;
    }

    // Method 3: Check for common shell config files
    if let Some(shell) = detect_from_config_files() {
        return shell;
    }

    Shell::Unknown
}

/// Detect shell from the $SHELL environment variable.
#[allow(dead_code)]
fn detect_from_shell_env() -> Option<Shell> {
    let shell_path = std::env::var("SHELL").ok()?;
    let shell_path = shell_path.to_lowercase();

    // Check common shell binary names at end of path
    if shell_path.ends_with("/bash") || shell_path.ends_with("/bash.exe") {
        return Some(Shell::Bash);
    }
    if shell_path.ends_with("/zsh") || shell_path.ends_with("/zsh.exe") {
        return Some(Shell::Zsh);
    }
    if shell_path.ends_with("/fish") || shell_path.ends_with("/fish.exe") {
        return Some(Shell::Fish);
    }
    if shell_path.ends_with("/pwsh")
        || shell_path.ends_with("/powershell")
        || shell_path.ends_with("/powershell.exe")
        || shell_path.ends_with("/pwsh.exe")
    {
        return Some(Shell::PowerShell);
    }
    if shell_path.ends_with("/elvish") || shell_path.ends_with("/elvish.exe") {
        return Some(Shell::Elvish);
    }

    // Also check if the binary name appears in the path (handles unusual paths)
    let lower = shell_path.to_lowercase();
    if lower.contains("bash") {
        return Some(Shell::Bash);
    }
    if lower.contains("zsh") {
        return Some(Shell::Zsh);
    }
    if lower.contains("fish") {
        return Some(Shell::Fish);
    }
    if lower.contains("pwsh") || lower.contains("powershell") {
        return Some(Shell::PowerShell);
    }
    if lower.contains("elvish") {
        return Some(Shell::Elvish);
    }

    None
}

/// Detect shell from the parent process name (Linux only).
#[allow(dead_code)]
#[cfg(target_os = "linux")]
fn detect_from_parent_process() -> Option<Shell> {
    // Get parent process ID
    let ppid = std::os::unix::process::parent_id();

    // Read the process name from /proc/<ppid>/comm
    let comm_path = format!("/proc/{ppid}/comm");
    let name = std::fs::read_to_string(comm_path).ok()?;
    let name = name.trim().to_lowercase();

    match name.as_str() {
        "bash" => Some(Shell::Bash),
        "zsh" => Some(Shell::Zsh),
        "fish" => Some(Shell::Fish),
        "pwsh" | "powershell" => Some(Shell::PowerShell),
        "elvish" => Some(Shell::Elvish),
        _ => None,
    }
}

/// Detect shell by checking for common shell config files in home directory.
#[allow(dead_code)]
fn detect_from_config_files() -> Option<Shell> {
    let base_dirs = directories::BaseDirs::new()?;
    let home = base_dirs.home_dir();

    // Check in order of popularity/specificity
    // Zsh config
    if home.join(".zshrc").exists() || home.join(".zshenv").exists() {
        return Some(Shell::Zsh);
    }

    // Fish config (in .config/fish/)
    let fish_config = home.join(".config").join("fish").join("config.fish");
    if fish_config.exists() {
        return Some(Shell::Fish);
    }

    // Bash config
    if home.join(".bashrc").exists() || home.join(".bash_profile").exists() {
        return Some(Shell::Bash);
    }

    // Elvish config (in .config/elvish/ or .elvish/)
    let elvish_config1 = home.join(".config").join("elvish").join("rc.elv");
    let elvish_config2 = home.join(".elvish").join("rc.elv");
    if elvish_config1.exists() || elvish_config2.exists() {
        return Some(Shell::Elvish);
    }

    // PowerShell profile locations vary, skip for now
    // (PowerShell users typically know they're using PowerShell)

    None
}

/// Helper for dry-run mode that provides consistent messaging across commands.
///
/// When dry-run is enabled, actions are printed with "Would: <action>" prefix
/// and the actual operation is skipped.
///
/// # Example
/// ```ignore
/// let dry_run = DryRun::new(args.dry_run);
/// if dry_run.would_do("remove proxy 'test'") {
///     return Ok(());
/// }
/// // Actually remove the proxy...
/// ```
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // Infrastructure for future dry-run implementations
pub struct DryRun {
    enabled: bool,
}

#[allow(dead_code)] // Infrastructure for future dry-run implementations
impl DryRun {
    /// Create a new DryRun helper
    pub const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Returns true if dry-run mode is enabled
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Print what would happen and return true if dry-run is enabled (caller should skip action).
    ///
    /// # Example
    /// ```ignore
    /// let dry_run = DryRun::new(true);
    /// if dry_run.would_do("delete config file") {
    ///     return Ok(()); // Skip the actual deletion
    /// }
    /// // Actually delete the file...
    /// ```
    pub fn would_do(&self, action: &str) -> bool {
        if self.enabled {
            println!("{} {}", "Would:".yellow().bold(), action);
            true
        } else {
            false
        }
    }

    /// Print what would happen using a format string and return true if dry-run is enabled.
    ///
    /// # Example
    /// ```ignore
    /// let dry_run = DryRun::new(true);
    /// if dry_run.would_do_fmt(format_args!("remove proxy '{}'", proxy_id)) {
    ///     return Ok(());
    /// }
    /// ```
    pub fn would_do_fmt(&self, action: std::fmt::Arguments<'_>) -> bool {
        if self.enabled {
            println!("{} {}", "Would:".yellow().bold(), action);
            true
        } else {
            false
        }
    }

    /// Execute an action only if not in dry-run mode.
    /// If in dry-run mode, prints what would happen and returns Ok(default).
    ///
    /// # Example
    /// ```ignore
    /// let dry_run = DryRun::new(true);
    /// let result = dry_run.execute_or_skip(
    ///     "save configuration",
    ///     || config.save(),
    ///     || Ok(())
    /// )?;
    /// ```
    pub fn execute_or_skip<T, E, F, D>(
        &self,
        action: &str,
        op: F,
        default: D,
    ) -> std::result::Result<T, E>
    where
        F: FnOnce() -> std::result::Result<T, E>,
        D: FnOnce() -> std::result::Result<T, E>,
    {
        if self.would_do(action) {
            default()
        } else {
            op()
        }
    }
}

impl Default for DryRun {
    fn default() -> Self {
        Self::new(false)
    }
}

impl From<bool> for DryRun {
    fn from(enabled: bool) -> Self {
        Self::new(enabled)
    }
}

/// Advisory transactions lock the directory inode, which survives atomic
/// replacement and needs no persistent sidecar with cross-user ownership.
/// Config and state mutations sharing a directory serialize together.
pub struct PersistenceLock {
    target: LockedDirectoryPath,
}

/// A native reader may outlive its caller's timeout. Retain the directory
/// descriptor it names, while the enclosing transaction owns the flock.
#[derive(Clone)]
pub(crate) struct LockedDirectoryPath {
    directory: std::sync::Arc<std::fs::File>,
    io_path: PathBuf,
    path: PathBuf,
}

impl LockedDirectoryPath {
    /// Confirm the requested alias still selects the file read under lock.
    /// A final symlink can switch between two files in the same directory
    /// without changing the directory identity.
    pub(crate) fn verify_config_selection(&self, requested: &Path) -> Result<()> {
        self.verify_selected_directory()?;
        let selected = std::fs::canonicalize(requested)
            .context("Cannot verify the selected configuration path")?;
        anyhow::ensure!(
            selected == self.path,
            "Configuration selection changed during the transaction"
        );
        Ok(())
    }

    pub(crate) fn verify_selected_directory(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let parent = nonempty_parent(&self.path);
        let current = std::fs::metadata(parent).with_context(|| {
            format!("Cannot verify the selected directory {}", parent.display())
        })?;
        let held = self.directory.metadata()?;
        anyhow::ensure!(
            (current.dev(), current.ino()) == (held.dev(), held.ino()),
            "Selected directory {} was replaced during the transaction",
            parent.display()
        );
        Ok(())
    }

    /// Resolve a sidecar only inside this captured directory. Detached readers
    /// retain this descriptor without extending the caller's transaction lock.
    pub(crate) fn sibling_target(&self, requested: &Path) -> Result<PathBuf> {
        use std::os::unix::fs::MetadataExt;
        let target = publication_path(requested)?;
        let parent = std::fs::metadata(nonempty_parent(&target))?;
        let locked = self.directory.metadata()?;
        let name = target
            .file_name()
            .context("Sidecar path must name a file")?;
        anyhow::ensure!(
            (parent.dev(), parent.ino()) == (locked.dev(), locked.ino())
                && Some(name) != self.io_path.file_name(),
            "Routing inventory must target a separate file in the same persistence directory"
        );
        Ok(self.io_path.with_file_name(name))
    }
}

impl AsRef<Path> for LockedDirectoryPath {
    fn as_ref(&self) -> &Path {
        &self.io_path
    }
}

impl Drop for PersistenceLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: the handle is still open. A detached read holds only the
        // descriptor after this explicit unlock, never the writer lock.
        if unsafe { libc::flock(self.target.directory.as_raw_fd(), libc::LOCK_UN) } != 0 {
            tracing::warn!(error = %std::io::Error::last_os_error(), "Could not release persistence transaction");
        }
    }
}

impl PersistenceLock {
    pub fn acquire(path: &Path) -> Result<Self> {
        let path = publication_path(path)?;
        let parent = nonempty_parent(&path);
        std::fs::create_dir_all(parent).with_context(|| {
            format!("Failed creating persistence directory {}", parent.display())
        })?;
        // Capture both final-file and directory aliases before taking the lock.
        // Every read and publication in this transaction must use this target;
        // re-resolving the requested alias could write under a different lock.
        let parent =
            std::fs::canonicalize(parent).context("Failed resolving persistence directory")?;
        let filename = path
            .file_name()
            .context("Persistence path must name a file")?;
        let path = parent.join(filename);
        let directory = Self::acquire_directory(&parent)?;
        // On Linux, name every transaction I/O operation relative to the actual
        // directory held, even if a deployment exchanges the directory itself.
        #[cfg(target_os = "linux")]
        let io_path = {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::MetadataExt;
            let anchor = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
            let anchored = std::fs::metadata(&anchor)
                .context("Cannot access the locked directory through /proc/self/fd")?;
            let held = directory.metadata()?;
            anyhow::ensure!(
                (anchored.dev(), anchored.ino()) == (held.dev(), held.ino()),
                "Descriptor path does not identify the locked persistence directory"
            );
            anchor.join(filename)
        };
        #[cfg(not(target_os = "linux"))]
        let io_path = path.clone();
        Ok(Self {
            target: LockedDirectoryPath {
                directory: std::sync::Arc::new(directory),
                io_path,
                path,
            },
        })
    }

    pub fn path(&self) -> &Path {
        &self.target.path
    }

    pub(crate) fn verify_selected_directory(&self) -> Result<()> {
        self.target.verify_selected_directory()
    }

    pub fn io_path(&self) -> &Path {
        self.target.as_ref()
    }

    pub(crate) fn detached_read_path(&self) -> LockedDirectoryPath {
        self.target.clone()
    }

    pub fn write(&self, content: &[u8]) -> Result<()> {
        atomic_write_resolved(self.io_path(), content).map(drop)
    }

    /// A CLI config save claims to affect the selected configuration. An
    /// additive state flush instead acknowledges a committed delta exactly once.
    pub(crate) fn write_config(&self, content: &[u8]) -> Result<()> {
        self.verify_selected_directory().context(
            "Configuration was not written; inspect the selected configuration before retrying",
        )?;
        self.write(content)?;
        self.verify_selected_directory()
            .context("Configuration was written in the original directory; inspect the selected configuration before retrying")
    }

    /// A sidecar alias may refer to another name in the locked directory.
    /// Resolve the alias, check the actual parent inode, then use that pinned
    /// directory for the write as well.
    pub(crate) fn sibling_target(&self, requested: &Path) -> Result<PathBuf> {
        self.target.sibling_target(requested)
    }

    fn acquire_directory(parent: &Path) -> Result<std::fs::File> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent)
            .with_context(|| {
                format!("Failed opening persistence directory {}", parent.display())
            })?;
        let started = std::time::Instant::now();
        loop {
            // SAFETY: the descriptor belongs to a live directory File. flock
            // borrows no memory; close releases the lock, including after SIGKILL.
            if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(directory);
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::WouldBlock {
                return Err(error).context("Failed locking persistence directory");
            }
            if started.elapsed() >= Duration::from_secs(2) {
                return Err(error)
                    .context("Persistence transaction busy after two seconds; retry the command");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn nonempty_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(crate) fn publication_path(path: &Path) -> Result<PathBuf> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            std::fs::canonicalize(path).context("Failed resolving persistence symlink")
        }
        Ok(_) => Ok(path.to_path_buf()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(error) => Err(error).context("Failed inspecting persistence path"),
    }
}

pub(crate) fn unique_sibling(path: &Path, kind: &str) -> PathBuf {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{kind}-{}-{sequence}", std::process::id()));
    PathBuf::from(name)
}

/// Create private ownership evidence without replacing a raced publication.
/// Success requires both file data and the committed directory entry to sync.
/// An error after linking may leave the complete receipt visible; callers must
/// stop acquisition and retain that evidence for recovery.
pub(crate) fn atomic_create_durable(path: &Path, content: &[u8]) -> Result<()> {
    atomic_publish(path, content, PublicationMode::CreateDurable).map(drop)
}

/// Replace an already validated private receipt under the lifetime owner lock.
/// Unlike ordinary delta persistence, an unconfirmed directory sync is fatal.
/// The final path is literal: ownership records never follow file symlinks.
pub(crate) fn atomic_write_durable(path: &Path, content: &[u8]) -> Result<()> {
    atomic_publish(path, content, PublicationMode::ReplaceDurable).map(drop)
}

/// Rename is the commit point; an error before it leaves the old file intact.
/// The caller has already resolved and locked the publication target.
pub(crate) fn atomic_write_resolved(path: &Path, content: &[u8]) -> Result<std::fs::File> {
    atomic_publish(path, content, PublicationMode::Replace)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PublicationMode {
    Replace,
    CreateDurable,
    ReplaceDurable,
}

struct StagedOwnershipPublication(PathBuf);

impl Drop for StagedOwnershipPublication {
    fn drop(&mut self) {
        // Only this attempt's create_new staging name is disposable. Never
        // remove a visible ownership record after an ambiguous commit.
        if let Err(error) = std::fs::remove_file(&self.0) {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(path = %self.0.display(), %error, "Could not remove ownership staging file");
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublicationSyncPoint {
    File,
    Directory,
}

#[cfg(test)]
type PublicationSyncHook = Box<dyn FnMut(&Path, PublicationSyncPoint) -> std::io::Result<()>>;

#[cfg(test)]
thread_local! {
    static PUBLICATION_SYNC_HOOK: std::cell::RefCell<Option<PublicationSyncHook>> = const { std::cell::RefCell::new(None) };
}

/// Interpose only a durability barrier, keeping real staging, publication and
/// reads in the test. Thread-local scope and Drop restore nested hooks on panic.
#[cfg(test)]
pub(crate) fn with_publication_sync_hook<T>(
    hook: impl FnMut(&Path, PublicationSyncPoint) -> std::io::Result<()> + 'static,
    operation: impl FnOnce() -> T,
) -> T {
    struct RestoreHook(Option<PublicationSyncHook>);
    impl Drop for RestoreHook {
        fn drop(&mut self) {
            PUBLICATION_SYNC_HOOK.with(|slot| slot.replace(self.0.take()));
        }
    }
    let previous = PUBLICATION_SYNC_HOOK.with(|slot| slot.replace(Some(Box::new(hook))));
    let _restore = RestoreHook(previous);
    operation()
}

fn sync_publication(
    file: &std::fs::File,
    _path: &Path,
    _point: PublicationSyncPoint,
) -> std::io::Result<()> {
    #[cfg(test)]
    PUBLICATION_SYNC_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook(_path, _point)?;
        }
        Ok::<_, std::io::Error>(())
    })?;
    file.sync_all()
}

fn atomic_publish(path: &Path, content: &[u8], mode: PublicationMode) -> Result<std::fs::File> {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let durable = mode != PublicationMode::Replace;
    let receipt_owner = durable
        .then(crate::iptables::firewall_receipt_owner)
        .transpose()?;
    let parent = nonempty_parent(path);
    std::fs::create_dir_all(parent)?;
    let metadata = if durable {
        std::fs::symlink_metadata(path)
    } else {
        std::fs::metadata(path)
    };
    let previous = match metadata {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("Failed inspecting previous persisted file"),
    };
    if mode == PublicationMode::CreateDurable && previous.is_some() {
        return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)).context(
            "Ownership publication already exists; refusing to replace recovery evidence",
        );
    }
    if let Some(owner) = receipt_owner.filter(|_| mode == PublicationMode::ReplaceDurable) {
        let previous = previous
            .as_ref()
            .context("Ownership publication disappeared before its checkpoint")?;
        anyhow::ensure!(
            previous.is_file() && previous.uid() == owner && previous.mode() & 0o022 == 0,
            "Ownership publication must remain a private regular file owned by UID {owner}"
        );
    }
    let mut staging = None;
    for _ in 0..128 {
        let temp = unique_sibling(path, "tmp");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
        {
            Ok(file) => {
                staging = Some((temp, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("Failed creating persistence staging file"),
        }
    }
    let (temp, mut file) = staging.context("No unused persistence staging filename available")?;
    let _staging_cleanup = durable.then(|| StagedOwnershipPublication(temp.clone()));
    // Populate and chmod while the staging file still belongs to this process.
    // A privileged daemon may transfer it back to an ordinary operator or root;
    // chmod after that transfer would require CAP_FOWNER in the service sandbox.
    // Writing before the transfer also keeps incomplete contents private.
    file.write_all(content)?;
    if let Some(previous) = &previous {
        file.set_permissions(previous.permissions())?;
    }
    if let Some(owner) = receipt_owner {
        // Recovery evidence belongs to root for both root and capability-based
        // services. Set its ownership before either CREATE or CHECKPOINT is
        // synced and published; it must never inherit an operator-owned parent.
        // Ordinary rootless fixtures retain their own UID and prior group.
        let group = if owner == 0 {
            0
        } else if let Some(previous) = &previous {
            previous.gid()
        } else {
            file.metadata()?.gid()
        };
        // SAFETY: live staging-file descriptor and validated publication UID.
        if unsafe { libc::fchown(file.as_raw_fd(), owner, group) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("Failed setting firewall ownership record owner");
        }
    } else if crate::iptables::can_preserve_file_owner()? {
        // Root and CAP_CHOWN services preserve the operator's ownership, even
        // when the daemon runs under a separate service account. A new ordinary
        // file inherits its containing directory's owner and group.
        let owner = match &previous {
            Some(metadata) => metadata.clone(),
            None => std::fs::metadata(parent)?,
        };
        // SAFETY: live staging-file descriptor and UID/GID from filesystem metadata.
        if unsafe { libc::fchown(file.as_raw_fd(), owner.uid(), owner.gid()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("Failed preserving persisted file ownership");
        }
    } else if let Some(previous) = &previous {
        if file.metadata()?.gid() != previous.gid() {
            // SAFETY: live file descriptor, unchanged UID and prior file's GID.
            if unsafe { libc::fchown(file.as_raw_fd(), libc::uid_t::MAX, previous.gid()) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Failed preserving persisted file group");
            }
        }
    }
    sync_publication(&file, path, PublicationSyncPoint::File)
        .context("Failed syncing staged persistence data")?;
    if mode == PublicationMode::CreateDurable {
        // Unlike rename, link refuses any name claimed after the initial
        // inspection, including a symlink. The complete inode was synced above.
        std::fs::hard_link(&temp, path)
            .context("Failed exclusively committing ownership publication")?;
        std::fs::remove_file(&temp).context(
            "Ownership publication committed but staging cleanup failed; durability is unconfirmed",
        )?;
    } else {
        std::fs::rename(&temp, path).context("Failed committing persistence publication")?;
    }
    // Delta writers must not apply already committed counters twice on retry.
    // Ownership writers instead require confirmed durability before the next
    // kernel mutation and retain the visible receipt on any sync error.
    let directory_sync = std::fs::File::open(parent)
        .and_then(|directory| sync_publication(&directory, path, PublicationSyncPoint::Directory));
    if let Err(error) = directory_sync {
        if durable {
            return Err(error).context(
                "Ownership publication committed but directory durability is unconfirmed; retain the receipt and stop acquisition",
            );
        }
        tracing::warn!(path = %path.display(), %error, "Persistence committed but directory durability sync failed");
    }
    Ok(file)
}

#[derive(Clone)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl std::fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("authenticated", &self.username.is_some())
            .finish()
    }
}

pub fn parse_proxy_url(raw: &str) -> Result<ProxyEndpoint> {
    let normalized = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{}", raw)
    };
    // Never include the input: it can contain inline credentials, even when invalid.
    let url = Url::parse(&normalized).context("Invalid proxy URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("Upstream proxy URLs must use http:// or https://");
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        bail!("Proxy URL must contain only a host, port and optional credentials");
    }
    // URL authorities bracket IPv6, but tuple-based DNS/socket APIs require
    // the address itself. Keep that distinction in this shared parser.
    let host = match url.host() {
        Some(url::Host::Domain(host)) => host.to_owned(),
        Some(url::Host::Ipv4(host)) => host.to_string(),
        Some(url::Host::Ipv6(host)) => host.to_string(),
        None => bail!("Proxy URL missing host"),
    };
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("Proxy URL missing port"))?;
    if port == 0 {
        bail!("Proxy port must be greater than zero");
    }
    Ok(ProxyEndpoint {
        host,
        port,
        tls: url.scheme() == "https",
        username: (!url.username().is_empty())
            .then(|| decode_url_credential(url.username()))
            .transpose()?,
        password: url.password().map(decode_url_credential).transpose()?,
    })
}

fn decode_url_credential(encoded: &str) -> Result<String> {
    let mut bytes = Vec::with_capacity(encoded.len());
    let mut input = encoded.as_bytes().iter().copied();
    while let Some(byte) = input.next() {
        if byte == b'%' {
            let high = input.next().and_then(|b| char::from(b).to_digit(16));
            let low = input.next().and_then(|b| char::from(b).to_digit(16));
            let (Some(high), Some(low)) = (high, low) else {
                bail!("Invalid percent encoding in proxy credentials");
            };
            bytes.push((high * 16 + low) as u8);
        } else {
            bytes.push(byte);
        }
    }
    String::from_utf8(bytes).context("Proxy credentials must be UTF-8")
}

/// Safe display even for malformed URLs: never echo unparsed input.
pub fn redact_proxy_url(raw: &str) -> String {
    match parse_proxy_url(raw) {
        Ok(endpoint) => {
            let scheme = if endpoint.tls { "https" } else { "http" };
            if endpoint.host.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("{scheme}://[{}]:{}", endpoint.host, endpoint.port)
            } else {
                format!("{scheme}://{}:{}", endpoint.host, endpoint.port)
            }
        }
        Err(_) => "[invalid proxy URL]".to_string(),
    }
}

/// Preserve a routing-test URL/domain while removing URL userinfo. Target
/// inputs may contain paths and queries, unlike upstream endpoint URLs.
pub fn redact_target_input(raw: &str) -> String {
    let explicit_scheme = raw.contains("://");
    let parsed = if explicit_scheme {
        url::Url::parse(raw)
    } else {
        url::Url::parse(&format!("https://{raw}"))
    };
    match parsed {
        Ok(mut target) => {
            if target.username().is_empty() && target.password().is_none() {
                return raw.to_owned();
            }
            if target.set_username("").is_err() || target.set_password(None).is_err() {
                return "[invalid target URL]".into();
            }
            let displayed = target.as_str();
            if explicit_scheme {
                displayed.to_owned()
            } else {
                displayed
                    .strip_prefix("https://")
                    .unwrap_or(displayed)
                    .to_owned()
            }
        }
        Err(_) if raw.contains('@') => "[invalid target URL]".into(),
        Err(_) => raw.to_owned(),
    }
}

/// Connect before firewall admission so an unusable manager socket cannot
/// leave a redirect behind. The supervisor awaits writable capacity on this
/// nonblocking socket after committing routes and publishing initial status.
pub(crate) fn service_readiness_socket(
    address: Option<&std::ffi::OsStr>,
) -> std::io::Result<Option<std::os::unix::net::UnixDatagram>> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    let Some(address) = address.filter(|address| !address.is_empty()) else {
        return Ok(None);
    };
    let destination = match address.as_bytes() {
        [b'/', ..] => SocketAddr::from_pathname(Path::new(address))?,
        #[cfg(target_os = "linux")]
        [b'@', name @ ..] if !name.is_empty() => {
            use std::os::linux::net::SocketAddrExt;
            SocketAddr::from_abstract_name(name)?
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "NOTIFY_SOCKET must be an absolute Unix socket path or @abstract name",
            ));
        }
    };
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.connect_addr(&destination)?;
    Ok(Some(socket))
}

/// Render a unit using systemd's quoting rules, never shell interpolation.
/// Account names use systemd's portable syntax, or a numeric UID/GID.
pub fn generate_service_file(
    binary_path: &Path,
    config_path: &Path,
    user: &str,
    group: &str,
    hardened: bool,
) -> Result<String> {
    validate_service_account(user, "user")?;
    validate_service_account(group, "group")?;
    let binary = service_path(binary_path, "executable")?;
    if !binary_path.is_absolute() || binary.contains(['\\', '\'', '"', '*', '?', '[', ']']) {
        bail!("Service executable must be an absolute path without quotes, backslashes or glob characters");
    }
    let config_path = absolute_service_path(config_path, "config")?;
    let config = service_path(&config_path, "config")?;
    // Resolve state once as the operator generating the unit. The service may
    // run under a different HOME, so the emitted override and write allowance
    // must name this same absolute directory.
    let state_dir = absolute_service_path(&crate::config::state_dir()?, "state directory")?;
    // ':' disables Exec environment substitution. '%' specifiers are escaped
    // separately, including in the executable path and Environment assignment.
    let binary = quote_service_value(&format!(":{binary}"));
    let config = quote_service_value(&format!("RUST_PROXY_CONFIG={config}"));
    let state = quote_service_value(&format!(
        "RUST_PROXY_STATE_DIR={}",
        service_path(&state_dir, "state directory")?
    ));
    let mut service = format!(
        r#"[Unit]
Description=rust_proxy - Targeted transparent proxy daemon
Documentation=https://github.com/Dicklesworthstone/rust_proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
ExecStart={binary} daemon
ExecStartPre={binary} cleanup-stale
# Recover owned routing after a crash or forced stop, even without a restart.
ExecStopPost={binary} cleanup-stale --recorded-only
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5
# Maximum live tunnel drain (300s), bounded routing cleanup and final flush.
TimeoutStopSec=330

User={user}
Group={group}

# Config/state identity shared by the daemon and recovery commands
Environment={config}
Environment={state}
# Optional credentials used by --username-env and --password-env
EnvironmentFile=-/etc/rust_proxy.env

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier=rust_proxy

# Resource limits
LimitNOFILE=65535
"#,
        binary = binary,
        config = config,
        state = state,
        user = user,
        group = group
    );

    if hardened || !matches!(user, "root" | "0") {
        // Firewall capabilities must survive exec into the native helpers.
        // DAC_OVERRIDE and CHOWN keep the operator's private config/state
        // accessible and preserve ownership, including root-owned receipts.
        // These permissions are necessary independently of optional hardening.
        service.push_str("\n# Required firewall and persistence permissions\n");
        service.push_str("AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_CHOWN\n");
        service.push_str("CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_CHOWN\n");
        service.push_str("NoNewPrivileges=yes\n");
    }
    if hardened {
        service.push_str(&hardening_section(&config_path, &state_dir)?);
    }

    service.push_str(
        r#"
[Install]
WantedBy=multi-user.target
"#,
    );

    Ok(service)
}

#[derive(Debug)]
pub(crate) struct ServiceInstallResult {
    pub unit_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub changed: bool,
}

#[derive(Debug)]
pub(crate) struct ServiceUninstallResult {
    pub unit_path: PathBuf,
    pub archive_path: Option<PathBuf>,
    pub changed: bool,
    /// Removing a local override can reveal a vendor-supplied unit. Report it
    /// without stopping, disabling, or removing that other installation.
    pub remaining_fragment_path: Option<PathBuf>,
}

const SERVICE_UNIT_NAME: &str = "rust_proxy.service";
const SERVICE_MANAGER_TIMEOUT: Duration = Duration::from_secs(15);
// Generated units permit a 300-second drain and use TimeoutStopSec=330.
const SERVICE_STOP_TIMEOUT: Duration = Duration::from_secs(340);
const SERVICE_COMMAND_OUTPUT_LIMIT: u64 = 64 * 1024;

/// Stop the installed service before retiring its unit. The caller's recovery
/// closure acquires daemon lifetime ownership only after the stop is verified
/// and retains that guard until this function returns. Recovery must use the
/// ownership receipt, never configuration-derived firewall names.
pub(crate) fn uninstall_service_unit(
    unit_dir: &Path,
    recover: impl FnOnce() -> Result<()>,
) -> Result<ServiceUninstallResult> {
    uninstall_service_unit_with_runner(unit_dir, recover, run_service_manager)
}

fn uninstall_service_unit_with_runner(
    unit_dir: &Path,
    recover: impl FnOnce() -> Result<()>,
    mut runner: impl FnMut(&[&str], Duration) -> Result<std::process::Output>,
) -> Result<ServiceUninstallResult> {
    let _lock = PersistenceLock::acquire_directory(unit_dir)?;
    let unit_path = unit_dir.join(SERVICE_UNIT_NAME);
    let previous = optional_service_unit(&unit_path)?;
    let initial = inspect_service_manager(&mut runner)?;
    initial.require_fragment(&unit_path)?;
    verify_service_unit_unchanged(&unit_path, previous.as_ref())?;

    if previous.is_some() && initial.load_state != "not-found" {
        service_manager_action(
            &mut runner,
            &["stop", SERVICE_UNIT_NAME],
            SERVICE_STOP_TIMEOUT,
        )
        .with_context(|| {
            format!(
                "Service stop failed; unit retained at {}",
                unit_path.display()
            )
        })?;
        let stopped = inspect_service_manager(&mut runner)
            .context("Stop returned, but service state could not be verified; unit retained")?;
        stopped.require_fragment(&unit_path)?;
        stopped
            .require_stopped()
            .context("Service stop was not confirmed; unit retained")?;
    } else {
        // A missing file can follow a successful archive and failed reload.
        // Do not stop an active unit whose definition has since disappeared.
        initial
            .require_stopped()
            .context("Cannot remove a missing or unloaded unit while the service may be running")?;
    }
    verify_service_unit_unchanged(&unit_path, previous.as_ref())?;
    recover().context("Service is stopped, but owned routing recovery failed; unit retained")?;

    let archive_path = if let Some(previous) = &previous {
        verify_service_unit_unchanged(&unit_path, Some(previous))?;
        let stopped = inspect_service_manager(&mut runner).context(
            "Routing recovered, but the service state could not be rechecked; unit retained",
        )?;
        stopped.require_fragment(&unit_path)?;
        stopped
            .require_stopped()
            .context("Service changed during routing recovery; unit retained")?;
        verify_service_unit_unchanged(&unit_path, Some(previous))?;
        // Avoid an implicit manager reload until the verified fragment has
        // been archived. Other configuration, credentials and drop-ins stay put.
        service_manager_action(
            &mut runner,
            &["disable", "--no-reload", SERVICE_UNIT_NAME],
            SERVICE_MANAGER_TIMEOUT,
        )
        .with_context(|| {
            format!(
                "Service stopped and routing recovered, but disable failed; unit retained at {}",
                unit_path.display()
            )
        })?;
        let stopped = inspect_service_manager(&mut runner).context(
            "Service disabled, but its stopped state could not be rechecked; unit retained",
        )?;
        stopped.require_fragment(&unit_path)?;
        stopped
            .require_stopped()
            .context("Service changed after disable; unit retained")?;
        verify_service_unit_unchanged(&unit_path, Some(previous))?;
        Some(archive_service_unit(&unit_path)?)
    } else {
        verify_service_unit_unchanged(&unit_path, None)?;
        None
    };
    let retained = match &archive_path {
        Some(path) => format!(
            "Service stopped, disabled, and unit archived at {}",
            path.display()
        ),
        None => format!(
            "No local unit at {}; stopped state and routing recovery verified",
            unit_path.display()
        ),
    };
    service_manager_action(&mut runner, &["daemon-reload"], SERVICE_MANAGER_TIMEOUT).with_context(
        || format!("{retained}, but daemon-reload failed; rerun service uninstall to retry"),
    )?;
    let remaining = inspect_service_manager(&mut runner).with_context(|| {
        format!("{retained}, but the manager's reloaded state could not be verified")
    })?;
    remaining
        .require_stopped()
        .with_context(|| format!("{retained}, but a service is active after daemon-reload"))?;
    anyhow::ensure!(
        remaining.fragment_path.as_deref() != Some(unit_path.as_path()),
        "{retained}, but the manager still reports the removed local fragment after daemon-reload; inspect systemctl status before retrying"
    );
    verify_service_unit_unchanged(&unit_path, None)
        .with_context(|| format!("{retained}; another local unit appeared during removal"))?;

    Ok(ServiceUninstallResult {
        unit_path,
        changed: archive_path.is_some(),
        archive_path,
        remaining_fragment_path: remaining.fragment_path,
    })
}

fn optional_service_unit(path: &Path) -> Result<Option<ServiceUnitSnapshot>> {
    match read_service_unit(path) {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn verify_service_unit_unchanged(
    path: &Path,
    previous: Option<&ServiceUnitSnapshot>,
) -> Result<()> {
    let current = optional_service_unit(path)?;
    anyhow::ensure!(
        match (previous, current.as_ref()) {
            (None, None) => true,
            (Some(previous), Some(current)) => previous.matches(current),
            _ => false,
        },
        "Service unit {} changed during uninstall; preserving the current file for inspection",
        path.display()
    );
    Ok(())
}

fn archive_service_unit(path: &Path) -> Result<PathBuf> {
    for _ in 0..128 {
        let archive = unique_sibling(path, "removed");
        match rename_service_unit_noreplace(path, &archive) {
            Ok(()) => {
                if let Err(error) = std::fs::File::open(nonempty_parent(path))
                    .and_then(|directory| directory.sync_all())
                {
                    tracing::warn!(path = %archive.display(), %error, "Service unit archived but directory durability sync failed");
                }
                return Ok(archive);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context(
                "Service stopped and disabled, but its unit could not be archived; unit retained",
            ),
        }
    }
    bail!("Service stopped and disabled, but no unused unit archive name was available; unit retained")
}

fn rename_service_unit_noreplace(path: &Path, archive: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let to = std::ffi::CString::new(archive.as_os_str().as_bytes())?;
    // SAFETY: both CStrings remain alive through the call. The no-replace flag
    // preserves every earlier archive even if another writer creates its name.
    let result = unsafe {
        #[cfg(target_os = "linux")]
        {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL)
        }
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[derive(Debug)]
struct ManagedServiceState {
    load_state: String,
    active_state: String,
    sub_state: String,
    main_pid: u32,
    control_pid: u32,
    fragment_path: Option<PathBuf>,
}

impl ManagedServiceState {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let text =
            std::str::from_utf8(bytes).context("Service manager returned non-UTF-8 properties")?;
        let mut properties = std::collections::HashMap::new();
        for line in text.lines() {
            let (name, value) = line
                .split_once('=')
                .context("Malformed service manager property")?;
            anyhow::ensure!(
                properties.insert(name, value).is_none(),
                "Duplicate service manager property: {name}"
            );
        }
        let field = |name: &str| {
            properties
                .get(name)
                .copied()
                .with_context(|| format!("Missing service manager property: {name}"))
        };
        let fragment = field("FragmentPath")?;
        Ok(Self {
            load_state: field("LoadState")?.to_owned(),
            active_state: field("ActiveState")?.to_owned(),
            sub_state: field("SubState")?.to_owned(),
            main_pid: field("MainPID")?
                .parse()
                .context("Invalid service MainPID")?,
            control_pid: field("ControlPID")?
                .parse()
                .context("Invalid service ControlPID")?,
            fragment_path: (!fragment.is_empty()).then(|| PathBuf::from(fragment)),
        })
    }

    fn require_fragment(&self, expected: &Path) -> Result<()> {
        anyhow::ensure!(
            self.fragment_path.as_deref() == Some(expected)
                && matches!(self.load_state.as_str(), "loaded" | "error" | "bad-setting")
                || self.load_state == "not-found" && self.fragment_path.is_none(),
            "Refusing to manage another service fragment: expected {}, manager reports {:?} (LoadState={})",
            expected.display(), self.fragment_path, self.load_state
        );
        Ok(())
    }

    fn require_stopped(&self) -> Result<()> {
        anyhow::ensure!(
            self.active_state == "inactive"
                && self.sub_state == "dead"
                && self.main_pid == 0
                && self.control_pid == 0,
            "Service is not confirmed stopped (ActiveState={}, SubState={}, MainPID={}, ControlPID={})",
            self.active_state, self.sub_state, self.main_pid, self.control_pid
        );
        Ok(())
    }
}

fn inspect_service_manager(
    runner: &mut impl FnMut(&[&str], Duration) -> Result<std::process::Output>,
) -> Result<ManagedServiceState> {
    let output = service_manager_action(
        runner,
        &[
            "show",
            "--all",
            SERVICE_UNIT_NAME,
            "--property=LoadState,ActiveState,SubState,MainPID,ControlPID,FragmentPath",
        ],
        SERVICE_MANAGER_TIMEOUT,
    )?;
    ManagedServiceState::parse(&output.stdout)
}

fn service_manager_action(
    runner: &mut impl FnMut(&[&str], Duration) -> Result<std::process::Output>,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output> {
    let output = runner(args, timeout).with_context(|| {
        format!(
            "Could not complete systemctl {}; a dispatched manager job may still be running, so inspect systemctl status rust_proxy.service before retrying",
            args.join(" ")
        )
    })?;
    anyhow::ensure!(
        output.status.success(),
        "systemctl {} failed ({}): {}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output)
}

fn run_service_manager(args: &[&str], timeout: Duration) -> Result<std::process::Output> {
    capture_service_command(
        std::process::Command::new("systemctl")
            .args(["--no-ask-password", "--no-pager"])
            .args(args),
        timeout,
    )
}

/// File-backed capture cannot deadlock on a full stdout/stderr pipe. Poll both
/// sizes and the deadline while the child runs, then read only bounded output.
/// This helper never detaches the command after a timeout or I/O failure.
fn capture_service_command(
    command: &mut std::process::Command,
    timeout: Duration,
) -> Result<std::process::Output> {
    use std::io::{Read, Seek};
    let program = command.get_program().to_string_lossy().into_owned();
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let deadline = std::time::Instant::now() + timeout;
    let outcome = (|| loop {
        anyhow::ensure!(
            stdout.metadata()?.len() <= SERVICE_COMMAND_OUTPUT_LIMIT
                && stderr.metadata()?.len() <= SERVICE_COMMAND_OUTPUT_LIMIT,
            "{program} output exceeded the 64 KiB capture limit"
        );
        if let Some(status) = child.try_wait()? {
            stdout.rewind()?;
            stderr.rewind()?;
            let mut output = std::process::Output {
                status,
                stdout: Vec::new(),
                stderr: Vec::new(),
            };
            stdout
                .take(SERVICE_COMMAND_OUTPUT_LIMIT + 1)
                .read_to_end(&mut output.stdout)?;
            stderr
                .take(SERVICE_COMMAND_OUTPUT_LIMIT + 1)
                .read_to_end(&mut output.stderr)?;
            anyhow::ensure!(
                output.stdout.len() as u64 <= SERVICE_COMMAND_OUTPUT_LIMIT
                    && output.stderr.len() as u64 <= SERVICE_COMMAND_OUTPUT_LIMIT,
                "{program} output exceeded the 64 KiB capture limit"
            );
            return Ok(output);
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "{program} exceeded its {timeout:?} execution budget"
        );
        std::thread::sleep(Duration::from_millis(10));
    })();
    if outcome.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    outcome
}

/// Publish only the bytes checked by systemd-analyze, then reload systemd.
/// Replacing a different regular unit requires an explicit opt-in and retains
/// an independent backup. A reload failure leaves both files available for
/// inspection or retry; rollback must not overwrite a subsequent operator edit.
pub(crate) fn install_service_unit(
    unit: &str,
    unit_dir: &Path,
    replace: bool,
) -> Result<ServiceInstallResult> {
    install_service_unit_with_reload(unit, unit_dir, replace, || {
        run_service_manager(&["daemon-reload"], SERVICE_MANAGER_TIMEOUT)
    })
}

fn install_service_unit_with_reload(
    unit: &str,
    unit_dir: &Path,
    replace: bool,
    reload: impl FnOnce() -> Result<std::process::Output>,
) -> Result<ServiceInstallResult> {
    // The directory inode survives publication. Serialize concurrent installs
    // through the reload, without creating or following a lock-file symlink.
    let _lock = PersistenceLock::acquire_directory(unit_dir)?;
    let installed = publish_verified_unit(unit, unit_dir, replace)?;
    let location = match &installed.backup_path {
        Some(backup) => format!(
            "Unit installed at {} (previous unit backed up at {})",
            installed.unit_path.display(),
            backup.display()
        ),
        None => format!("Unit installed at {}", installed.unit_path.display()),
    };
    let reload = reload().with_context(|| {
        format!("{location}, but systemctl daemon-reload did not complete; a dispatched manager job may still be running. Inspect systemctl status rust_proxy.service, then retry the install command")
    })?;
    if !reload.status.success() {
        bail!("{location}, but systemctl daemon-reload failed ({}): {}. Rerun the install command to retry.",
            reload.status, String::from_utf8_lossy(&reload.stderr).trim());
    }
    Ok(installed)
}

fn publish_verified_unit(
    unit: &str,
    unit_dir: &Path,
    replace: bool,
) -> Result<ServiceInstallResult> {
    publish_verified_unit_with_verifier(unit, unit_dir, replace, |staged| {
        capture_service_command(
            std::process::Command::new("systemd-analyze")
                .arg("verify")
                .arg(staged),
            SERVICE_MANAGER_TIMEOUT,
        )
    })
}

fn publish_verified_unit_with_verifier(
    unit: &str,
    unit_dir: &Path,
    replace: bool,
    verify: impl FnOnce(&Path) -> Result<std::process::Output>,
) -> Result<ServiceInstallResult> {
    use std::os::unix::fs::PermissionsExt;
    let staging = tempfile::Builder::new()
        .prefix(".rust_proxy-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(unit_dir)
        .context("Failed staging a unit in the systemd unit directory")?;
    let staged = staging.path().join("rust_proxy.service");
    std::fs::write(&staged, unit)?;
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o644))?;
    let verification = verify(&staged)
        .context("systemd-analyze verify did not complete; no unit was published")?;
    if !verification.status.success() {
        bail!(
            "systemd rejected the generated unit ({}): {}",
            verification.status,
            String::from_utf8_lossy(&verification.stderr).trim()
        );
    }
    std::fs::File::open(&staged)?
        .sync_all()
        .context("Failed syncing the verified systemd unit")?;
    let dest = unit_dir.join("rust_proxy.service");
    let mut installed = ServiceInstallResult {
        unit_path: dest.clone(),
        backup_path: None,
        changed: true,
    };
    match std::fs::hard_link(&staged, &dest) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let previous = read_service_unit(&dest)?;
            if previous.contents == unit.as_bytes() {
                installed.changed = false;
                return Ok(installed);
            }
            if !replace {
                bail!("{} already contains another unit. Review it with 'systemctl cat rust_proxy', then use 'service install --replace' to preserve a backup and replace it.", dest.display());
            }
            installed.backup_path = Some(replace_verified_unit(&staged, &dest, &previous)?);
        }
        Err(error) => return Err(error).context("Failed to install the verified systemd unit"),
    }
    // Publication is already committed. A durability warning must not hide the
    // installed state or prevent the required daemon-reload from running.
    if let Err(error) = std::fs::File::open(unit_dir).and_then(|directory| directory.sync_all()) {
        tracing::warn!(path = %dest.display(), %error, "Service unit installed but directory durability sync failed");
    }
    Ok(installed)
}

struct ServiceUnitSnapshot {
    metadata: std::fs::Metadata,
    contents: Vec<u8>,
}

impl ServiceUnitSnapshot {
    fn matches(&self, other: &Self) -> bool {
        use std::os::unix::fs::MetadataExt;
        self.metadata.dev() == other.metadata.dev()
            && self.metadata.ino() == other.metadata.ino()
            && self.metadata.mode() == other.metadata.mode()
            && self.metadata.uid() == other.metadata.uid()
            && self.metadata.gid() == other.metadata.gid()
            && self.metadata.mtime() == other.metadata.mtime()
            && self.metadata.mtime_nsec() == other.metadata.mtime_nsec()
            && self.metadata.ctime() == other.metadata.ctime()
            && self.metadata.ctime_nsec() == other.metadata.ctime_nsec()
            && self.contents == other.contents
    }
}

fn read_service_unit(path: &Path) -> Result<ServiceUnitSnapshot> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // Do not follow a symlink or block opening a FIFO, including when an
    // external editor changes the directory entry after the existence check.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| {
            format!(
                "Refusing to replace unreadable or linked unit {}",
                path.display()
            )
        })?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("Refusing to replace non-regular unit {}", path.display());
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    Ok(ServiceUnitSnapshot { metadata, contents })
}

fn replace_verified_unit(
    staged: &Path,
    dest: &Path,
    previous: &ServiceUnitSnapshot,
) -> Result<PathBuf> {
    let backup = backup_service_unit(dest, previous)?;
    let current = read_service_unit(dest).with_context(|| {
        format!(
            "Existing unit changed during installation; backup retained at {}",
            backup.display()
        )
    })?;
    if !previous.matches(&current) {
        bail!(
            "Existing unit changed during installation; refusing to overwrite it. Backup retained at {}. Retry after reviewing the current unit.",
            backup.display()
        );
    }
    std::fs::rename(staged, dest).with_context(|| {
        format!(
            "Failed replacing the systemd unit; previous unit backed up at {}",
            backup.display()
        )
    })?;
    Ok(backup)
}

fn backup_service_unit(path: &Path, previous: &ServiceUnitSnapshot) -> Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    for _ in 0..128 {
        let backup = unique_sibling(path, "backup");
        let created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&backup);
        let mut file = match created {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).context("Failed creating a backup of the existing unit")
            }
        };
        // Copy the captured bytes, not a hard link: later in-place edits to the
        // old inode must never alter the retained recovery copy.
        file.write_all(&previous.contents)?;
        file.set_permissions(previous.metadata.permissions())?;
        file.sync_all().context("Failed syncing the unit backup")?;
        std::fs::File::open(nonempty_parent(path))?
            .sync_all()
            .context("Failed syncing the unit backup directory")?;
        return Ok(backup);
    }
    bail!("No unused service backup filename available")
}

fn validate_service_account(account: &str, label: &str) -> Result<()> {
    let numeric = account.bytes().all(|byte| byte.is_ascii_digit())
        && account
            .parse::<u32>()
            .is_ok_and(|id| id != u32::MAX && id != 65_535);
    let named = !account.is_empty()
        && account.len() <= 31
        && account
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && account
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if !numeric && !named {
        bail!("Service {label} must be a portable account name or valid numeric ID");
    }
    Ok(())
}

fn service_path<'a>(path: &'a Path, label: &str) -> Result<&'a str> {
    let value = path
        .to_str()
        .with_context(|| format!("Service {label} path must be UTF-8"))?;
    if value.is_empty() || value.chars().any(char::is_control) {
        bail!("Service {label} path must be nonempty and contain no control characters");
    }
    Ok(value)
}

fn absolute_service_path(path: &Path, label: &str) -> Result<PathBuf> {
    service_path(path, label)?;
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("Failed to resolve service generation directory")?
            .join(path))
    }
}

fn quote_service_value(value: &str) -> String {
    let mut quoted = String::from("\"");
    for character in value.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

fn hardening_section(config_path: &Path, state_dir: &Path) -> Result<String> {
    let config_dir = config_path.parent().unwrap_or(config_path);
    let mut section = String::new();
    section.push_str("\n# Security hardening (limited due to iptables requirement)\n");
    section.push_str("ProtectSystem=strict\n");
    // systemd sets up a new mount namespace for ExecStopPost too. If either
    // operator directory was moved after a crash, recovery still needs /run.
    for (dir, label) in [
        (config_dir, "config directory"),
        (state_dir, "state directory"),
    ] {
        let path = service_path(dir, label)?;
        section.push_str(&format!(
            "ReadWritePaths={}\n",
            quote_service_value(&format!("-{path}"))
        ));
    }
    // ReadWritePaths controls the mount namespace, not normal file permissions.
    // The common service capability contract provides DAC_OVERRIDE and CHOWN;
    // explicit write paths still constrain IO for hardened installations.
    // Manual and service instances share the ownership lock and pidfile in
    // /run. The pidfile is created and removed, so its parent must be writable.
    // Use the same xtables lock as firewall tools outside the service.
    section.push_str("ReadWritePaths=/run\n");
    section.push_str("Environment=\"XTABLES_LOCKFILE=/run/xtables.lock\"\n");
    section.push_str("PrivateTmp=true\n");
    section.push_str("ProtectHome=read-only\n");
    section.push_str("ProtectKernelTunables=true\n");
    section.push_str("ProtectKernelModules=true\n");
    section.push_str("ProtectControlGroups=true\n");
    Ok(section)
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    let value = bytes as f64;
    if value < KB {
        format!("{} B", bytes)
    } else if value < MB {
        format!("{:.1} KB", value / KB)
    } else if value < GB {
        format!("{:.1} MB", value / MB)
    } else {
        format!("{:.2} GB", value / GB)
    }
}

pub fn format_duration_since(when: Option<DateTime<Utc>>) -> String {
    let Some(ts) = when else {
        return "-".to_string();
    };
    let now = Utc::now();
    let delta = now.signed_duration_since(ts);
    if delta.num_seconds() < 0 {
        return "0s".to_string();
    }
    format_duration(delta.to_std().unwrap_or(Duration::from_secs(0)))
}

pub fn format_duration(duration: Duration) -> String {
    let mut secs = duration.as_secs();
    let days = secs / 86400;
    secs %= 86400;
    let hours = secs / 3600;
    secs %= 3600;
    let minutes = secs / 60;
    let seconds = secs % 60;

    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{}d", days));
    }
    if hours > 0 || !parts.is_empty() {
        parts.push(format!("{}h", hours));
    }
    if minutes > 0 || !parts.is_empty() {
        parts.push(format!("{}m", minutes));
    }
    parts.push(format!("{}s", seconds));

    parts.join(" ")
}

pub fn format_timeout(ms: u64) -> Result<Duration> {
    if ms == 0 {
        bail!("Timeout must be greater than 0")
    }
    Ok(Duration::from_millis(ms))
}

pub fn format_since_label(when: Option<DateTime<Utc>>) -> String {
    if let Some(ts) = when {
        let now = Utc::now();
        let delta = now.signed_duration_since(ts);
        let pretty = format_duration(delta.to_std().unwrap_or(Duration::from_secs(0)));
        format!("{pretty} ago")
    } else {
        "-".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_publication_preserves_operator_metadata_and_symlink() -> Result<()> {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("config.toml");
        let alias = directory.path().join("linked-config.toml");
        std::fs::write(&path, b"old configuration")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))?;
        symlink(&path, &alias)?;
        let before = path.metadata()?;

        let transaction = PersistenceLock::acquire(&alias)?;
        transaction.write(b"complete replacement configuration")?;

        let after = path.metadata()?;
        assert_eq!(std::fs::read(&path)?, b"complete replacement configuration");
        assert_eq!(after.permissions().mode() & 0o7777, 0o640);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        assert_ne!(
            after.ino(),
            before.ino(),
            "publication must replace atomically"
        );
        assert!(alias.symlink_metadata()?.file_type().is_symlink());
        assert_eq!(std::fs::read_link(alias)?, path);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configuration_reports_when_its_directory_is_replaced_at_commit() -> Result<()> {
        let work = tempfile::tempdir()?;
        let current = work.path().join("active");
        let retired = work.path().join("retired");
        let path = current.join("config.toml");
        std::fs::create_dir(&current)?;
        std::fs::write(&path, b"initial")?;
        let transaction = PersistenceLock::acquire(&path)?;
        let captured = transaction.detached_read_path();
        let active = current.clone();
        let old = retired.clone();
        let error = with_publication_sync_hook(
            move |_, point| {
                if point == PublicationSyncPoint::File {
                    std::fs::rename(&active, &old)?;
                    std::fs::create_dir(&active)?;
                    std::fs::write(active.join("config.toml"), b"replacement")?;
                }
                Ok(())
            },
            || transaction.write_config(b"committed"),
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("was written in the original directory"));
        assert_eq!(std::fs::read(&path)?, b"replacement");
        assert_eq!(std::fs::read(captured.as_ref())?, b"committed");
        drop(transaction);
        // A detached native reader retains its old inode without retaining
        // the flock or letting descriptor reuse redirect the read.
        let writer = PersistenceLock::acquire(&retired.join("config.toml"))?;
        writer.write_config(b"next")?;
        assert_eq!(std::fs::read(captured.as_ref())?, b"next");
        Ok(())
    }

    #[test]
    fn new_atomic_publication_is_private_and_readable_by_its_owner() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.json");
        let transaction = PersistenceLock::acquire(&path)?;
        transaction.write(b"private persisted state")?;

        let metadata = path.metadata()?;
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
        // The initial state inherits its operator's directory ownership, rather
        // than requiring every caller to pre-create a writable file.
        assert_eq!(metadata.uid(), directory.path().metadata()?.uid());
        assert_eq!(std::fs::read(path)?, b"private persisted state");
        Ok(())
    }

    #[test]
    fn durable_publication_refuses_a_symlink_created_after_inspection() -> Result<()> {
        use std::os::unix::fs::symlink;

        let work = tempfile::tempdir()?.keep();
        let path = work.join("ownership.json");
        let foreign = work.join("foreign.json");
        std::fs::write(&foreign, b"foreign recovery evidence")?;
        let target = foreign.clone();
        let error = with_publication_sync_hook(
            move |path, point| {
                if point == PublicationSyncPoint::File {
                    symlink(&target, path)?;
                }
                Ok(())
            },
            || atomic_create_durable(&path, b"new ownership"),
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert!(path.symlink_metadata()?.file_type().is_symlink());
        assert!(atomic_write_durable(&path, b"replacement ownership").is_err());
        assert_eq!(std::fs::read(&foreign)?, b"foreign recovery evidence");
        assert_eq!(std::fs::read_dir(&work)?.count(), 2);
        Ok(())
    }

    #[test]
    fn delta_publication_keeps_its_committed_result_after_directory_sync_failure() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let path = work.join("state.json");
        std::fs::write(&path, b"previous counters")?;
        let result = with_publication_sync_hook(
            |_, point| {
                if point == PublicationSyncPoint::Directory {
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                } else {
                    Ok(())
                }
            },
            || atomic_write_resolved(&path, b"already committed counters"),
        );
        result?;
        assert_eq!(std::fs::read(&path)?, b"already committed counters");
        assert_eq!(std::fs::read_dir(&work)?.count(), 1);
        Ok(())
    }

    #[test]
    fn ownership_staging_and_sync_hook_are_released_during_unwind() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let path = work.join("ownership.json");
        let unwind = std::panic::catch_unwind(|| {
            with_publication_sync_hook(
                |_, _| panic!("controlled interruption before ownership publication"),
                || atomic_create_durable(&path, b"interrupted ownership"),
            )
        });
        assert!(unwind.is_err());
        assert!(!path.exists());
        assert_eq!(std::fs::read_dir(&work)?.count(), 0);
        atomic_create_durable(&path, b"subsequent ownership")?;
        assert_eq!(std::fs::read(&path)?, b"subsequent ownership");
        assert_eq!(std::fs::read_dir(&work)?.count(), 1);
        Ok(())
    }

    #[test]
    fn target_input_redaction_preserves_routing_information() {
        for (input, expected) in [
            ("example.invalid/path", "example.invalid/path"),
            (
                "https://example.invalid/path?q=1",
                "https://example.invalid/path?q=1",
            ),
            (
                "https://public-user:public-password@example.invalid/path?q=1",
                "https://example.invalid/path?q=1",
            ),
            (
                "public-user:public-password@example.invalid/path",
                "example.invalid/path",
            ),
            (
                "https://public-user:public-password@/",
                "[invalid target URL]",
            ),
        ] {
            assert_eq!(redact_target_input(input), expected);
        }
    }

    #[test]
    fn test_parse_proxy_url_with_scheme() {
        let result = parse_proxy_url("http://proxy.example.com:8080").unwrap();
        assert_eq!(result.host, "proxy.example.com");
        assert_eq!(result.port, 8080);
    }

    #[test]
    fn test_parse_proxy_url_without_scheme() {
        let result = parse_proxy_url("proxy.example.com:3128").unwrap();
        assert_eq!(result.host, "proxy.example.com");
        assert_eq!(result.port, 3128);
    }

    #[test]
    fn ipv6_upstream_host_is_unbracketed_for_sockets_and_bracketed_for_urls() {
        for raw in [
            "http://[::1]:3128",
            "[::1]:3128",
            "http://user:password@[::1]:3128",
        ] {
            let endpoint = parse_proxy_url(raw).unwrap();
            assert_eq!(endpoint.host, "::1");
            assert_eq!(endpoint.port, 3128);
            let redacted = redact_proxy_url(raw);
            assert_eq!(redacted, "http://[::1]:3128");
            let reparsed = Url::parse(&redacted).unwrap();
            assert_eq!(
                reparsed.host(),
                Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
            );
            assert!(reparsed.username().is_empty());
            assert!(reparsed.password().is_none());
        }
        assert_eq!(
            parse_proxy_url("http://[2001:db8::1]").unwrap().host,
            "2001:db8::1"
        );
        assert_eq!(
            redact_proxy_url("http://[2001:db8::1]"),
            "http://[2001:db8::1]:80"
        );
    }

    #[test]
    fn test_parse_proxy_url_default_http_port() {
        let result = parse_proxy_url("http://proxy.example.com").unwrap();
        assert_eq!(result.host, "proxy.example.com");
        assert_eq!(result.port, 80);
        assert!(!result.tls);
    }

    #[test]
    fn https_proxy_endpoint_preserves_transport_authority_and_redaction() {
        for (raw, host, port, redacted) in [
            (
                "https://proxy.example.com",
                "proxy.example.com",
                443,
                "https://proxy.example.com:443",
            ),
            (
                "https://secret-user:secret-password@proxy.example.com:8443",
                "proxy.example.com",
                8443,
                "https://proxy.example.com:8443",
            ),
            (
                "https://secret-user:secret-password@[::1]",
                "::1",
                443,
                "https://[::1]:443",
            ),
        ] {
            let endpoint = parse_proxy_url(raw).unwrap();
            assert!(endpoint.tls);
            assert_eq!(endpoint.host, host);
            assert_eq!(endpoint.port, port);
            assert_eq!(redact_proxy_url(raw), redacted);
            assert!(!format!("{endpoint:?}").contains("secret-"));
            assert!(parse_proxy_url(redacted).unwrap().tls);
        }
    }

    #[test]
    fn test_parse_proxy_url_invalid() {
        let result = parse_proxy_url("not a valid url ::::");
        assert!(result.is_err());
    }

    #[test]
    fn proxy_endpoint_rejects_unsupported_components_and_redacts_invalid_credentials() {
        for raw in [
            "https://secret-user:secret-password@proxy.example.com/path",
            "socks5://secret-user:secret-password@proxy.example.com:1080",
            "http://secret-user:secret-password@proxy.example.com:0",
            "http://secret-user:secret-password@proxy.example.com/path",
            "http://secret-user:secret-password@proxy.example.com?query=1",
            "http://secret-user:secret-password@proxy.example.com#fragment",
            "http://secret-user:secret%ZZ-password@proxy.example.com",
        ] {
            let error = parse_proxy_url(raw).unwrap_err();
            assert!(!format!("{error:#}").contains("secret-"));
            assert!(!redact_proxy_url(raw).contains("secret-"));
        }
        let parsed =
            parse_proxy_url("http://secret-user:secret-password@proxy.example.com").unwrap();
        assert!(!format!("{parsed:?}").contains("secret-"));
        assert_eq!(
            redact_proxy_url("http://secret-user:secret-password@proxy.example.com"),
            "http://proxy.example.com:80"
        );
    }

    #[test]
    fn test_format_bytes_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1023), "1023 B");
    }

    #[test]
    fn test_format_bytes_kb() {
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(10240), "10.0 KB");
    }

    #[test]
    fn test_format_bytes_mb() {
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1024 * 1024 * 5), "5.0 MB");
    }

    #[test]
    fn test_format_bytes_gb() {
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.00 GB");
        assert_eq!(format_bytes(1024 * 1024 * 1024 * 2), "2.00 GB");
    }

    #[test]
    fn test_format_duration_seconds() {
        assert_eq!(format_duration(Duration::from_secs(0)), "0s");
        assert_eq!(format_duration(Duration::from_secs(45)), "45s");
    }

    #[test]
    fn test_format_duration_minutes() {
        assert_eq!(format_duration(Duration::from_secs(60)), "1m 0s");
        assert_eq!(format_duration(Duration::from_secs(90)), "1m 30s");
        assert_eq!(format_duration(Duration::from_secs(3599)), "59m 59s");
    }

    #[test]
    fn test_format_duration_hours() {
        assert_eq!(format_duration(Duration::from_secs(3600)), "1h 0m 0s");
        assert_eq!(format_duration(Duration::from_secs(7200)), "2h 0m 0s");
        assert_eq!(format_duration(Duration::from_secs(3661)), "1h 1m 1s");
    }

    #[test]
    fn test_format_duration_days() {
        assert_eq!(format_duration(Duration::from_secs(86400)), "1d 0h 0m 0s");
        assert_eq!(format_duration(Duration::from_secs(90061)), "1d 1h 1m 1s");
    }

    #[test]
    fn test_format_timeout_valid() {
        let result = format_timeout(1000).unwrap();
        assert_eq!(result, Duration::from_millis(1000));
    }

    #[test]
    fn test_format_timeout_zero() {
        let result = format_timeout(0);
        assert!(result.is_err());
    }

    #[test]
    fn test_format_duration_since_none() {
        assert_eq!(format_duration_since(None), "-");
    }

    #[test]
    fn test_format_since_label_none() {
        assert_eq!(format_since_label(None), "-");
    }

    #[test]
    fn test_dry_run_new() {
        let dry_run = DryRun::new(true);
        assert!(dry_run.is_enabled());

        let dry_run = DryRun::new(false);
        assert!(!dry_run.is_enabled());
    }

    #[test]
    fn test_dry_run_default() {
        let dry_run = DryRun::default();
        assert!(!dry_run.is_enabled());
    }

    #[test]
    fn test_dry_run_from_bool() {
        let dry_run: DryRun = true.into();
        assert!(dry_run.is_enabled());

        let dry_run: DryRun = false.into();
        assert!(!dry_run.is_enabled());
    }

    #[test]
    fn test_dry_run_would_do_enabled() {
        let dry_run = DryRun::new(true);
        // When enabled, would_do returns true (skip action)
        assert!(dry_run.would_do("test action"));
    }

    #[test]
    fn test_dry_run_would_do_disabled() {
        let dry_run = DryRun::new(false);
        // When disabled, would_do returns false (execute action)
        assert!(!dry_run.would_do("test action"));
    }

    #[test]
    fn test_dry_run_would_do_fmt_enabled() {
        let dry_run = DryRun::new(true);
        let proxy_id = "test-proxy";
        // When enabled, would_do_fmt returns true (skip action)
        assert!(dry_run.would_do_fmt(format_args!("remove proxy '{}'", proxy_id)));
    }

    #[test]
    fn test_dry_run_would_do_fmt_disabled() {
        let dry_run = DryRun::new(false);
        let proxy_id = "test-proxy";
        // When disabled, would_do_fmt returns false (execute action)
        assert!(!dry_run.would_do_fmt(format_args!("remove proxy '{}'", proxy_id)));
    }

    #[test]
    fn test_dry_run_execute_or_skip_enabled() {
        let dry_run = DryRun::new(true);
        let mut executed = false;
        let result: std::result::Result<i32, &str> = dry_run.execute_or_skip(
            "test action",
            || {
                executed = true;
                Ok(42)
            },
            || Ok(0),
        );
        assert!(!executed);
        assert_eq!(result.unwrap(), 0);
    }

    #[test]
    fn test_dry_run_execute_or_skip_disabled() {
        let dry_run = DryRun::new(false);
        let mut executed = false;
        let result: std::result::Result<i32, &str> = dry_run.execute_or_skip(
            "test action",
            || {
                executed = true;
                Ok(42)
            },
            || Ok(0),
        );
        assert!(executed);
        assert_eq!(result.unwrap(), 42);
    }

    fn service_manager_output(stdout: &str, success: bool) -> std::process::Output {
        use std::os::unix::process::ExitStatusExt;
        std::process::Output {
            status: std::process::ExitStatus::from_raw(if success { 0 } else { 1 << 8 }),
            stdout: stdout.as_bytes().to_vec(),
            stderr: if success {
                Vec::new()
            } else {
                b"controlled manager failure".to_vec()
            },
        }
    }

    fn service_manager_properties(
        fragment: Option<&Path>,
        active: &str,
        sub: &str,
        main_pid: u32,
        control_pid: u32,
    ) -> String {
        format!(
            "LoadState={}\nActiveState={active}\nSubState={sub}\nMainPID={main_pid}\nControlPID={control_pid}\nFragmentPath={}\n",
            if fragment.is_some() { "loaded" } else { "not-found" },
            fragment.map(|path| path.display().to_string()).unwrap_or_default()
        )
    }

    #[test]
    fn service_uninstall_stops_recovers_and_archives_before_reloading() -> Result<()> {
        use std::cell::RefCell;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let directory = tempfile::tempdir()?;
        let unit = directory.path().join(SERVICE_UNIT_NAME);
        let contents = b"[Service]\nExecStart=/operator/chosen/binary daemon\n# operator edit\n";
        std::fs::write(&unit, contents)?;
        std::fs::set_permissions(&unit, std::fs::Permissions::from_mode(0o640))?;
        let inode = unit.metadata()?.ino();
        let dropins = directory.path().join("rust_proxy.service.d");
        std::fs::create_dir(&dropins)?;
        std::fs::write(dropins.join("override.conf"), "keep override")?;
        std::fs::write(directory.path().join("rust_proxy.env"), "keep credentials")?;
        let events = RefCell::new(Vec::new());
        let mut observations = 0;
        let removed = uninstall_service_unit_with_runner(
            directory.path(),
            || {
                events.borrow_mut().push("recover".to_owned());
                assert!(unit.exists(), "recovery must retain the stop hook");
                Ok(())
            },
            |args, budget| {
                events.borrow_mut().push(args[0].to_owned());
                match args[0] {
                    "show" => {
                        observations += 1;
                        let state = match observations {
                            1 => {
                                service_manager_properties(Some(&unit), "active", "running", 123, 0)
                            }
                            2..=4 => {
                                service_manager_properties(Some(&unit), "inactive", "dead", 0, 0)
                            }
                            5 => service_manager_properties(None, "inactive", "dead", 0, 0),
                            _ => panic!("unexpected manager observation"),
                        };
                        Ok(service_manager_output(&state, true))
                    }
                    "stop" => {
                        assert_eq!(args, ["stop", SERVICE_UNIT_NAME]);
                        assert_eq!(budget, SERVICE_STOP_TIMEOUT);
                        Ok(service_manager_output("", true))
                    }
                    "disable" => {
                        assert_eq!(args, ["disable", "--no-reload", SERVICE_UNIT_NAME]);
                        assert!(events.borrow().iter().any(|event| event == "recover"));
                        assert!(unit.exists());
                        Ok(service_manager_output("", true))
                    }
                    "daemon-reload" => {
                        assert!(!unit.exists(), "archive must precede the reload");
                        Ok(service_manager_output("", true))
                    }
                    _ => panic!("unexpected manager mutation"),
                }
            },
        )?;
        assert_eq!(
            *events.borrow(),
            [
                "show",
                "stop",
                "show",
                "recover",
                "show",
                "disable",
                "show",
                "daemon-reload",
                "show"
            ]
        );
        assert_eq!(removed.unit_path, unit);
        assert!(removed.changed);
        assert!(removed.remaining_fragment_path.is_none());
        let archive = removed.archive_path.context("missing archived unit")?;
        assert_eq!(std::fs::read(&archive)?, contents);
        assert_eq!(archive.metadata()?.ino(), inode);
        assert_eq!(archive.metadata()?.mode() & 0o777, 0o640);
        assert_eq!(
            std::fs::read_to_string(dropins.join("override.conf"))?,
            "keep override"
        );
        assert_eq!(
            std::fs::read_to_string(directory.path().join("rust_proxy.env"))?,
            "keep credentials"
        );
        Ok(())
    }

    #[test]
    fn service_uninstall_preserves_unit_when_a_required_phase_fails() -> Result<()> {
        use std::cell::Cell;
        for phase in [
            "inspect",
            "stop",
            "inspect-stopped",
            "recover",
            "inspect-recovered",
            "disable",
            "inspect-disabled",
        ] {
            let directory = tempfile::tempdir()?;
            let unit = directory.path().join(SERVICE_UNIT_NAME);
            std::fs::write(&unit, "original service")?;
            let recovered = Cell::new(false);
            let mut observations = 0;
            let mut actions = Vec::new();
            let error = uninstall_service_unit_with_runner(
                directory.path(),
                || {
                    recovered.set(true);
                    if phase == "recover" {
                        bail!("controlled receipt recovery failure")
                    }
                    Ok(())
                },
                |args, _| {
                    actions.push(args[0].to_owned());
                    let current = if args[0] == "show" {
                        observations += 1;
                        match observations {
                            1 => "inspect",
                            2 => "inspect-stopped",
                            3 => "inspect-recovered",
                            4 => "inspect-disabled",
                            _ => panic!("continued after required failure"),
                        }
                    } else {
                        args[0]
                    };
                    let state = service_manager_properties(Some(&unit), "inactive", "dead", 0, 0);
                    Ok(service_manager_output(
                        if args[0] == "show" { &state } else { "" },
                        current != phase,
                    ))
                },
            )
            .unwrap_err();
            assert!(
                format!("{error:#}").contains("controlled"),
                "{phase}: {error:#}"
            );
            assert_eq!(
                std::fs::read_to_string(&unit)?,
                "original service",
                "{phase}"
            );
            assert_eq!(std::fs::read_dir(directory.path())?.count(), 1, "{phase}");
            assert!(!actions.iter().any(|action| action == "daemon-reload"));
            assert_eq!(
                recovered.get(),
                matches!(
                    phase,
                    "recover" | "inspect-recovered" | "disable" | "inspect-disabled"
                )
            );
        }
        Ok(())
    }

    #[test]
    fn service_uninstall_requires_exact_fragment_and_verified_stopped_processes() -> Result<()> {
        for (active, sub, main_pid, control_pid) in [
            ("active", "running", 100, 0),
            ("deactivating", "stop-sigterm", 0, 101),
            ("failed", "failed", 0, 0),
            ("inactive", "dead", 102, 0),
            ("inactive", "dead", 0, 103),
            ("inactive", "unknown", 0, 0),
        ] {
            let directory = tempfile::tempdir()?;
            let unit = directory.path().join(SERVICE_UNIT_NAME);
            std::fs::write(&unit, "must remain installed")?;
            let mut observations = 0;
            let error = uninstall_service_unit_with_runner(
                directory.path(),
                || panic!("unverified stop must not reach recovery"),
                |args, _| {
                    assert!(matches!(args[0], "show" | "stop"));
                    if args[0] == "stop" {
                        return Ok(service_manager_output("", true));
                    }
                    observations += 1;
                    let state = if observations == 1 {
                        service_manager_properties(Some(&unit), "active", "running", 123, 0)
                    } else {
                        service_manager_properties(Some(&unit), active, sub, main_pid, control_pid)
                    };
                    Ok(service_manager_output(&state, true))
                },
            )
            .unwrap_err();
            assert!(format!("{error:#}").contains("not confirmed stopped"));
            assert_eq!(std::fs::read_to_string(&unit)?, "must remain installed");
        }
        for local_exists in [false, true] {
            let directory = tempfile::tempdir()?;
            let unit = directory.path().join(SERVICE_UNIT_NAME);
            if local_exists {
                std::fs::write(&unit, "local override")?;
            }
            let foreign = Path::new("/usr/lib/systemd/system/rust_proxy.service");
            let error = uninstall_service_unit_with_runner(
                directory.path(),
                || panic!("foreign manager identity must not reach recovery"),
                |args, _| {
                    assert_eq!(args[0], "show");
                    Ok(service_manager_output(
                        &service_manager_properties(Some(foreign), "inactive", "dead", 0, 0),
                        true,
                    ))
                },
            )
            .unwrap_err();
            assert!(error.to_string().contains("another service fragment"));
            assert_eq!(unit.exists(), local_exists);
        }
        Ok(())
    }

    #[test]
    fn service_uninstall_refuses_changed_units_and_preserves_special_files() -> Result<()> {
        use std::os::unix::fs::symlink;
        for change in ["file", "fragment"] {
            let directory = tempfile::tempdir()?;
            let unit = directory.path().join(SERVICE_UNIT_NAME);
            std::fs::write(&unit, "original service")?;
            let mut disabled = false;
            let error = uninstall_service_unit_with_runner(
                directory.path(),
                || Ok(()),
                |args, _| match args[0] {
                    "disable" => {
                        disabled = true;
                        if change == "file" {
                            std::fs::write(&unit, "concurrent operator edit")?;
                        }
                        Ok(service_manager_output("", true))
                    }
                    "show" => {
                        let fragment = if disabled && change == "fragment" {
                            Path::new("/usr/lib/systemd/system/rust_proxy.service")
                        } else {
                            &unit
                        };
                        Ok(service_manager_output(
                            &service_manager_properties(Some(fragment), "inactive", "dead", 0, 0),
                            true,
                        ))
                    }
                    "stop" => Ok(service_manager_output("", true)),
                    _ => panic!("changed unit must not be archived or reloaded"),
                },
            )
            .unwrap_err();
            assert!(disabled);
            assert!(error.to_string().contains(if change == "file" {
                "changed during uninstall"
            } else {
                "another service fragment"
            }));
            assert_eq!(
                std::fs::read_to_string(&unit)?,
                if change == "file" {
                    "concurrent operator edit"
                } else {
                    "original service"
                }
            );
            assert_eq!(std::fs::read_dir(directory.path())?.count(), 1);
        }
        for kind in ["symlink", "directory", "fifo"] {
            let directory = tempfile::tempdir()?;
            let unit = directory.path().join(SERVICE_UNIT_NAME);
            let outside = directory.path().join("operator-unit");
            std::fs::write(&outside, "preserved operator unit")?;
            match kind {
                "symlink" => symlink(&outside, &unit)?,
                "directory" => std::fs::create_dir(&unit)?,
                "fifo" => {
                    use std::os::unix::ffi::OsStrExt;
                    let name = std::ffi::CString::new(unit.as_os_str().as_bytes())?;
                    // SAFETY: name points to a live NUL-terminated test-owned path.
                    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
                        return Err(std::io::Error::last_os_error().into());
                    }
                }
                _ => unreachable!(),
            }
            assert!(uninstall_service_unit_with_runner(
                directory.path(),
                || panic!("special unit cannot authorize recovery"),
                |_, _| panic!("special unit cannot authorize manager changes"),
            )
            .is_err());
            assert!(unit.symlink_metadata().is_ok());
            assert_eq!(
                std::fs::read_to_string(&outside)?,
                "preserved operator unit"
            );
        }
        Ok(())
    }

    #[test]
    fn service_uninstall_reload_failure_retains_archive_and_supports_missing_unit_retry(
    ) -> Result<()> {
        let directory = tempfile::tempdir()?;
        let unit = directory.path().join(SERVICE_UNIT_NAME);
        std::fs::write(&unit, "archived service")?;
        let error = uninstall_service_unit_with_runner(
            directory.path(),
            || Ok(()),
            |args, _| {
                let state = service_manager_properties(Some(&unit), "inactive", "dead", 0, 0);
                Ok(service_manager_output(
                    if args[0] == "show" { &state } else { "" },
                    args[0] != "daemon-reload",
                ))
            },
        )
        .unwrap_err();
        let archives: Vec<_> = std::fs::read_dir(directory.path())?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<_>>()?;
        assert_eq!(archives.len(), 1);
        assert_eq!(std::fs::read_to_string(&archives[0])?, "archived service");
        assert!(!unit.exists());
        assert!(error
            .to_string()
            .contains(&archives[0].display().to_string()));
        assert!(error.to_string().contains("daemon-reload failed"));

        let mut observations = 0;
        let retried = uninstall_service_unit_with_runner(
            directory.path(),
            || Ok(()),
            |args, _| {
                assert!(matches!(args[0], "show" | "daemon-reload"));
                if args[0] == "show" {
                    observations += 1;
                    let state = service_manager_properties(
                        (observations == 1).then_some(unit.as_path()),
                        "inactive",
                        "dead",
                        0,
                        0,
                    );
                    Ok(service_manager_output(&state, true))
                } else {
                    Ok(service_manager_output("", true))
                }
            },
        )?;
        assert!(!retried.changed);
        assert!(retried.archive_path.is_none());
        assert!(retried.remaining_fragment_path.is_none());
        assert_eq!(std::fs::read_to_string(&archives[0])?, "archived service");

        let failure = uninstall_service_unit_with_runner(
            directory.path(),
            || panic!("missing active unit must not authorize recovery"),
            |args, _| {
                assert_eq!(args[0], "show");
                Ok(service_manager_output(
                    &service_manager_properties(Some(&unit), "active", "running", 45, 0),
                    true,
                ))
            },
        )
        .unwrap_err();
        assert!(failure
            .to_string()
            .contains("while the service may be running"));
        Ok(())
    }

    #[test]
    fn service_uninstall_rechecks_before_stop_and_disable() -> Result<()> {
        use std::cell::Cell;
        for change in [
            "inspect-file",
            "recover-file",
            "recover-fragment",
            "recover-active",
        ] {
            let directory = tempfile::tempdir()?;
            let unit = directory.path().join(SERVICE_UNIT_NAME);
            std::fs::write(&unit, "original service")?;
            let recovered = Cell::new(false);
            let mut stopped = false;
            let error = uninstall_service_unit_with_runner(
                directory.path(),
                || {
                    recovered.set(true);
                    if change == "recover-file" {
                        std::fs::write(&unit, "operator edit during recovery")?;
                    }
                    Ok(())
                },
                |args, _| match args[0] {
                    "show" => {
                        if change == "inspect-file" {
                            std::fs::write(&unit, "operator edit during inspection")?;
                        }
                        let fragment = if recovered.get() && change == "recover-fragment" {
                            Path::new("/usr/lib/systemd/system/rust_proxy.service")
                        } else {
                            &unit
                        };
                        let active = recovered.get() && change == "recover-active";
                        let state = service_manager_properties(
                            Some(fragment),
                            if active { "active" } else { "inactive" },
                            if active { "running" } else { "dead" },
                            if active { 987 } else { 0 },
                            0,
                        );
                        Ok(service_manager_output(&state, true))
                    }
                    "stop" => {
                        assert_ne!(change, "inspect-file", "must recheck before stopping");
                        stopped = true;
                        Ok(service_manager_output("", true))
                    }
                    _ => panic!("changed service must not be disabled or reloaded"),
                },
            )
            .unwrap_err();
            let expected_error = match change {
                "inspect-file" | "recover-file" => "changed during uninstall",
                "recover-fragment" => "another service fragment",
                "recover-active" => "not confirmed stopped",
                _ => unreachable!(),
            };
            assert!(
                format!("{error:#}").contains(expected_error),
                "{change}: {error:#}"
            );
            assert_eq!(stopped, change != "inspect-file");
            assert_eq!(recovered.get(), change != "inspect-file");
            assert_eq!(std::fs::read_dir(directory.path())?.count(), 1);
            assert_eq!(
                std::fs::read_to_string(&unit)?,
                match change {
                    "inspect-file" => "operator edit during inspection",
                    "recover-file" => "operator edit during recovery",
                    _ => "original service",
                },
            );
        }
        Ok(())
    }

    #[test]
    fn service_uninstall_reports_vendor_fallback_and_rejects_stale_reload() -> Result<()> {
        for stale in [false, true] {
            let directory = tempfile::tempdir()?;
            let unit = directory.path().join(SERVICE_UNIT_NAME);
            let vendor = Path::new("/usr/lib/systemd/system/rust_proxy.service");
            std::fs::write(&unit, "local service override")?;
            let mut reloaded = false;
            let result = uninstall_service_unit_with_runner(
                directory.path(),
                || Ok(()),
                |args, _| {
                    if reloaded {
                        assert_eq!(args[0], "show", "vendor fallback must not be mutated");
                    }
                    match args[0] {
                        "show" => {
                            let fragment = if reloaded && !stale { vendor } else { &unit };
                            let state = service_manager_properties(
                                Some(fragment),
                                "inactive",
                                "dead",
                                0,
                                0,
                            );
                            Ok(service_manager_output(&state, true))
                        }
                        "daemon-reload" => {
                            reloaded = true;
                            Ok(service_manager_output("", true))
                        }
                        "stop" | "disable" => Ok(service_manager_output("", true)),
                        _ => panic!("unexpected service manager command"),
                    }
                },
            );
            let archive = std::fs::read_dir(directory.path())?
                .next()
                .context("missing retained archive")??
                .path();
            assert!(!unit.exists());
            assert_eq!(std::fs::read_to_string(&archive)?, "local service override");
            if stale {
                let error = result.unwrap_err();
                assert!(error
                    .to_string()
                    .contains("still reports the removed local fragment"));
                assert!(error.to_string().contains(&archive.display().to_string()));
            } else {
                let removed = result?;
                assert!(removed.changed);
                assert_eq!(removed.archive_path.as_deref(), Some(archive.as_path()));
                assert_eq!(removed.remaining_fragment_path.as_deref(), Some(vendor));
            }
        }
        Ok(())
    }

    #[test]
    fn service_uninstall_rejects_incomplete_or_malformed_manager_state() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let unit = directory.path().join(SERVICE_UNIT_NAME);
        std::fs::write(&unit, "preserved service")?;
        let valid = service_manager_properties(Some(&unit), "inactive", "dead", 0, 0);
        let missing_fragment = valid
            .lines()
            .filter(|line| !line.starts_with("FragmentPath="))
            .collect::<Vec<_>>()
            .join("\n");
        for (state, expected_error) in [
            (String::new(), "Missing service manager property"),
            (
                "not a property".to_owned(),
                "Malformed service manager property",
            ),
            (
                missing_fragment,
                "Missing service manager property: FragmentPath",
            ),
            (
                valid.replace("ControlPID=0", "ControlPID=not-a-pid"),
                "Invalid service ControlPID",
            ),
            (
                format!("{valid}MainPID=100\n"),
                "Duplicate service manager property: MainPID",
            ),
        ] {
            let error = uninstall_service_unit_with_runner(
                directory.path(),
                || panic!("unverified properties must not authorize recovery"),
                |args, _| {
                    assert_eq!(args[0], "show");
                    assert!(
                        args.contains(&"--all"),
                        "empty FragmentPath must be requested"
                    );
                    Ok(service_manager_output(&state, true))
                },
            )
            .unwrap_err();
            assert!(error.to_string().contains(expected_error), "{error:#}");
            assert_eq!(std::fs::read_to_string(&unit)?, "preserved service");
            assert_eq!(std::fs::read_dir(directory.path())?.count(), 1);
        }
        Ok(())
    }

    #[test]
    fn service_archive_never_overwrites_an_existing_backup() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let unit = directory.path().join(SERVICE_UNIT_NAME);
        let archive = directory.path().join("rust_proxy.service.removed");
        std::fs::write(&unit, "current service")?;
        std::fs::write(&archive, "previously archived service")?;
        let error = rename_service_unit_noreplace(&unit, &archive).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&unit)?, "current service");
        assert_eq!(
            std::fs::read_to_string(&archive)?,
            "previously archived service"
        );
        Ok(())
    }

    #[test]
    fn service_command_capture_bounds_time_and_output() -> Result<()> {
        let captured = capture_service_command(
            std::process::Command::new("/bin/sh").args([
                "-c",
                "printf 'captured stdout'; printf 'captured stderr' >&2; exit 7",
            ]),
            Duration::from_secs(2),
        )?;
        assert_eq!(captured.status.code(), Some(7));
        assert_eq!(captured.stdout, b"captured stdout");
        assert_eq!(captured.stderr, b"captured stderr");

        let timeout = capture_service_command(
            std::process::Command::new("/bin/sh").args(["-c", "exec sleep 5"]),
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert!(timeout.to_string().contains("budget"));

        let excessive = capture_service_command(
            std::process::Command::new("/bin/sh").args(["-c", "exec head -c 65537 /dev/zero"]),
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(excessive.to_string().contains("capture limit"));
        Ok(())
    }

    #[test]
    fn install_verifies_unit_and_preserves_existing_systemd_configuration() -> Result<()> {
        use std::os::unix::fs::{symlink, MetadataExt};
        if matches!(
            std::process::Command::new("systemd-analyze").arg("--version").output(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("rust_proxy.service");
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let unit = generate_service_file(
            Path::new("/bin/true"),
            Path::new("/etc/rust_proxy/config.toml"),
            "root",
            "root",
            true,
        )?;
        assert!(publish_verified_unit("[Service]\nExecStart=\n", directory.path(), false).is_err());
        assert!(!dest.exists());
        let installed = publish_verified_unit(&unit, directory.path(), false)?;
        assert_eq!(installed.unit_path, dest);
        assert!(installed.changed);
        assert!(installed.backup_path.is_none());
        let inode = dest.metadata()?.ino();
        let identical = publish_verified_unit(&unit, directory.path(), false)?;
        assert!(!identical.changed);
        assert!(identical.backup_path.is_none());
        assert_eq!(dest.metadata()?.ino(), inode);
        assert_eq!(std::fs::read_to_string(&dest)?, unit);
        let edited = unit.replace("RestartSec=5", "RestartSec=20");
        std::fs::write(&dest, &edited)?;
        assert!(publish_verified_unit(&unit, directory.path(), false).is_err());
        assert_eq!(std::fs::read_to_string(&dest)?, edited);
        let linked = tempfile::tempdir()?;
        symlink(&dest, linked.path().join("rust_proxy.service"))?;
        assert!(publish_verified_unit(&edited, linked.path(), false).is_err());
        assert!(publish_verified_unit(&edited, linked.path(), true).is_err());
        assert_eq!(std::fs::read_to_string(&dest)?, edited);
        let nonregular = tempfile::tempdir()?;
        std::fs::create_dir(nonregular.path().join("rust_proxy.service"))?;
        assert!(publish_verified_unit(&unit, nonregular.path(), true).is_err());
        assert!(nonregular.path().join("rust_proxy.service").is_dir());
        Ok(())
    }

    #[test]
    fn service_replacement_preserves_independent_backups_and_identical_retries() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if matches!(
            std::process::Command::new("systemd-analyze").arg("--version").output(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            return Ok(());
        }
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("rust_proxy.service");
        let original = "[Service]\nExecStart=/bin/true\nRestartSec=5\n";
        let replacement = "[Service]\nExecStart=/bin/true\nRestartSec=20\n";
        std::fs::write(&dest, original)?;
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o640))?;
        let old_inode = dest.metadata()?.ino();
        let old_handle = std::fs::OpenOptions::new().write(true).open(&dest)?;

        // Invalid replacement never modifies the old unit or creates a backup.
        assert!(publish_verified_unit("[Service]\nExecStart=\n", directory.path(), true).is_err());
        assert_eq!(std::fs::read_to_string(&dest)?, original);
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 1);

        let installed = publish_verified_unit(replacement, directory.path(), true)?;
        assert!(installed.changed);
        assert_eq!(installed.unit_path, dest);
        let backup = installed
            .backup_path
            .context("replacement must retain a backup")?;
        assert_ne!(dest.metadata()?.ino(), old_inode);
        assert_ne!(backup.metadata()?.ino(), old_inode);
        assert_eq!(backup.metadata()?.mode() & 0o777, 0o640);
        assert_eq!(std::fs::read_to_string(&backup)?, original);
        assert_eq!(std::fs::read_to_string(&dest)?, replacement);

        // A writer holding the old inode cannot alter the recovery copy.
        old_handle.set_len(0)?;
        assert_eq!(std::fs::read_to_string(&backup)?, original);
        let retry = publish_verified_unit(replacement, directory.path(), true)?;
        assert!(!retry.changed);
        assert!(retry.backup_path.is_none());
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 2);

        let second = publish_verified_unit(original, directory.path(), true)?;
        let second_backup = second
            .backup_path
            .context("second replacement backup missing")?;
        assert_ne!(backup, second_backup);
        assert_eq!(std::fs::read_to_string(&second_backup)?, replacement);
        assert_eq!(std::fs::read_to_string(&backup)?, original);
        assert_eq!(std::fs::read_to_string(&dest)?, original);
        Ok(())
    }

    #[test]
    fn service_verifier_failure_never_publishes_or_backs_up_a_unit() -> Result<()> {
        let original = "[Service]\nExecStart=/bin/true\nRestartSec=5\n";
        let replacement = "[Service]\nExecStart=/bin/true\nRestartSec=20\n";
        for has_previous in [false, true] {
            for (command, budget, expected_error) in [
                (
                    "exec sleep 5",
                    Duration::from_millis(50),
                    "execution budget",
                ),
                (
                    "exec head -c 65537 /dev/zero",
                    Duration::from_secs(2),
                    "capture limit",
                ),
            ] {
                let directory = tempfile::tempdir()?;
                let dest = directory.path().join(SERVICE_UNIT_NAME);
                if has_previous {
                    std::fs::write(&dest, original)?;
                }
                let error = publish_verified_unit_with_verifier(
                    replacement,
                    directory.path(),
                    true,
                    |staged| {
                        assert_eq!(std::fs::read_to_string(staged)?, replacement);
                        assert_eq!(dest.exists(), has_previous);
                        capture_service_command(
                            std::process::Command::new("/bin/sh").args(["-c", command]),
                            budget,
                        )
                    },
                )
                .unwrap_err();
                assert!(error.to_string().contains("no unit was published"));
                assert!(format!("{error:#}").contains(expected_error), "{error:#}");
                assert_eq!(dest.exists(), has_previous);
                if has_previous {
                    assert_eq!(std::fs::read_to_string(&dest)?, original);
                }
                assert_eq!(
                    std::fs::read_dir(directory.path())?.count(),
                    usize::from(has_previous)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn service_reload_failure_keeps_installed_unit_and_backup_for_retry() -> Result<()> {
        use std::os::unix::process::ExitStatusExt;
        if matches!(
            std::process::Command::new("systemd-analyze").arg("--version").output(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            return Ok(());
        }
        let original = "[Service]\nExecStart=/bin/true\nRestartSec=5\n";
        let replacement = "[Service]\nExecStart=/bin/true\nRestartSec=20\n";
        for failure in ["exit", "timeout", "output-limit"] {
            let directory = tempfile::tempdir()?;
            let dest = directory.path().join(SERVICE_UNIT_NAME);
            std::fs::write(&dest, original)?;
            let error =
                install_service_unit_with_reload(replacement, directory.path(), true, || {
                    assert_eq!(std::fs::read_to_string(&dest).unwrap(), replacement);
                    if failure == "exit" {
                        return Ok(std::process::Output {
                            status: std::process::ExitStatus::from_raw(1 << 8),
                            stdout: Vec::new(),
                            stderr: b"controlled manager rejection".to_vec(),
                        });
                    }
                    let (command, budget) = if failure == "timeout" {
                        ("exec sleep 5", Duration::from_millis(50))
                    } else {
                        ("exec head -c 65537 /dev/zero", Duration::from_secs(2))
                    };
                    capture_service_command(
                        std::process::Command::new("/bin/sh").args(["-c", command]),
                        budget,
                    )
                })
                .unwrap_err();
            let backups: Vec<_> = std::fs::read_dir(directory.path())?
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path != &dest)
                .collect();
            assert_eq!(backups.len(), 1);
            assert_eq!(std::fs::read_to_string(&backups[0])?, original);
            let message = format!("{error:#}");
            assert!(message.contains("Unit installed at"));
            assert!(message.contains(&dest.display().to_string()));
            assert!(message.contains(&backups[0].display().to_string()));
            let expected_error = match failure {
                "exit" => "controlled manager rejection",
                "timeout" => "execution budget",
                "output-limit" => "capture limit",
                _ => unreachable!(),
            };
            assert!(message.contains(expected_error), "{failure}: {message}");
            assert_eq!(std::fs::read_to_string(&dest)?, replacement);

            // The retry needs no --replace and must not destroy the original backup.
            let retried =
                install_service_unit_with_reload(replacement, directory.path(), false, || {
                    Ok(std::process::Output {
                        status: std::process::ExitStatus::from_raw(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    })
                })?;
            assert!(!retried.changed);
            assert!(retried.backup_path.is_none());
            assert_eq!(std::fs::read_to_string(&backups[0])?, original);
            assert_eq!(std::fs::read_dir(directory.path())?.count(), 2);
        }
        Ok(())
    }

    #[test]
    fn service_replacement_refuses_concurrent_edits_and_retains_backup() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let dest = directory.path().join("rust_proxy.service");
        let staged = directory.path().join("staged.service");
        std::fs::write(&staged, "new verified unit")?;
        std::fs::write(&dest, "original")?;
        let previous = read_service_unit(&dest)?;
        let replacement = directory.path().join("replacement");
        std::fs::write(&replacement, "original")?;
        std::fs::rename(&replacement, &dest)?;
        let error = replace_verified_unit(&staged, &dest, &previous).unwrap_err();
        assert!(error.to_string().contains("changed during installation"));
        assert_eq!(std::fs::read_to_string(&dest)?, "original");
        assert_eq!(std::fs::read_to_string(&staged)?, "new verified unit");
        let previous = read_service_unit(&dest)?;
        std::fs::write(&dest, "modified")?;
        let error = replace_verified_unit(&staged, &dest, &previous).unwrap_err();
        assert!(error.to_string().contains("changed during installation"));
        assert_eq!(std::fs::read_to_string(&dest)?, "modified");
        assert_eq!(std::fs::read_to_string(&staged)?, "new verified unit");
        let mut backups = 0;
        for entry in std::fs::read_dir(directory.path())? {
            let path = entry?.path();
            if path != dest && path != staged {
                backups += 1;
                assert_eq!(std::fs::read_to_string(path)?, "original");
            }
        }
        assert_eq!(backups, 2);
        Ok(())
    }

    #[test]
    fn service_readiness_notify_socket_contract() -> Result<()> {
        use std::ffi::OsStr;
        use std::os::unix::net::UnixDatagram;

        assert!(service_readiness_socket(None)?.is_none());
        assert!(service_readiness_socket(Some(OsStr::new("")))?.is_none());
        assert!(service_readiness_socket(Some(OsStr::new("relative.sock"))).is_err());
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("notify");
        assert!(service_readiness_socket(Some(path.as_os_str())).is_err());

        let receiver = UnixDatagram::bind(&path)?;
        receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
        let sender = service_readiness_socket(Some(path.as_os_str()))?.unwrap();
        sender.send(b"READY=1")?;
        let mut buf = [0; 32];
        let received = receiver.recv(&mut buf)?;
        assert_eq!(&buf[..received], b"READY=1");
        drop(receiver);
        assert!(sender.send(b"READY=1").is_err());

        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr;

            let name = format!("rp-readiness-{}", std::process::id());
            let receiver = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name)?)?;
            receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
            let address = format!("@{name}");
            let sender = service_readiness_socket(Some(OsStr::new(&address)))?.unwrap();
            sender.send(b"READY=1")?;
            let received = receiver.recv(&mut buf)?;
            assert_eq!(&buf[..received], b"READY=1");
        }
        Ok(())
    }

    #[test]
    fn test_generate_service_file_basic() -> Result<()> {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let binary = std::path::Path::new("/usr/local/bin/rust_proxy");
        let config = std::path::Path::new("/etc/rust_proxy/config.toml");
        let service = generate_service_file(binary, config, "root", "root", false)?;
        for required in [
            "Description=rust_proxy - Targeted transparent proxy daemon",
            "After=network-online.target",
            "Wants=network-online.target",
            "Type=notify",
            "NotifyAccess=main",
            "ExecStartPre=\":/usr/local/bin/rust_proxy\" cleanup-stale",
            "ExecStopPost=\":/usr/local/bin/rust_proxy\" cleanup-stale --recorded-only",
            "ExecStart=\":/usr/local/bin/rust_proxy\" daemon",
            "ExecReload=/bin/kill -HUP $MAINPID",
            "EnvironmentFile=-/etc/rust_proxy.env",
            "Environment=\"RUST_PROXY_CONFIG=/etc/rust_proxy/config.toml\"",
            "User=root",
            "Group=root",
            "Restart=on-failure",
            "RestartSec=5",
            "TimeoutStopSec=330",
            "StandardOutput=journal",
            "StandardError=journal",
            "SyslogIdentifier=rust_proxy",
            "WantedBy=multi-user.target",
        ] {
            assert_eq!(
                service.lines().filter(|line| *line == required).count(),
                1,
                "missing or duplicate directive: {required}"
            );
        }
        assert_eq!(
            service
                .lines()
                .filter(|line| line.starts_with('['))
                .collect::<Vec<_>>(),
            ["[Unit]", "[Service]", "[Install]"]
        );
        for directive in [
            "ProtectSystem=",
            "ReadWritePaths=",
            "AmbientCapabilities=",
            "CapabilityBoundingSet=",
            "PrivateTmp=",
            "ProtectHome=",
            "NoNewPrivileges=",
        ] {
            assert!(!service.lines().any(|line| line.starts_with(directive)));
        }
        for line in service.lines() {
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }
            assert!(line.contains('='), "invalid unit directive: {line}");
        }
        assert!(!service.contains("{{"));
        assert!(!service.contains("}}"));

        // Runtime consumption: the emitted Environment line must actually
        // steer config_path() so service runs read the same file as manual
        // runs (round-trip proof for RUST_PROXY_CONFIG support).
        let previous_config = std::env::var_os("RUST_PROXY_CONFIG");
        std::env::set_var("RUST_PROXY_CONFIG", "/etc/rust_proxy/config.toml");
        assert_eq!(
            crate::config::config_path().unwrap(),
            std::path::PathBuf::from("/etc/rust_proxy/config.toml")
        );
        match previous_config {
            Some(previous) => std::env::set_var("RUST_PROXY_CONFIG", previous),
            None => std::env::remove_var("RUST_PROXY_CONFIG"),
        }
        Ok(())
    }

    #[test]
    fn test_generate_service_file_hardened() -> Result<()> {
        let binary = std::path::Path::new("/usr/local/bin/rust_proxy");
        let config = std::path::Path::new("/etc/rust_proxy/config.toml");
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let service = generate_service_file(binary, config, "root", "root", true)?;
        for required in [
            "ProtectSystem=strict",
            "ReadWritePaths=\"-/etc/rust_proxy\"",
            "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_CHOWN",
            "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_CHOWN",
            "NoNewPrivileges=yes",
            "PrivateTmp=true",
            "ProtectHome=read-only",
            "ProtectKernelTunables=true",
            "ProtectKernelModules=true",
            "ProtectControlGroups=true",
        ] {
            assert_eq!(
                service.lines().filter(|line| *line == required).count(),
                1,
                "missing or duplicate hardening directive: {required}"
            );
        }
        for path in [
            crate::state::DEFAULT_PID_PATH,
            crate::state::DEFAULT_LOCK_PATH,
        ] {
            let parent = Path::new(path).parent().unwrap().display();
            assert!(service
                .lines()
                .any(|line| line == format!("ReadWritePaths={parent}")));
        }
        // The shipped root service and generated hardened service need the
        // same permissions. Prevent either installation path from drifting.
        let shipped = include_str!("../rust_proxy.service");
        for unit in [&service[..], shipped] {
            let write_paths: Vec<_> = unit
                .lines()
                .filter_map(|line| line.strip_prefix("ReadWritePaths="))
                .map(|path| path.trim_matches('"'))
                .collect();
            assert_eq!(
                write_paths
                    .iter()
                    .copied()
                    .filter(|path| !path.starts_with('-'))
                    .collect::<Vec<_>>(),
                ["/run"],
                "missing operator directories must not block the recovery command"
            );
            let start_recovery = unit
                .lines()
                .find_map(|line| line.strip_prefix("ExecStartPre="))
                .context("Service lacks pre-start recovery")?;
            let stop_recovery: Vec<_> = unit
                .lines()
                .filter_map(|line| line.strip_prefix("ExecStopPost="))
                .collect();
            assert_eq!(stop_recovery, [format!("{start_recovery} --recorded-only")]);
            assert!(!start_recovery.contains("-:/"));
            assert!(!start_recovery.starts_with('-'));
            assert!(!start_recovery.starts_with("\"-"));
        }
        for directive in [
            "Type=",
            "NotifyAccess=",
            "TimeoutStopSec=",
            "AmbientCapabilities=",
            "CapabilityBoundingSet=",
        ] {
            let generated = service
                .lines()
                .find(|line| line.starts_with(directive))
                .context("Generated service lacks a required directive")?;
            assert_eq!(
                shipped.lines().find(|line| line.starts_with(directive)),
                Some(generated),
                "shipped and generated {directive} directives differ"
            );
            assert!(!generated.contains("CAP_FOWNER"));
            assert!(!generated.contains("CAP_SYS_ADMIN"));
        }
        // Actual capability enforcement and writable paths require a managed
        // service probe; template checks alone do not qualify deployment.
        Ok(())
    }

    #[test]
    fn test_generate_service_file_custom_user_group() -> Result<()> {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let binary = Path::new("/opt/rust_proxy/bin/rust_proxy");
        let config = Path::new("/etc/rust_proxy/custom.toml");
        for user in ["proxy", "1000"] {
            for hardened in [false, true] {
                let service = generate_service_file(binary, config, user, "proxy-group", hardened)?;
                assert!(service.lines().any(|line| line == format!("User={user}")));
                assert!(service.lines().any(|line| line == "Group=proxy-group"));
                assert!(!service.lines().any(|line| line == "User=root"));
                assert!(!service.lines().any(|line| line == "Group=root"));
                for required in [
                    "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_CHOWN",
                    "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_CHOWN",
                    "NoNewPrivileges=yes",
                    "Environment=\"RUST_PROXY_CONFIG=/etc/rust_proxy/custom.toml\"",
                    "ExecStopPost=\":/opt/rust_proxy/bin/rust_proxy\" cleanup-stale --recorded-only",
                ] {
                    assert_eq!(
                        service.lines().filter(|line| *line == required).count(),
                        1,
                        "missing or duplicate permission for user={user}, hardened={hardened}: {required}"
                    );
                }
                assert_eq!(
                    service
                        .lines()
                        .filter(|line| *line == "ProtectSystem=strict")
                        .count(),
                    usize::from(hardened)
                );
            }
        }
        // Numeric UID 0 follows the ordinary root unit policy. Actual non-root
        // execution and ownership transfer are covered by the kernel fixture.
        let numeric = generate_service_file(binary, config, "0", "1000", false)?;
        assert!(numeric.lines().any(|line| line == "User=0"));
        assert!(numeric.lines().any(|line| line == "Group=1000"));
        assert!(!numeric
            .lines()
            .any(|line| line.starts_with("AmbientCapabilities=")));
        Ok(())
    }

    #[test]
    fn test_generate_service_file_current_executable() -> Result<()> {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let binary = std::env::current_exe()?;
        assert!(binary.is_file());
        let service = generate_service_file(
            &binary,
            Path::new("/etc/rust_proxy/config.toml"),
            "root",
            "root",
            false,
        )?;
        assert!(service
            .lines()
            .any(|line| line == format!("ExecStart=\":{}\" daemon", binary.display())));
        assert!(service
            .lines()
            .any(|line| line == format!("ExecStartPre=\":{}\" cleanup-stale", binary.display())));
        assert!(service.lines().any(|line| line
            == format!(
                "ExecStopPost=\":{}\" cleanup-stale --recorded-only",
                binary.display()
            )));
        Ok(())
    }

    #[test]
    fn test_generate_service_file_preserves_spaces_and_literal_expansion_characters() -> Result<()>
    {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let _restore = RestoreServiceStateEnvironment::capture();
        std::env::set_var("RUST_PROXY_STATE_DIR", "/var/lib/proxy-state");
        let service = generate_service_file(
            Path::new("/opt/rust proxy/$HOME/%i;tool"),
            Path::new(r#"/etc/proxy "quoted"\$HOME/%i/config.toml"#),
            "root",
            "root",
            true,
        )?;
        for required in [
            r#"ExecStart=":/opt/rust proxy/$HOME/%%i;tool" daemon"#,
            r#"ExecStartPre=":/opt/rust proxy/$HOME/%%i;tool" cleanup-stale"#,
            r#"ExecStopPost=":/opt/rust proxy/$HOME/%%i;tool" cleanup-stale --recorded-only"#,
            r#"Environment="RUST_PROXY_CONFIG=/etc/proxy \"quoted\"\\$HOME/%%i/config.toml""#,
            r#"ReadWritePaths="-/etc/proxy \"quoted\"\\$HOME/%%i""#,
            r#"Environment="XTABLES_LOCKFILE=/run/xtables.lock""#,
        ] {
            assert_eq!(
                service.lines().filter(|line| *line == required).count(),
                1,
                "incorrect systemd token: {required}"
            );
        }
        assert_eq!(
            service
                .lines()
                .filter(|line| line.starts_with("ExecStart="))
                .count(),
            1
        );
        assert_eq!(
            service
                .lines()
                .filter(|line| line.starts_with("Environment="))
                .count(),
            3
        );
        Ok(())
    }

    #[test]
    fn test_generate_service_file_relative_config_is_anchored_to_generator_directory() -> Result<()>
    {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let config = std::env::current_dir()?.join("config with spaces.toml");
        let service = generate_service_file(
            Path::new("/usr/local/bin/rust_proxy"),
            Path::new("config with spaces.toml"),
            "root",
            "root",
            false,
        )?;
        assert!(service.lines().any(|line| {
            line == format!("Environment=\"RUST_PROXY_CONFIG={}\"", config.display())
        }));
        Ok(())
    }

    #[test]
    fn test_generate_service_file_rejects_account_directive_injection() {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let binary = Path::new("/usr/local/bin/rust_proxy");
        let config = Path::new("/etc/rust_proxy/config.toml");
        for invalid in [
            "",
            "proxy\nExecStart=/bin/false",
            "proxy\rGroup=root",
            "proxy group",
            "\"proxy\"",
            "proxy;root",
            "%i",
            "$USER",
            "-proxy",
            "123proxy",
            "a12345678901234567890123456789012",
            "65535",
            "4294967295",
            "4294967296",
        ] {
            assert!(
                generate_service_file(binary, config, invalid, "root", false).is_err(),
                "invalid user accepted: {invalid:?}"
            );
            assert!(
                generate_service_file(binary, config, "root", invalid, false).is_err(),
                "invalid group accepted: {invalid:?}"
            );
        }
    }

    #[test]
    fn test_generate_service_file_rejects_unrepresentable_paths() {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let binary = Path::new("/usr/local/bin/rust_proxy");
        let config = Path::new("/etc/rust_proxy/config.toml");
        for invalid in [
            "",
            "/tmp/path\nExecStart=/bin/false",
            "/tmp/path\rGroup=root",
            "/tmp/path\tfile",
            "/tmp/path\0file",
            "/tmp/path\u{7f}file",
        ] {
            assert!(
                generate_service_file(Path::new(invalid), config, "root", "root", false).is_err()
            );
            assert!(
                generate_service_file(binary, Path::new(invalid), "root", "root", false).is_err()
            );
        }
        for invalid_binary in [
            "relative/rust_proxy",
            "/tmp/proxy\"quoted\"",
            "/tmp/proxy'quoted'",
            r"/tmp/proxy\slash",
            "/tmp/proxy*",
            "/tmp/proxy?",
            "/tmp/proxy[1]",
        ] {
            assert!(generate_service_file(
                Path::new(invalid_binary),
                config,
                "root",
                "root",
                false
            )
            .is_err());
        }
    }

    #[test]
    fn test_generate_service_file_rejects_non_utf8_paths() {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        use std::os::unix::ffi::OsStrExt;
        let invalid = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/proxy-\xff"));
        assert!(generate_service_file(
            invalid,
            Path::new("/etc/config.toml"),
            "root",
            "root",
            false
        )
        .is_err());
        assert!(generate_service_file(
            Path::new("/usr/local/bin/rust_proxy"),
            invalid,
            "root",
            "root",
            false
        )
        .is_err());
    }

    struct RestoreServiceStateEnvironment(Option<std::ffi::OsString>);

    impl RestoreServiceStateEnvironment {
        fn capture() -> Self {
            Self(std::env::var_os("RUST_PROXY_STATE_DIR"))
        }
    }

    impl Drop for RestoreServiceStateEnvironment {
        fn drop(&mut self) {
            match &self.0 {
                Some(previous) => std::env::set_var("RUST_PROXY_STATE_DIR", previous),
                None => std::env::remove_var("RUST_PROXY_STATE_DIR"),
            }
        }
    }

    #[test]
    fn test_generate_service_file_state_directory_matches_runtime_and_hardening() -> Result<()> {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let _restore = RestoreServiceStateEnvironment::capture();
        let selected = PathBuf::from("/tmp/operator state");
        for (user, hardened) in [
            ("root", false),
            ("root", true),
            ("proxy", false),
            ("proxy", true),
        ] {
            std::env::set_var("RUST_PROXY_STATE_DIR", &selected);
            let service = generate_service_file(
                Path::new("/usr/local/bin/rust_proxy"),
                Path::new("/etc/rust_proxy/config.toml"),
                user,
                "root",
                hardened,
            )?;
            let assignment = service
                .lines()
                .find_map(|line| line.strip_prefix("Environment=\"RUST_PROXY_STATE_DIR="))
                .and_then(|value| value.strip_suffix('"'))
                .context("Generated service lacks state-directory override")?;
            assert_eq!(assignment, "/tmp/operator state");
            let allowance = "ReadWritePaths=\"-/tmp/operator state\"";
            assert_eq!(
                service.lines().filter(|line| *line == allowance).count(),
                usize::from(hardened)
            );

            // The existing runtime reader must consume the value emitted for
            // the unit, regardless of a different pre-service default.
            std::env::set_var("RUST_PROXY_STATE_DIR", "/tmp/different runtime default");
            std::env::set_var("RUST_PROXY_STATE_DIR", assignment);
            assert_eq!(crate::config::state_dir()?, selected);
        }
        Ok(())
    }

    #[test]
    fn test_generate_service_file_state_path_preserves_quotes_and_literal_expansion() -> Result<()>
    {
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let _restore = RestoreServiceStateEnvironment::capture();
        std::env::set_var("RUST_PROXY_STATE_DIR", r#"operator "state"\$HOME/%i"#);
        let service = generate_service_file(
            Path::new("/usr/local/bin/rust_proxy"),
            Path::new("/etc/rust_proxy/config.toml"),
            "root",
            "root",
            true,
        )?;
        let cwd = std::env::current_dir()?;
        let environment = format!(
            r#"Environment="RUST_PROXY_STATE_DIR={}/operator \"state\"\\$HOME/%%i""#,
            cwd.display()
        );
        let allowance = format!(
            r#"ReadWritePaths="-{}/operator \"state\"\\$HOME/%%i""#,
            cwd.display()
        );
        let lock_environment = r#"Environment="XTABLES_LOCKFILE=/run/xtables.lock""#;
        assert_eq!(
            service.lines().filter(|line| *line == environment).count(),
            1
        );
        assert_eq!(service.lines().filter(|line| *line == allowance).count(), 1);
        assert_eq!(
            service
                .lines()
                .filter(|line| *line == lock_environment)
                .count(),
            1
        );
        assert_eq!(
            service
                .lines()
                .filter(|line| line.starts_with("Environment="))
                .count(),
            3
        );
        Ok(())
    }

    #[test]
    fn test_generate_service_file_rejects_invalid_state_directory_before_generation() -> Result<()>
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let _env_guard = crate::config::tests::CONFIG_ENV_LOCK.lock();
        let _restore = RestoreServiceStateEnvironment::capture();
        for hardened in [false, true] {
            for invalid in [
                OsStr::new("/tmp/state\nExecStart=/bin/false"),
                OsStr::new("/tmp/state\rGroup=root"),
                OsStr::new("/tmp/state\tfile"),
                OsStr::new("/tmp/state\u{7f}file"),
                OsStr::from_bytes(b"/tmp/state-\xff"),
            ] {
                std::env::set_var("RUST_PROXY_STATE_DIR", invalid);
                let error = generate_service_file(
                    Path::new("/usr/local/bin/rust_proxy"),
                    Path::new("/etc/rust_proxy/config.toml"),
                    "root",
                    "root",
                    hardened,
                )
                .err()
                .context("Invalid state directory produced a service")?;
                assert!(format!("{error:#}").contains("Service state directory path"));
            }
            std::env::set_var("RUST_PROXY_STATE_DIR", "/tmp/operator-state");
            let service = generate_service_file(
                Path::new("/usr/local/bin/rust_proxy"),
                Path::new("/etc/rust_proxy/config.toml"),
                "root",
                "root",
                hardened,
            )?;
            assert!(service
                .lines()
                .any(|line| line == "Environment=\"RUST_PROXY_STATE_DIR=/tmp/operator-state\""));
        }
        Ok(())
    }

    // =========================================================================
    // Shell Detection Tests
    // =========================================================================

    #[test]
    fn test_shell_name() {
        assert_eq!(Shell::Bash.name(), "bash");
        assert_eq!(Shell::Zsh.name(), "zsh");
        assert_eq!(Shell::Fish.name(), "fish");
        assert_eq!(Shell::PowerShell.name(), "powershell");
        assert_eq!(Shell::Elvish.name(), "elvish");
        assert_eq!(Shell::Unknown.name(), "unknown");
    }

    #[test]
    fn test_shell_display_name() {
        assert_eq!(Shell::Bash.display_name(), "Bash");
        assert_eq!(Shell::Zsh.display_name(), "Zsh");
        assert_eq!(Shell::Fish.display_name(), "Fish");
        assert_eq!(Shell::PowerShell.display_name(), "PowerShell");
        assert_eq!(Shell::Elvish.display_name(), "Elvish");
        assert_eq!(Shell::Unknown.display_name(), "Unknown");
    }

    #[test]
    fn test_shell_is_known() {
        assert!(Shell::Bash.is_known());
        assert!(Shell::Zsh.is_known());
        assert!(Shell::Fish.is_known());
        assert!(Shell::PowerShell.is_known());
        assert!(Shell::Elvish.is_known());
        assert!(!Shell::Unknown.is_known());
    }

    #[test]
    fn test_shell_to_clap_shell() {
        assert_eq!(
            Shell::Bash.to_clap_shell(),
            Some(clap_complete::Shell::Bash)
        );
        assert_eq!(Shell::Zsh.to_clap_shell(), Some(clap_complete::Shell::Zsh));
        assert_eq!(
            Shell::Fish.to_clap_shell(),
            Some(clap_complete::Shell::Fish)
        );
        assert_eq!(
            Shell::PowerShell.to_clap_shell(),
            Some(clap_complete::Shell::PowerShell)
        );
        assert_eq!(
            Shell::Elvish.to_clap_shell(),
            Some(clap_complete::Shell::Elvish)
        );
        assert_eq!(Shell::Unknown.to_clap_shell(), None);
    }

    #[test]
    fn test_shell_display() {
        assert_eq!(format!("{}", Shell::Bash), "Bash");
        assert_eq!(format!("{}", Shell::Zsh), "Zsh");
        assert_eq!(format!("{}", Shell::Fish), "Fish");
        assert_eq!(format!("{}", Shell::PowerShell), "PowerShell");
        assert_eq!(format!("{}", Shell::Elvish), "Elvish");
        assert_eq!(format!("{}", Shell::Unknown), "Unknown");
    }

    // Helper to test shell detection with a specific SHELL value
    // This uses a direct parsing approach to avoid environment variable race conditions
    fn parse_shell_from_path(path: &str) -> Option<Shell> {
        let shell_path = path.to_lowercase();

        // Check common shell binary names at end of path
        if shell_path.ends_with("/bash") || shell_path.ends_with("/bash.exe") {
            return Some(Shell::Bash);
        }
        if shell_path.ends_with("/zsh") || shell_path.ends_with("/zsh.exe") {
            return Some(Shell::Zsh);
        }
        if shell_path.ends_with("/fish") || shell_path.ends_with("/fish.exe") {
            return Some(Shell::Fish);
        }
        if shell_path.ends_with("/pwsh")
            || shell_path.ends_with("/powershell")
            || shell_path.ends_with("/powershell.exe")
            || shell_path.ends_with("/pwsh.exe")
        {
            return Some(Shell::PowerShell);
        }
        if shell_path.ends_with("/elvish") || shell_path.ends_with("/elvish.exe") {
            return Some(Shell::Elvish);
        }

        // Also check if the binary name appears in the path
        let lower = shell_path.to_lowercase();
        if lower.contains("bash") {
            return Some(Shell::Bash);
        }
        if lower.contains("zsh") {
            return Some(Shell::Zsh);
        }
        if lower.contains("fish") {
            return Some(Shell::Fish);
        }
        if lower.contains("pwsh") || lower.contains("powershell") {
            return Some(Shell::PowerShell);
        }
        if lower.contains("elvish") {
            return Some(Shell::Elvish);
        }

        None
    }

    #[test]
    fn test_shell_path_parsing_bash() {
        // Test various bash path formats
        assert_eq!(parse_shell_from_path("/bin/bash"), Some(Shell::Bash));
        assert_eq!(parse_shell_from_path("/usr/bin/bash"), Some(Shell::Bash));
        assert_eq!(
            parse_shell_from_path("/usr/local/bin/bash"),
            Some(Shell::Bash)
        );
        assert_eq!(
            parse_shell_from_path("C:\\Program Files\\bash.exe"),
            Some(Shell::Bash)
        );
    }

    #[test]
    fn test_shell_path_parsing_zsh() {
        assert_eq!(parse_shell_from_path("/bin/zsh"), Some(Shell::Zsh));
        assert_eq!(parse_shell_from_path("/usr/bin/zsh"), Some(Shell::Zsh));
        assert_eq!(
            parse_shell_from_path("/opt/homebrew/bin/zsh"),
            Some(Shell::Zsh)
        );
    }

    #[test]
    fn test_shell_path_parsing_fish() {
        assert_eq!(parse_shell_from_path("/usr/bin/fish"), Some(Shell::Fish));
        assert_eq!(
            parse_shell_from_path("/usr/local/bin/fish"),
            Some(Shell::Fish)
        );
    }

    #[test]
    fn test_shell_path_parsing_powershell() {
        assert_eq!(
            parse_shell_from_path("/usr/bin/pwsh"),
            Some(Shell::PowerShell)
        );
        assert_eq!(
            parse_shell_from_path("/usr/local/bin/powershell"),
            Some(Shell::PowerShell)
        );
        assert_eq!(
            parse_shell_from_path("C:\\Windows\\System32\\powershell.exe"),
            Some(Shell::PowerShell)
        );
    }

    #[test]
    fn test_shell_path_parsing_elvish() {
        assert_eq!(
            parse_shell_from_path("/usr/bin/elvish"),
            Some(Shell::Elvish)
        );
        assert_eq!(
            parse_shell_from_path("/usr/local/bin/elvish"),
            Some(Shell::Elvish)
        );
    }

    #[test]
    fn test_shell_path_parsing_unknown() {
        assert_eq!(parse_shell_from_path("/bin/sh"), None);
        assert_eq!(parse_shell_from_path("/usr/bin/dash"), None);
        assert_eq!(parse_shell_from_path("/usr/bin/ksh"), None);
        assert_eq!(parse_shell_from_path("/usr/bin/tcsh"), None);
    }

    #[test]
    fn test_shell_path_parsing_case_insensitive() {
        // Should handle uppercase SHELL values
        assert_eq!(parse_shell_from_path("/BIN/BASH"), Some(Shell::Bash));
        assert_eq!(parse_shell_from_path("/usr/BIN/ZSH"), Some(Shell::Zsh));
        assert_eq!(parse_shell_from_path("/USR/BIN/FISH"), Some(Shell::Fish));
    }

    #[test]
    fn test_detect_shell_returns_something() {
        // This test just ensures detect_shell() runs without panicking.
        // The actual result depends on the environment.
        let shell = detect_shell();
        // Shell should be one of the valid variants
        let _ = shell.name();
        let _ = shell.is_known();
    }

    #[test]
    fn test_shell_equality() {
        assert_eq!(Shell::Bash, Shell::Bash);
        assert_ne!(Shell::Bash, Shell::Zsh);
        assert_ne!(Shell::Unknown, Shell::Bash);
    }

    #[test]
    fn test_shell_clone_and_copy() {
        let shell = Shell::Bash;
        let cloned = shell; // Shell is Copy, no need for .clone()
        let copied = shell;
        assert_eq!(shell, cloned);
        assert_eq!(shell, copied);
    }

    #[test]
    fn test_shell_debug() {
        // Ensure Debug is implemented correctly
        let debug_str = format!("{:?}", Shell::Bash);
        assert!(debug_str.contains("Bash"));
    }

    // =========================================================================
    // Completion Generation Tests
    // =========================================================================

    // Helper: create a minimal test CLI command for completion testing
    fn test_cli_command() -> clap::Command {
        clap::Command::new("rust_proxy")
            .version("0.1.0")
            .about("Test CLI for completion generation")
            .subcommand(clap::Command::new("init").about("Initialize configuration"))
            .subcommand(clap::Command::new("status").about("Show status"))
            .subcommand(
                clap::Command::new("proxy")
                    .about("Manage proxies")
                    .subcommand(clap::Command::new("add").about("Add a proxy"))
                    .subcommand(clap::Command::new("remove").about("Remove a proxy"))
                    .subcommand(clap::Command::new("list").about("List proxies")),
            )
    }

    #[test]
    fn test_bash_completions() {
        let mut cmd = test_cli_command();
        let script = generate_completions(Shell::Bash, &mut cmd, "rust_proxy");

        // Bash completions should contain the complete builtin
        assert!(
            script.contains("complete -F") || script.contains("complete -C"),
            "Bash completions should contain complete -F or -C, got: {}",
            &script[..script.len().min(200)]
        );
        // Should contain the binary name
        assert!(
            script.contains("rust_proxy"),
            "Bash completions should contain binary name 'rust_proxy'"
        );
    }

    #[test]
    fn test_zsh_completions() {
        let mut cmd = test_cli_command();
        let script = generate_completions(Shell::Zsh, &mut cmd, "rust_proxy");

        // Zsh completions should contain compdef directive
        assert!(
            script.contains("#compdef rust_proxy"),
            "Zsh completions should contain '#compdef rust_proxy'"
        );
        // Should contain the binary name
        assert!(
            script.contains("rust_proxy"),
            "Zsh completions should contain binary name 'rust_proxy'"
        );
    }

    #[test]
    fn test_fish_completions() {
        let mut cmd = test_cli_command();
        let script = generate_completions(Shell::Fish, &mut cmd, "rust_proxy");

        // Fish completions should contain complete -c <command>
        assert!(
            script.contains("complete -c rust_proxy"),
            "Fish completions should contain 'complete -c rust_proxy'"
        );
    }

    #[test]
    fn test_powershell_completions() {
        let mut cmd = test_cli_command();
        let script = generate_completions(Shell::PowerShell, &mut cmd, "rust_proxy");

        // PowerShell completions should contain Register-ArgumentCompleter
        assert!(
            script.contains("Register-ArgumentCompleter"),
            "PowerShell completions should contain 'Register-ArgumentCompleter'"
        );
        // Should contain the binary name
        assert!(
            script.contains("rust_proxy"),
            "PowerShell completions should contain binary name 'rust_proxy'"
        );
    }

    #[test]
    fn test_elvish_completions() {
        let mut cmd = test_cli_command();
        let script = generate_completions(Shell::Elvish, &mut cmd, "rust_proxy");

        // Elvish completions should contain set-env or edit:completion
        assert!(
            script.contains("edit:completion") || script.contains("rust_proxy"),
            "Elvish completions should be valid Elvish script"
        );
    }

    #[test]
    fn test_completions_are_valid_utf8() {
        let cmd = test_cli_command();

        // All shell completions should produce valid UTF-8
        for shell in [
            Shell::Bash,
            Shell::Zsh,
            Shell::Fish,
            Shell::PowerShell,
            Shell::Elvish,
        ] {
            let script = generate_completions(shell, &mut cmd.clone(), "rust_proxy");
            assert!(
                !script.is_empty(),
                "Completions for {:?} should not be empty",
                shell
            );
            // The script being a valid String already proves it's valid UTF-8
        }
    }

    #[test]
    #[should_panic(expected = "Cannot generate completions for unknown shell")]
    fn test_unknown_shell_completions_panics() {
        let mut cmd = test_cli_command();
        // This should panic
        let _ = generate_completions(Shell::Unknown, &mut cmd, "rust_proxy");
    }

    // =========================================================================
    // Completion Path Tests
    // =========================================================================

    #[test]
    fn test_completion_path_bash() {
        let path = Shell::Bash.completion_path().unwrap();
        let path_str = path.to_string_lossy();
        // Should end with the correct filename
        assert!(
            path_str.ends_with("bash-completion/completions/rust_proxy"),
            "Bash completion path should end with bash-completion/completions/rust_proxy, got: {}",
            path_str
        );
    }

    #[test]
    fn test_completion_path_zsh() {
        let path = Shell::Zsh.completion_path().unwrap();
        let path_str = path.to_string_lossy();
        // Should end with _rust_proxy (zsh convention)
        assert!(
            path_str.ends_with(".zsh/completions/_rust_proxy"),
            "Zsh completion path should end with .zsh/completions/_rust_proxy, got: {}",
            path_str
        );
    }

    #[test]
    fn test_completion_path_fish() {
        let path = Shell::Fish.completion_path().unwrap();
        let path_str = path.to_string_lossy();
        // Should end with .fish extension
        assert!(
            path_str.ends_with("fish/completions/rust_proxy.fish"),
            "Fish completion path should end with fish/completions/rust_proxy.fish, got: {}",
            path_str
        );
    }

    #[test]
    fn test_completion_path_powershell() {
        let path = Shell::PowerShell.completion_path().unwrap();
        let path_str = path.to_string_lossy();
        // Should end with .ps1 extension
        assert!(
            path_str.ends_with("powershell/completions/rust_proxy.ps1"),
            "PowerShell completion path should end with powershell/completions/rust_proxy.ps1, got: {}",
            path_str
        );
    }

    #[test]
    fn test_completion_path_elvish() {
        let path = Shell::Elvish.completion_path().unwrap();
        let path_str = path.to_string_lossy();
        // Should end with .elv extension
        assert!(
            path_str.ends_with("elvish/lib/rust_proxy.elv"),
            "Elvish completion path should end with elvish/lib/rust_proxy.elv, got: {}",
            path_str
        );
    }

    #[test]
    fn test_completion_path_unknown_errors() {
        let result = Shell::Unknown.completion_path();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unknown shell"));
    }

    #[test]
    fn test_completion_paths_are_absolute() {
        // All known shells should return absolute paths
        for shell in [
            Shell::Bash,
            Shell::Zsh,
            Shell::Fish,
            Shell::PowerShell,
            Shell::Elvish,
        ] {
            let path = shell.completion_path().unwrap();
            assert!(
                path.is_absolute(),
                "Completion path for {:?} should be absolute, got: {}",
                shell,
                path.display()
            );
        }
    }

    // =========================================================================
    // Activation Hint Tests
    // =========================================================================

    #[test]
    fn test_activation_hint_bash() {
        let hint = Shell::Bash.activation_hint();
        assert!(
            hint.contains("bashrc") || hint.contains("Restart"),
            "Bash activation hint should mention bashrc or restart"
        );
    }

    #[test]
    fn test_activation_hint_zsh() {
        let hint = Shell::Zsh.activation_hint();
        assert!(
            hint.contains("fpath") && hint.contains("compinit"),
            "Zsh activation hint should mention fpath and compinit"
        );
    }

    #[test]
    fn test_activation_hint_fish() {
        let hint = Shell::Fish.activation_hint();
        assert!(
            hint.contains("automatic"),
            "Fish activation hint should mention automatic activation"
        );
    }

    #[test]
    fn test_activation_hint_powershell() {
        let hint = Shell::PowerShell.activation_hint();
        assert!(
            hint.contains("profile") || hint.contains(".ps1"),
            "PowerShell activation hint should mention profile or .ps1"
        );
    }

    #[test]
    fn test_activation_hint_elvish() {
        let hint = Shell::Elvish.activation_hint();
        assert!(
            hint.contains("rc.elv") || hint.contains("use"),
            "Elvish activation hint should mention rc.elv or use statement"
        );
    }

    #[test]
    fn test_activation_hint_unknown_empty() {
        let hint = Shell::Unknown.activation_hint();
        assert!(
            hint.is_empty(),
            "Unknown shell activation hint should be empty"
        );
    }

    // =========================================================================
    // Installation Tests (with temp directory)
    // =========================================================================

    #[test]
    fn test_install_completions_dry_run() {
        // Dry run should not create files
        let mut cmd = test_cli_command();
        let result = install_completions(Shell::Bash, &mut cmd, "rust_proxy", true).unwrap();

        // Should return a path
        assert!(
            result.path.to_string_lossy().contains("rust_proxy"),
            "Install result should contain rust_proxy in path"
        );
        // Should not have created a directory (dry run)
        assert!(!result.created_dir, "Dry run should not create directories");
    }

    #[test]
    fn test_install_completions_returns_valid_result() {
        // Test that install_completions returns proper InstallResult structure
        let cmd = test_cli_command();

        // Just test with dry_run to avoid filesystem side effects in unit tests
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let result = install_completions(shell, &mut cmd.clone(), "rust_proxy", true).unwrap();
            assert!(
                !result.path.as_os_str().is_empty(),
                "Install result path should not be empty for {:?}",
                shell
            );
        }
    }

    #[test]
    fn test_uninstall_completions_dry_run() {
        // Dry run should not remove files
        let result = uninstall_completions(Shell::Bash, true).unwrap();

        // Should return a path
        assert!(
            result.path.to_string_lossy().contains("rust_proxy"),
            "Uninstall result should contain rust_proxy in path"
        );
    }

    #[test]
    fn test_zsh_fpath_check_function_exists() {
        // Just verify the function runs without panicking
        let _ = is_zsh_fpath_configured();
    }
}
