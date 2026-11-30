// Allow dead_code warnings - watcher hooks are staged for future integration.
#![allow(dead_code)]

//! File system watcher for config hot-reload functionality.
//!
//! This module provides the foundational infrastructure for watching
//! configuration file changes and notifying the daemon to reload.

use anyhow::{Context, Result};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// Default poll interval for file system events.
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Default debounce duration to coalesce rapid events.
const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(500);

/// Keep the requested filename visible even when it is a symlink. Atomic
/// publication replaces the resolved file, while retargeting replaces the link.
#[derive(Debug, PartialEq, Eq)]
struct WatchPaths {
    requested: PathBuf,
    resolved: Option<PathBuf>,
    // A replaced directory can keep the same canonical pathname while its old
    // inotify subscription still follows the retired inode.
    directory_identities: Vec<(u64, u64)>,
}

impl WatchPaths {
    fn resolve(config_path: &Path, previous: Option<&Self>) -> Result<Self> {
        let absolute = std::path::absolute(config_path)
            .context("Failed resolving absolute configuration path")?;
        let filename = absolute
            .file_name()
            .context("Configuration path must name a file")?;
        let parent = absolute
            .parent()
            .context("Configuration path has no parent")?;
        // Watching canonical parents also makes notify's event paths exact:
        // relative paths and symlinked directories cannot change their spelling.
        let parent = std::fs::canonicalize(parent)
            .with_context(|| format!("Failed resolving config directory: {}", parent.display()))?;
        let requested = parent.join(filename);
        let resolved = match std::fs::canonicalize(&requested) {
            Ok(path) => Some(path),
            // An editor can temporarily remove the target. Retain its old
            // subscription until resolution succeeds again, and keep checking
            // even if the link now points into an unwatched directory.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                previous.and_then(|paths| paths.resolved.clone())
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed resolving config target: {}", requested.display())
                });
            }
        };
        let mut paths = Self {
            requested,
            resolved,
            directory_identities: Vec::new(),
        };
        paths.directory_identities = paths
            .parents()
            .into_iter()
            .map(|parent| {
                let metadata = std::fs::metadata(parent).with_context(|| {
                    format!(
                        "Failed inspecting watched config directory: {}",
                        parent.display()
                    )
                })?;
                Ok((metadata.dev(), metadata.ino()))
            })
            .collect::<Result<_>>()?;
        Ok(paths)
    }

    fn parents(&self) -> Vec<&Path> {
        let mut parents = Vec::with_capacity(2);
        for path in std::iter::once(&self.requested).chain(self.resolved.as_ref()) {
            if let Some(parent) = path.parent() {
                if !parents.contains(&parent) {
                    parents.push(parent);
                }
            }
        }
        parents
    }

    fn contains(&self, path: &Path) -> bool {
        path == self.requested || self.resolved.as_deref() == Some(path)
    }
}

fn subscribe(
    paths: &WatchPaths,
    poll_interval: Duration,
    tx: Sender<Result<Event, notify::Error>>,
) -> Result<RecommendedWatcher> {
    let mut watcher = RecommendedWatcher::new(
        move |res| {
            let _ = tx.send(res);
        },
        Config::default().with_poll_interval(poll_interval),
    )
    .context("Failed to create file watcher")?;
    for parent in paths.parents() {
        watcher
            .watch(parent, RecursiveMode::NonRecursive)
            .with_context(|| format!("Failed to watch path: {}", parent.display()))?;
    }
    Ok(watcher)
}

/// Watches a configuration file for changes and provides a polling interface.
///
/// The watcher internally debounces rapid file system events (e.g., multiple
/// write events from a single save operation) to avoid triggering multiple
/// reloads.
pub struct ConfigWatcher {
    /// The underlying notify watcher (kept alive to maintain watch).
    watcher: RecommendedWatcher,
    /// Replacements share the same channel, including already queued events.
    tx: Sender<Result<Event, notify::Error>>,
    /// Receiver for file system events.
    rx: Receiver<Result<Event, notify::Error>>,
    /// Path being watched.
    config_path: PathBuf,
    paths: WatchPaths,
    poll_interval: Duration,
    /// Suppress repeated warnings while a missing/inaccessible directory recovers.
    last_watch_error: Option<String>,
    /// Duration to debounce rapid events.
    debounce: Duration,
    /// Timestamp of last change notification.
    last_change: Option<Instant>,
    /// A relevant event has been observed since the last fired notification.
    ///
    /// This is retained across `poll()` calls so that events arriving inside
    /// the debounce window are not lost: they stay pending until the window
    /// elapses and the pending change finally fires.
    pending_relevant: bool,
}

impl ConfigWatcher {
    /// Create a new ConfigWatcher for the specified config file.
    ///
    /// # Arguments
    /// * `config_path` - Path to the configuration file to watch.
    ///
    /// # Returns
    /// A new ConfigWatcher instance or an error if the watcher couldn't be created.
    pub fn new(config_path: &Path) -> Result<Self> {
        Self::with_options(config_path, DEFAULT_POLL_INTERVAL, DEFAULT_DEBOUNCE)
    }

    /// Create a new ConfigWatcher with custom options.
    ///
    /// # Arguments
    /// * `config_path` - Path to the configuration file to watch.
    /// * `poll_interval` - How often to poll for file system events.
    /// * `debounce` - Duration to coalesce rapid events.
    pub fn with_options(
        config_path: &Path,
        poll_interval: Duration,
        debounce: Duration,
    ) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        let paths = WatchPaths::resolve(config_path, None)?;
        // Both filenames are replaced by common save operations. Parent
        // subscriptions survive those inode changes without following only
        // the symlink's original target for the daemon's entire lifetime.
        let watcher = subscribe(&paths, poll_interval, tx.clone())?;

        info!(
            path = %config_path.display(),
            "Config watcher initialized"
        );

        Ok(Self {
            watcher,
            tx,
            rx,
            config_path: config_path.to_path_buf(),
            paths,
            poll_interval,
            last_watch_error: None,
            debounce,
            last_change: None,
            pending_relevant: false,
        })
    }

    /// Poll for configuration file changes.
    ///
    /// This method is non-blocking and returns `true` if the config file
    /// has been modified since the last call. It handles debouncing internally
    /// to avoid returning true multiple times for a single logical save operation.
    ///
    /// # Returns
    /// `true` if the configuration file changed and should be reloaded.
    pub fn poll(&mut self) -> bool {
        // Drain all pending events, accumulating relevance across polls. The
        // flag must live on `self`: draining before the debounce check means a
        // per-call local would silently drop events observed mid-window.
        loop {
            match self.rx.try_recv() {
                Ok(Ok(event)) => {
                    if self.is_relevant_event(&event) {
                        debug!(
                            path = ?event.paths,
                            kind = ?event.kind,
                            "Relevant config file event"
                        );
                        self.pending_relevant = true;
                    }
                }
                Ok(Err(e)) => {
                    warn!(error = %e, "File watcher error");
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    warn!("File watcher channel disconnected");
                    break;
                }
            }
        }

        // Resolution on each existing poll also detects directory-symlink
        // retargeting and creation of a previously dangling target: those can
        // happen outside every currently subscribed directory.
        match self.refresh_subscriptions() {
            Ok(()) => self.last_watch_error = None,
            Err(error) => {
                let message = format!("{error:#}");
                if self.last_watch_error.as_ref() != Some(&message) {
                    warn!(error = %message, "Config watcher could not follow the current path; retaining existing watches and retrying");
                    self.last_watch_error = Some(message);
                }
            }
        }

        let now = Instant::now();
        let (fire, last_change) =
            debounce_decision(self.pending_relevant, self.last_change, self.debounce, now);
        self.last_change = last_change;
        if !fire {
            // Keep `pending_relevant` set: the observed change is deferred to
            // a future poll once the debounce window elapses.
            return false;
        }

        self.pending_relevant = false;
        info!(
            path = %self.config_path.display(),
            "Config file change detected"
        );
        true
    }

    /// Check if an event is relevant to our watched config file.
    fn is_relevant_event(&self, event: &Event) -> bool {
        // Only care about modifications, creates, and renames
        let is_relevant_kind = matches!(
            event.kind,
            EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
        );

        if !is_relevant_kind {
            return false;
        }

        // Parent watches use canonical absolute paths. A basename match would
        // also accept unrelated files in the second subscribed directory.
        event.paths.iter().any(|path| self.paths.contains(path))
    }

    fn refresh_subscriptions(&mut self) -> Result<()> {
        let paths = WatchPaths::resolve(&self.config_path, Some(&self.paths))?;
        if paths == self.paths && self.last_watch_error.is_none() {
            return Ok(());
        }
        // The edit which established this new target may have happened before
        // its watch existed. The topology change itself must request a reload.
        self.pending_relevant = true;
        // Fully subscribe before replacing anything. Failed setup drops only
        // the candidate; success drops all obsolete subscriptions at once, so
        // repeated retargeting never accumulates watches or receivers.
        let watcher = subscribe(&paths, self.poll_interval, self.tx.clone())?;
        self.watcher = watcher;
        self.paths = paths;
        Ok(())
    }

    /// Get the path being watched.
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Reset the debounce timer, allowing immediate detection of the next change.
    pub fn reset_debounce(&mut self) {
        self.last_change = None;
    }
}

/// Pure debounce decision used by [`ConfigWatcher::poll`].
///
/// Returns whether a reload should fire now and the updated last-change
/// timestamp. When relevant changes are pending but still inside the debounce
/// window, the decision is "do not fire" while the caller retains the pending
/// state for a later poll.
fn debounce_decision(
    pending_relevant: bool,
    last_change: Option<Instant>,
    debounce: Duration,
    now: Instant,
) -> (bool, Option<Instant>) {
    if !pending_relevant {
        return (false, last_change);
    }
    if let Some(last) = last_change {
        if now.duration_since(last) < debounce {
            return (false, last_change);
        }
    }
    (true, Some(now))
}

#[cfg(test)]
impl ConfigWatcher {
    /// Test-only constructor that injects a pre-made event receiver, letting
    /// unit tests drive `poll()` deterministically without real file events.
    fn with_receiver(
        config_path: &Path,
        debounce: Duration,
        rx: Receiver<Result<Event, notify::Error>>,
    ) -> Self {
        let mut watcher = Self::with_options(config_path, DEFAULT_POLL_INTERVAL, debounce)
            .expect("test watcher creation");
        watcher.rx = rx;
        watcher
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{DataChange, ModifyKind};
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn wait_for_change(watcher: &mut ConfigWatcher, operation: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if watcher.poll() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("notify backend missed {operation}");
    }

    fn wait_until_quiet(watcher: &mut ConfigWatcher) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut quiet_since = Instant::now();
        while Instant::now() < deadline {
            if watcher.poll() {
                quiet_since = Instant::now();
            }
            if quiet_since.elapsed() >= Duration::from_millis(150) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("notify backend did not settle between independent edits");
    }

    #[test]
    fn test_watcher_creation() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config.toml");
        fs::write(&config_path, "test = true").unwrap();

        let watcher = ConfigWatcher::new(&config_path);
        assert!(watcher.is_ok());
    }

    /// Integration guard: the REAL notify backend must deliver events through
    /// ConfigWatcher inside this workspace's build — not just through the
    /// synthetic-event unit tests above. A silent backend regression (wrong
    /// feature resolution, kernel/fs incompatibility) would disable config
    /// hot-reload end to end with no other failing test.
    #[test]
    fn live_notify_backend_delivers_config_events() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config.toml");
        std::fs::write(&config_path, "a = 1\n").unwrap();

        let mut watcher = ConfigWatcher::new(&config_path).unwrap();
        assert!(!watcher.poll(), "no event yet");

        std::fs::write(&config_path, "a = 2\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut fired = false;
        while std::time::Instant::now() < deadline {
            if watcher.poll() {
                fired = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(fired, "notify backend delivered no events within 5s");
    }

    #[test]
    fn test_watcher_nonexistent_file() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("nonexistent.toml");

        // Should still succeed by watching the parent directory
        let watcher = ConfigWatcher::new(&config_path);
        assert!(watcher.is_ok());
    }

    #[test]
    fn live_notify_backend_survives_repeated_atomic_config_replacement() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("config.toml");
        fs::write(&path, "generation = 0\n").unwrap();
        let mut watcher =
            ConfigWatcher::with_options(&path, Duration::from_millis(50), Duration::ZERO).unwrap();
        for generation in 1..=3 {
            let replacement = temp_dir.path().join(format!("replacement-{generation}"));
            fs::write(&replacement, format!("generation = {generation}\n")).unwrap();
            fs::rename(&replacement, &path).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut observed = false;
            while Instant::now() < deadline {
                if watcher.poll() {
                    observed = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(observed, "atomic replacement {generation} was not observed");
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                format!("generation = {generation}\n")
            );
        }
    }

    #[test]
    fn live_notify_follows_same_directory_symlink_with_distinct_target_name() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let target = work.join("production.toml");
        let alias = work.join("config.toml");
        fs::write(&target, "generation = 0\n")?;
        symlink("production.toml", &alias)?;
        let mut watcher =
            ConfigWatcher::with_options(&alias, Duration::from_millis(50), Duration::ZERO)?;
        assert!(!watcher.poll());

        for generation in 1..=2 {
            wait_until_quiet(&mut watcher);
            let staged = work.join(format!("staged-{generation}"));
            fs::write(&staged, format!("generation = {generation}\n"))?;
            fs::rename(staged, &target)?;
            wait_for_change(
                &mut watcher,
                "replacement of the differently named symlink target",
            );
            assert!(fs::symlink_metadata(&alias)?.file_type().is_symlink());
            assert_eq!(
                fs::read_to_string(&alias)?,
                format!("generation = {generation}\n")
            );
        }
        Ok(())
    }

    #[test]
    fn live_notify_follows_external_symlink_and_ignores_unrelated_matching_basename() -> Result<()>
    {
        let work = tempfile::tempdir()?.keep();
        let managed = work.join("managed");
        fs::create_dir(&managed)?;
        let target = managed.join("production.toml");
        let alias = work.join("config.toml");
        let unrelated = managed.join("config.toml");
        fs::write(&target, "generation = 0\n")?;
        fs::write(&unrelated, "unrelated = 0\n")?;
        symlink("managed/production.toml", &alias)?;
        let mut watcher =
            ConfigWatcher::with_options(&alias, Duration::from_millis(50), Duration::ZERO)?;
        assert!(!watcher.poll());

        fs::write(&unrelated, "unrelated = 1\n")?;
        let deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline {
            assert!(
                !watcher.poll(),
                "an unrelated file sharing the alias basename must not request reload"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let staged = managed.join("staged");
        fs::write(&staged, "generation = 1\n")?;
        fs::rename(staged, &target)?;
        wait_for_change(
            &mut watcher,
            "atomic publication in the external target directory",
        );
        assert!(fs::symlink_metadata(&alias)?.file_type().is_symlink());
        assert_eq!(fs::read_to_string(&alias)?, "generation = 1\n");
        Ok(())
    }

    #[test]
    fn live_notify_rearms_after_repeated_atomic_symlink_retargeting() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        for directory in ["first", "second"] {
            fs::create_dir(work.join(directory))?;
            fs::write(
                work.join(directory).join("production.toml"),
                "generation = 0\n",
            )?;
        }
        let alias = work.join("config.toml");
        symlink("first/production.toml", &alias)?;
        let mut watcher =
            ConfigWatcher::with_options(&alias, Duration::from_millis(50), Duration::ZERO)?;

        for (generation, directory) in ["second", "first", "second"].into_iter().enumerate() {
            wait_until_quiet(&mut watcher);
            let replacement = work.join(format!("alias-{generation}"));
            symlink(format!("{directory}/production.toml"), &replacement)?;
            fs::rename(replacement, &alias)?;
            wait_for_change(&mut watcher, "atomic symlink retargeting");
            wait_until_quiet(&mut watcher);

            // This edit changes only the new target, after the alias event
            // has been consumed. An alias-only watcher cannot pass it.
            let staged = work.join(directory).join(format!("staged-{generation}"));
            let contents = format!("generation = {}\n", generation + 1);
            fs::write(&staged, &contents)?;
            fs::rename(staged, work.join(directory).join("production.toml"))?;
            wait_for_change(&mut watcher, "publication after symlink retargeting");
            assert_eq!(fs::read_to_string(&alias)?, contents);
        }
        Ok(())
    }

    #[test]
    fn live_notify_follows_a_retargeted_link_after_its_missing_target_is_created() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let target = work.join("production.toml");
        let alias = work.join("config.toml");
        fs::write(&target, "generation = 0\n")?;
        symlink("production.toml", &alias)?;
        let mut watcher =
            ConfigWatcher::with_options(&alias, Duration::from_millis(50), Duration::ZERO)?;

        let replacement = work.join("new-alias");
        symlink("missing/production.toml", &replacement)?;
        fs::rename(replacement, &alias)?;
        wait_for_change(&mut watcher, "retargeting to a missing file");
        wait_until_quiet(&mut watcher);
        assert!(!alias.exists());

        let managed = work.join("missing");
        fs::create_dir(&managed)?;
        fs::write(managed.join("production.toml"), "generation = 1\n")?;
        wait_for_change(&mut watcher, "creation of the previously missing target");
        wait_until_quiet(&mut watcher);
        let staged = managed.join("staged");
        fs::write(&staged, "generation = 2\n")?;
        fs::rename(staged, managed.join("production.toml"))?;
        wait_for_change(&mut watcher, "subsequent atomic publication after repair");
        assert_eq!(fs::read_to_string(&alias)?, "generation = 2\n");
        Ok(())
    }

    #[test]
    fn live_notify_follows_retargeted_directory_symlinks_without_a_file_event() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        for directory in ["first", "second"] {
            fs::create_dir(work.join(directory))?;
            fs::write(work.join(directory).join("config.toml"), "generation = 0\n")?;
        }
        let directory_alias = work.join("current");
        symlink("first", &directory_alias)?;
        let path = directory_alias.join("config.toml");
        let mut watcher =
            ConfigWatcher::with_options(&path, Duration::from_millis(50), Duration::ZERO)?;
        assert!(!watcher.poll());

        // Neither watched config directory contains this symlink replacement.
        // Resolving the configured path must discover its changed parent.
        let replacement = work.join("new-current");
        symlink("second", &replacement)?;
        fs::rename(replacement, &directory_alias)?;
        wait_for_change(
            &mut watcher,
            "directory symlink retargeting without a file event",
        );
        wait_until_quiet(&mut watcher);
        fs::write(work.join("second/config.toml"), "generation = 1\n")?;
        wait_for_change(&mut watcher, "edit in the new canonical parent");
        assert_eq!(fs::read_to_string(&path)?, "generation = 1\n");
        Ok(())
    }

    #[test]
    fn live_notify_recovers_recreated_target_directory_and_releases_retired_watch() -> Result<()> {
        let work = tempfile::tempdir()?.keep();
        let managed = work.join("managed");
        let retired = work.join("retired");
        fs::create_dir(&managed)?;
        fs::write(managed.join("production.toml"), "generation = 0\n")?;
        let alias = work.join("config.toml");
        symlink("managed/production.toml", &alias)?;
        let mut watcher =
            ConfigWatcher::with_options(&alias, Duration::from_millis(50), Duration::ZERO)?;

        fs::rename(&managed, &retired)?;
        // Resolution cannot re-arm while the target directory is missing.
        // Existing subscriptions and any pending notification must survive.
        let _ = watcher.poll();
        fs::create_dir(&managed)?;
        fs::write(managed.join("production.toml"), "generation = 1\n")?;
        wait_for_change(
            &mut watcher,
            "a target directory recreated at the same pathname",
        );
        wait_until_quiet(&mut watcher);

        // An obsolete inotify watch follows the retired inode and can still
        // report the old pathname. Keeping that watch would reload here.
        fs::write(retired.join("production.toml"), "retired = true\n")?;
        let deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline {
            assert!(
                !watcher.poll(),
                "retired target directory still triggered a reload"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::write(managed.join("production.toml"), "generation = 2\n")?;
        wait_for_change(&mut watcher, "an edit after directory recovery");
        assert_eq!(fs::read_to_string(&alias)?, "generation = 2\n");
        Ok(())
    }

    fn modify_event(path: &Path) -> Result<Event, notify::Error> {
        Ok(
            Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Any)))
                .add_path(path.to_path_buf()),
        )
    }

    /// Regression: an event drained during the debounce window must survive
    /// until the window elapses instead of being dropped.
    ///
    /// Pre-fix mechanism: `poll()` kept relevance in a per-call local
    /// (`has_relevant_change`) and returned `false` on the debounced poll
    /// without retaining it, so the post-window poll found an empty channel
    /// and reported no change -- the save was lost.
    #[test]
    fn test_poll_retains_events_observed_inside_debounce_window() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("config.toml");
        fs::write(&config_path, "a = 1").unwrap();

        let (tx, rx) = mpsc::channel();
        let mut watcher = ConfigWatcher::with_receiver(&config_path, Duration::from_millis(30), rx);

        tx.send(modify_event(&config_path)).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            watcher.poll(),
            "first relevant event fires immediately (no prior change)"
        );

        // Second save lands inside the debounce window.
        tx.send(modify_event(&config_path)).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert!(!watcher.poll(), "in-window event is debounced");

        // Window elapsed and no new events arrive: the retained event must
        // still fire. Pre-fix this returned false (event lost).
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            watcher.poll(),
            "event observed during the debounce window must fire after it elapses"
        );

        // And nothing further is pending.
        assert!(!watcher.poll(), "pending state cleared after firing");
    }

    #[test]
    fn test_debounce_decision_pure_helper() {
        let t0 = Instant::now();
        let win = Duration::from_millis(100);

        // Nothing pending never fires and preserves last_change.
        let (fire, lc) = debounce_decision(false, Some(t0), win, t0 + win);
        assert!(!fire);
        assert_eq!(lc, Some(t0));

        // Pending inside the window: no fire, pending stays (caller keeps it).
        let (fire, _) = debounce_decision(true, Some(t0), win, t0 + Duration::from_millis(50));
        assert!(!fire);

        // Pending outside the window (or never fired): fire and stamp now.
        let (fire, lc) = debounce_decision(true, Some(t0), win, t0 + win);
        assert!(fire);
        assert_eq!(lc, Some(t0 + win));
        let (fire, lc) = debounce_decision(true, None, win, t0);
        assert!(fire);
        assert_eq!(lc, Some(t0));
    }
}
