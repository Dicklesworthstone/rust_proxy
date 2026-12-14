# rust_proxy

<div align="center">
  <img src="rust_proxy.webp" alt="rust_proxy - Machine-wide targeted transparent proxy">
</div>

<div align="center">

![Rust](https://img.shields.io/badge/rust-2021-orange)
![Platform](https://img.shields.io/badge/platform-linux-blue)
![Routing](https://img.shields.io/badge/iptables-ipset-red)

Machine-wide, targeted transparent proxying for IPv4 TCP.
Pick an upstream HTTP or HTTPS proxy, activate it, and route connections to IPv4 addresses
resolved for selected targets (Anthropic/OpenAI/Google/AWS/Cloudflare/Vercel/Supabase
or your own list).

<h3>Quick Install</h3>

```bash
curl -fsSL https://github.com/Dicklesworthstone/rust_proxy/archive/refs/heads/main.tar.gz | tar xz && cd rust_proxy-main && cargo install --path .
```

**Or build from source:**

```bash
cargo install --git https://github.com/Dicklesworthstone/rust_proxy.git
```

</div>

## TL;DR

**The Problem**: You want a proxy for specific domains (e.g., API providers) without forcing a global system proxy or browser extensions.

**The Solution**: `rust_proxy` installs no system-wide default proxy; it uses `iptables` + `ipset` to redirect only targeted IPv4 traffic into a local transparent proxy that tunnels through your chosen upstream HTTP or HTTPS proxy.

### Why Use rust_proxy?

| Feature | What It Does |
|---------|--------------|
| **Targeted routing** | Routes IPv4 TCP to resolved target addresses; other domains sharing those addresses also match. |
| **Machine-wide** | Works for CLI tools, SDKs, and apps without per-app config. |
| **Encrypted upstream transport** | HTTPS proxy URLs validate the proxy's certificate before sending credentials or establishing tunnels. |
| **Proxy stats** | Tracks bytes sent/received, activation age, and ping. |
| **Provider ranges** | Explicitly opt into complete AWS/Cloudflare/Google IPv4 feeds; new configurations leave all three disabled. |
| **Safe defaults** | No permanent system proxy settings; rules are applied at runtime. |

### Quick Example

```bash
# Build
cargo build --release

# Choose the same config and state for every command
RP_CONFIG="${RUST_PROXY_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/rust_proxy/config.toml}"
RP_STATE="${RUST_PROXY_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/rust_proxy}"

# Initialize config
./target/release/rust_proxy --config "$RP_CONFIG" --state-dir "$RP_STATE" init

# Add a proxy (plain credentials)
./target/release/rust_proxy --config "$RP_CONFIG" --state-dir "$RP_STATE" \
  proxy add mesh-us us-wa.proxymesh.com:31280 \
  --username YOUR_USER --password YOUR_PASS

# Activate before starting the daemon
./target/release/rust_proxy --config "$RP_CONFIG" --state-dir "$RP_STATE" activate mesh-us

# Keep the daemon running in this terminal
sudo ./target/release/rust_proxy --config "$RP_CONFIG" --state-dir "$RP_STATE" daemon
```

In another terminal, return to the same checkout and set `RP_CONFIG` and
`RP_STATE` to the same paths before running:

```bash
# Verify
sudo ./target/release/rust_proxy --config "$RP_CONFIG" --state-dir "$RP_STATE" status
./target/release/rust_proxy --config "$RP_CONFIG" --state-dir "$RP_STATE" list

# Deactivate (clears iptables/ipset if root)
sudo ./target/release/rust_proxy --config "$RP_CONFIG" --state-dir "$RP_STATE" deactivate
```

## Design Philosophy

- **Targeted by default**: begin with target DNS addresses; whole-provider feeds require explicit opt-in. Routing matches destination IPs, so shared-IP domains share routing.
- **Runtime state only**: no permanent system proxy settings or network config drift.
- **Observable behavior**: stats + clear CLI output make it obvious what is active.
- **Safe failure modes**: if the daemon stops, traffic returns to normal routing.

## How rust_proxy Compares

| Capability | rust_proxy | Global proxy env | Browser extension | proxychains |
|-----------|-----------|------------------|-------------------|-------------|
| Machine-wide | ✅ | ⚠️ Partial | ❌ | ✅ |
| Domain-derived targeting | ✅ (destination IPv4 addresses) | ❌ | ✅ (browser only) | ⚠️ Manual |
| Works for SDKs/CLIs | ✅ | ⚠️ Partial | ❌ | ✅ |
| Requires app config | ❌ | ✅ | ✅ | ❌ |
| Uses iptables/ipset | ✅ | ❌ | ❌ | ❌ |

**When to use rust_proxy:**
- You need machine-wide routing for a small, controlled set of domains.
- You want zero per-app configuration and no global proxy defaults.

**When rust_proxy might not be ideal:**
- You need IPv6 or non-Linux environments.
- You require exact hostname isolation between services sharing the same IP address.
- You want traffic inspection or MITM features (out of scope).

## Installation

### Quick Install (source tarball)

```bash
curl -fsSL https://github.com/Dicklesworthstone/rust_proxy/archive/refs/heads/main.tar.gz | tar xz
cd rust_proxy-main
cargo install --path .
```

### Cargo Install (Git)

```bash
cargo install --git https://github.com/Dicklesworthstone/rust_proxy.git
```

### From Source

```bash
git clone https://github.com/Dicklesworthstone/rust_proxy.git
cd rust_proxy
cargo build --release
sudo cp target/release/rust_proxy /usr/local/bin/
```

## Quick Start

1. Build or install `rust_proxy`.
2. Choose one configuration file and one state directory. Follow the complete
   [selected-path workflow below](#select-configuration-and-state), repeating
   both path options for every command.
3. Initialize the configuration, add an upstream proxy, then activate it.
4. Start the daemon with `sudo` and keep it running in that terminal.
5. Use another terminal with the same paths to inspect status, reload, or
   deactivate routing. Live checks of a root-run daemon require `sudo`.

`init` reports the configuration path and the **state-file** path. For
`--state-dir`, use the directory containing that state file: for example,
`/home/me/.local/state/rust_proxy`, not `/home/me/.local/state/rust_proxy/state.json`.
This also applies when selecting existing XDG or environment-based locations.

## Commands

### Select configuration and state

Every command accepts `--config PATH` and `--state-dir DIR`, before or after the
subcommand. Each flag overrides its corresponding environment variable; an
omitted flag retains the existing environment or XDG default independently.
The config path does not implicitly choose a state directory.

```bash
rust_proxy --config ./config.toml --state-dir ./state init
rust_proxy --config ./config.toml --state-dir ./state \
  proxy add mesh-us us-wa.proxymesh.com:31280
rust_proxy --config ./config.toml --state-dir ./state activate mesh-us

# Keep the daemon running in this terminal
sudo rust_proxy --config ./config.toml --state-dir ./state daemon
```

In another terminal, change to the same working directory, or substitute the
same absolute paths:

```bash
sudo rust_proxy status --config ./config.toml --state-dir ./state --json
sudo rust_proxy reload --config ./config.toml --state-dir ./state
sudo rust_proxy deactivate --config ./config.toml --state-dir ./state
```

Use the same pair for daemon startup, status, reload, activation, and
deactivation. Pass both paths explicitly through `sudo`, whose environment and
home directory can differ from your shell. Generated and installed services
record the selected paths, including paths containing spaces.

Live status verifies the daemon's listener through `/proc/<pid>/fd`; reload
also signals that process. Use `sudo` for these operations when the daemon
runs as root. Editing an operator-owned configuration and activating a proxy
can remain unprivileged. For the individual command examples below, append
your `--config` and `--state-dir` selections.

### `rust_proxy init`
Create a default config if missing.

```bash
rust_proxy init
rust_proxy init --force
```

### `rust_proxy proxy add`
Add an upstream proxy definition.

```bash
rust_proxy proxy add mesh-us us-wa.proxymesh.com:31280 \
  --username YOUR_USER --password YOUR_PASS

rust_proxy proxy add mesh-us us-wa.proxymesh.com:31280 \
  --username-env PROXY_USER --password-env PROXY_PASS
```

`proxy add` validates the endpoint and credential sources before saving. Use
an HTTP or HTTPS proxy URL, or a bare host and port for HTTP. Environment-backed credentials may
be provided in the daemon's environment when it starts.

Use `--priority`, `--weight`, and `--health-check-url` to configure failover
preference, weighted traffic share, and a per-proxy GET health check at creation.

### `rust_proxy proxy update`

Update an existing upstream while retaining its ID, active selection, and routing
state. Changes are saved atomically and picked up by the daemon's configuration
watcher. Existing tunnels finish through their original upstream; new tunnels
use the applied configuration. Use `reload --wait` when a script needs to confirm
that the daemon accepted the saved change.

```bash
rust_proxy proxy update mesh-us --url https://replacement.example:8443 \
  --username-env PROXY_USER --password-env PROXY_PASS
rust_proxy reload --wait

rust_proxy proxy update mesh-us --priority 0 --weight 300 \
  --health-check-url https://health.example/ready
rust_proxy proxy update mesh-us --clear-health-check-url
```

Unspecified fields retain their values. `--username` and `--password` replace
the corresponding stored value and clear its environment source;
`--username-env` and `--password-env` switch that field to an environment source
and discard its stored value. A URL replacement retains configured credential
fields, which keep their usual precedence over URL userinfo. `--clear-auth`
removes both configured credentials and URL userinfo. `--clear-priority` restores
the default priority, and `--clear-health-check-url` restores the common health
target. Invalid endpoints, incomplete credentials, and invalid health targets
are rejected before saving.

`proxy update` accepts `--json` and `--format toon`. Its success record includes
`updated`, the active proxy, and whether routing is enabled, without returning
credentials or health URL secrets. `updated: false` means the requested values
were already saved; the file is left untouched. A successful edit reports saved
configuration; a subsequent `reload --wait` reports the daemon's applied result.

### `rust_proxy proxy remove`
Remove a proxy definition. Removing the active proxy in `single` mode disables
routing and requests a clean daemon shutdown when the configuration change is
applied. Balanced strategies continue through their remaining proxies; removing
the final proxy disables routing in every strategy. Use `activate <id>` to
select a replacement and re-enable routing.

```bash
rust_proxy proxy remove mesh-us
```

### `rust_proxy proxy list`
List configured proxies (no stats).

```bash
rust_proxy proxy list
rust_proxy proxy list --json
rust_proxy proxy list --format toon
```

When piped, `proxy list` returns an array of IDs and credential-free URLs.
`proxy add` and `proxy remove` also accept `--json` and `--format` and return
a success record after saving. Removal reports the remaining configured active
proxy and whether routing is enabled.

### `rust_proxy targets add`
Add a target domain with an optional provider hint.

```bash
rust_proxy targets add api.openai.com
rust_proxy targets add example.com --provider openai
```

### `rust_proxy targets remove`
Remove a target domain.

```bash
rust_proxy targets remove api.openai.com
```

### `rust_proxy targets list`
List target domains.

```bash
rust_proxy targets list
```

### `rust_proxy targets ranges`

Inspect or change whole-provider IPv4 range expansion. Supported names are
`aws`, `cloudflare`, and `google`; use comma-separated lists to change several
feeds in one configuration transaction.

```bash
rust_proxy targets ranges
rust_proxy targets ranges --json
rust_proxy targets ranges --enable aws,cloudflare --disable google
rust_proxy targets ranges --disable aws,cloudflare,google --format toon
```

New configurations and omitted range flags default to disabled. Existing
explicit `include_*_ip_ranges = true` settings remain enabled until you change
them. Unknown names or a provider appearing in both lists fail without changing
the configuration. A read-only view and an unchanged request preserve the file.

The command reports configured choices. A running daemon reconciles saved
changes through its normal reload path; `rust_proxy status` shows the applied
routing generation and source freshness.

Provider ranges can also supply the entire routing set when `targets = []`.
Startup then requires usable IPv4 ranges from at least one enabled feed; failed
feeds remain visible as stale sources. Subsequent feed outages preserve the
last usable ranges until that feed is explicitly disabled.

**Routing scope:** the kernel matches destination IPv4 addresses for TCP, not
HTTP hostnames or TLS SNI. Even with all feeds disabled, other domains sharing
a resolved target address can be routed through the proxy. Enabling a feed adds
all of that provider's advertised IPv4 ranges independently of target provider
hints; it does not implement wildcard DNS or exact hostname isolation. IPv6,
UDP, and HTTP/3 traffic remain outside this interception path.

### `rust_proxy targets routes`

Inspect the IPv4 addresses and CIDRs from the daemon's last successfully applied
routing generation, with DNS or provider provenance and upstream exclusions.

```bash
rust_proxy targets routes --json
rust_proxy targets routes --address 192.0.2.7,203.0.113.9 --json
rust_proxy targets routes --address 192.0.2.7 --format toon
```

Without `--address`, the command lists every source and its retained entries.
With one or more addresses, it explains matching sources and exclusions;
upstream addresses and the loopback range stay excluded even if a target or
provider feed also matches. Stale sources retain their last good entries and
last successful refresh time. Summary counts describe entries, not the number
of individual addresses covered by a CIDR.

The inventory is published separately from the runtime heartbeat and matched
to its process identity, configuration path, and configuration/routing
generations. Missing, stale, foreign, or mismatched observations report explicit
unavailability. Reading it does not fetch new DNS/provider data or require a
valid on-disk configuration. `kernel_verified` remains `false`: this is the
daemon's applied inventory, not a new inspection of current firewall rules.

### `rust_proxy activate`
Set the active proxy.

```bash
rust_proxy activate mesh-us
rust_proxy activate --select
```

With a running daemon, activation applies to new tunnels after the configuration
reload. Selecting the same proxy again is an explicit request to return to it
after failover, including when `auto_failback = false`. The proxy must still pass
the existing health eligibility rules; activation does not clear a failed health
check or interrupt established tunnels. Ordinary configuration reloads preserve
the current failover choice.

### `rust_proxy daemon`
Run the transparent proxy daemon (requires sudo).

```bash
sudo rust_proxy daemon
```

An empty domain list with every provider feed disabled starts an idle daemon
with an empty routing set. Traffic stays direct, and adding a target or enabling
a feed starts routing through the normal live reload. Removing the last source
returns the daemon to the same idle state, which also survives a restart.
The configured upstream selection must still be valid.

Configured sources must supply usable coverage at startup. A nonempty domain
list needs at least one target with an IPv4 address, even when provider feeds
succeed. With no domains and enabled feeds, at least one feed must succeed.
Resolution or feed failures cannot silently turn those configurations into
an idle daemon.

### `rust_proxy deactivate`

Successful deactivation clears `settings.routing_enabled` and the daemon shuts
down normally after draining its tunnels and flushing stats. `activate` enables
routing again. `--keep-rules` leaves the firewall rules and the routing-enabled
setting in place. An enabled `single` strategy keeps its selected upstream so
the daemon can reload and restart. Balanced strategies can run without a
preferred upstream, so this option clears their preference.

```bash
sudo rust_proxy deactivate
sudo rust_proxy deactivate --keep-rules
```

### `rust_proxy reload`
Request a configuration reload from the identified running daemon. The command
checks a fresh runtime snapshot against the selected configuration, process birth,
boot identity, and listener ownership, then sends SIGHUP through a stable Linux
process handle. A stale pidfile cannot cause an unrelated process to be signaled.

```bash
sudo rust_proxy reload
sudo rust_proxy reload --wait --timeout-secs 30
```

By default the command returns once the signal is sent. Add `--wait` to
return success only after the same daemon confirms that it applied the
reload. The response includes `result`, the configuration and routing
generations, and `pending_restart_fields`. A rejected reload leaves the
previous generation serving traffic and returns a nonzero exit status.

The total command budget defaults to 30 seconds with `--wait`. Set
`--timeout-secs` to a value from 1 to 3600; identifying the daemon, signaling,
and awaiting its acknowledgment share this budget. Native identity reads have
an additional two-second limit, including for plain `reload`, so unavailable
storage cannot hang a recovery command. If preparation times out, the command
returns nonzero with `result: "timeout"` and `signal_sent: false`; a late read
cannot send a signal. A timeout after signaling leaves the daemon free to
complete its work and reports `signal_sent: true`. A daemon that stops before
publishing an acknowledgment, including after an explicit disable, cannot
confirm success and also returns nonzero.

The daemon records the SIGHUP receipt time on the boot clock. Earlier
signals, file watcher events and periodic DNS refreshes cannot satisfy a
new wait. Concurrent signals may coalesce into one reload. Explicit CLI
reload requires Linux pidfd support (Linux 5.3 or newer).

Relative and absolute paths, directory aliases, and file symlinks that resolve
to the same configuration identify the same running daemon. A different file
with identical contents remains a different configuration and cannot authorize
reload. Status continues to expose the last applied configuration while an
editor temporarily removes an ordinary configuration filename.

The daemon also watches the configuration file, including atomic replacement
by an editor or CLI command. Symlinked configurations are watched at both the
configured path and the resolved target, including targets in other directories;
retargeting the link updates the watches automatically. Valid changes apply
without restarting the process or dropping
existing tunnels. New tunnels use the applied configuration. Invalid files or
failed routing updates produce a warning and preserve the last good state.
If a valid replacement cannot be installed, periodic refresh continues to
resolve and verify the applied routes. The daemon retries the pending change
after refresh, so a DNS outage can clear without another edit or signal.
Until then, `status` keeps reporting the rejected reload even as the routing
generation advances.

If a configuration read times out or its filesystem returns a transient I/O
error, the daemon keeps one pending reload. It waits for the previous reader
to finish and rereads the current file, including any newer changes. A saved
disable request can therefore take effect after storage recovers without
another edit or signal. Invalid TOML still requires a corrected file.

Configuration inputs must be regular UTF-8 files of at most 32 MiB. Symlinks
to regular files remain supported. FIFOs, devices, directories, and oversized
inputs are rejected; a FIFO without a writer cannot block the reload owner
or prevent normal shutdown.

| Configuration fields | Reload policy |
|---|---|
| Targets and provider range toggles | Reconcile the destination ipset; retain last good entries for failed sources |
| Proxy URLs, credentials, additions and removals | Resolve upstream exclusions before publishing; discard obsolete health and latency observations |
| `active_proxy`, strategy, priority and weights | Apply to new tunnels; changing the active proxy also resets the failback destination |
| Health enable, interval, timeout, target and failure threshold | Cancel obsolete probes and use the new settings; disabling health checks stops their rotation |
| Failover, failback and degradation settings | Apply to new selection and health decisions; changing failback timing restarts its recovery delay |
| DNS and ping intervals, ping timeout | Wake the affected loops and use the new cadence |
| Connection retry limits and backoff | Apply to newly accepted connections |
| `max_connections` | Adjust admission immediately; lowering the limit preserves existing tunnels |
| `connection_idle_timeout_secs` | Capture the new idle policy for newly admitted connections |
| `shutdown_drain_timeout_secs` | Use the applied budget when the daemon next stops |
| Listen port, chain and ipset names | Require restart; keep the running resource names and port |
| Metrics enable, bind, port and path | Require restart; keep the running endpoint settings |

Removing a target withdraws its cached addresses, even when the remaining
configured targets have never resolved to usable IPv4 addresses. Failed DNS
refreshes retain entries only for sources that are still configured. An
intentionally empty routing generation can refresh and recover normally;
startup and newly introduced unresolved sources still require usable target
coverage. Enabled provider feeds remain independent and can continue to cover
an address after its individual domain target is removed.

Live routing updates share a ten-second firewall-command budget across
verification, NAT replacement, and target-set publication. One three-second
recovery reserve allows read-back and rollback after a command times out.
If recovery cannot prove a complete routing generation, the daemon stops and
runs its owned-resource cleanup instead of publishing mixed routing state.

Requested restart values remain in the file. The daemon logs which fields
need a restart and continues using its current resources. Direct fallback
still requires the daemon's socket marking safety check.

### `rust_proxy cleanup-stale`
Clear firewall/pid state left by a crashed daemon (SIGKILL, OOM, panic).
Holds the same exclusive ownership lock as daemon startup through inspection
and removal, refusing while a daemon owns it. Orphaned primary and temporary
ipsets are removed only when the matching chain marker establishes ownership.
Missing ownership evidence and removal failures are reported instead of claiming
success. Invoked automatically by the systemd unit's `ExecStartPre`; safe to run
manually.

`cleanup-stale --recorded-only` recovers only resources named by a valid private
firewall ownership record. When no record exists, it succeeds without loading
configuration, interpreting a legacy pidfile, or probing the firewall. It still
holds the ownership lock and refuses live owners, corrupt records, and foreign
resources. A recorded cleanup failure remains an error and retains evidence for
retry. This mode is used by the service's post-stop recovery hook; manual and
pre-start cleanup retain legacy configuration-based recovery.

Before its first firewall mutation, the daemon records its chain, ipset, listener
port, configuration path, and process/boot identity in
`/run/rust_proxy.firewall.json`. Initial publication cannot replace an existing
record, and both file data and the directory entry must be synced before
acquisition proceeds. A sync failure retains any visible record for recovery.
Startup and `cleanup-stale` recover those recorded
resources even after the configuration's names or path change. A valid record
also permits cleanup when the configuration is missing or invalid. Direct daemon
startup performs this recovery before watching or validating the requested
configuration and before connecting to systemd's readiness socket. Errors in
these admission steps do not prevent recovery of the predecessor's recorded
redirects. Cleanup finalizes kernel resources first, then verifies and removes
the owned pidfile, and releases the record last. A changed, malformed, symlinked,
or unreadable pidfile stops finalization and preserves the record for a safe
retry, even if kernel teardown already succeeded. A different dead PID also
preserves both files. Without a receipt, recovery requires a missing or valid
regular PID file before it inspects the firewall. Startup claims the vacant
PID path exclusively after discovery. Reused PIDs and unreaped
exited processes do not count as live owners; a record from a previous boot
does not authorize changing the current boot's kernel objects.

New ownership records also identify the Linux network namespace that installed
the rules. If multiple namespaces share `/run`, run cleanup or deactivation
in the owning namespace. A command in a different namespace preserves the PID,
receipt and routing configuration for retry. Older version 1 receipts retain
their original boot, process and kernel-marker checks.

The chain and its acquisition marker are created in one exclusive transaction.
A crash at this boundary leaves either no chain or a marked chain that the next
startup can recover. Legacy iptables uses an atomic restore transaction. With
the `nf_tables` backend, startup requires the `nft` command from the `nftables`
package to create the chain exclusively without adopting a competing chain.
`iptables` and `iptables-restore` must select the same backend. Missing tools or
inconsistent backends stop startup before recording a new acquisition.
Startup also rejects dormant or unsupported native NAT table flags before
claiming ownership, preserving the existing table's state.
Reload, rollback, and cleanup recheck the backend pair before firewall mutations.
A mismatch prevents cleanup from flushing a same-name chain in the other
backend and retains the receipt for a retry with matching tools.

Startup also checkpoints each successful, exclusive set creation in this record.
If startup stops before publishing the final chain marker, recovery can remove
the confirmed sets and the marked acquisition chain. It preserves unexpected
rules and any present set whose acquisition was not acknowledged. A crash
between set creation and its durable checkpoint remains ambiguous and
requires operator inspection; configured names alone never authorize cleanup.

Older daemons without an ownership record still require their original
valid configuration for recovery. A valid configuration with routing disabled
can recover those marked legacy resources, but does not start a new daemon.
Startup removes stale redirects before DNS and provider-feed requests, so those
requests cannot be trapped by the old listener.

```bash
sudo rust_proxy cleanup-stale
```

Startup, refresh, and cleanup require a `rust_proxy` ownership marker on the
configured NAT chain, bound to the configured IP set. They refuse an unmarked
chain or an orphaned IP set instead of modifying another application's routing.
The marker is retained after a partial teardown so `cleanup-stale` can retry.
If an older version left unmarked rules, stop that version cleanly before
upgrading; otherwise inspect those rules and resolve the name collision
explicitly. `cleanup-stale` does not claim unmarked objects by name alone.

Verified routing also requires exactly one unconditional jump to the owned
chain as the first rule in NAT OUTPUT. A rule inserted ahead of that jump can
bypass proxying even while the jump and target set still exist. `status` reports
such routing as inactive. Startup, reload, and periodic routing refresh verify
the entry point; detected drift causes a failure exit and cleanup of owned
resources so a supervisor can restart from a verified generation. Foreign
rules remain untouched, including a rule that caused the drift. If another
rule was added inside the owned chain, cleanup detaches the daemon's OUTPUT
jump and retains the chain and recovery receipt. Inspect the extra rule,
move or remove it as appropriate, and rerun `rust_proxy cleanup-stale`.

The daemon records whether it acquired routing through the legacy or
nf_tables iptables backend. Startup publication and subsequent refreshes
check that backend through the final kernel readback. Switching both
iptables alternatives while the daemon runs can trigger a failure exit,
even if the new backend contains identical-looking rules. Restore the
recorded alternatives before running `cleanup-stale` or restarting.

A startup rejected during read-only ownership checks leaves no new recovery
receipt, so correcting the configured names allows a retry. Once acquisition
can change kernel resources, its receipt is published first and retained after
an incomplete acquisition or rollback. Previously retained ambiguous receipts
still require inspection; a name change alone does not authorize deleting the
recorded resources.

### `rust_proxy list`
Show proxy stats table.

```bash
rust_proxy list
rust_proxy list --json
rust_proxy list --format toon
```

### `rust_proxy status`
Show the configured preference, applied preference, effective failover proxy,
and routing rule status. The daemon publishes a credential-free observation
once per second. Status checks its PID, process start identity, boot identity,
snapshot age and ownership of the applied listener before reporting readiness.
Observations older than five seconds are stale; absent, dead, foreign and
unavailable observations remain explicit.

When an account can read the publication but cannot inspect the daemon's
`/proc` socket descriptors, status reports `daemon.status = "permission_limited"`.
It retains the fresh, configuration-bound `daemon.snapshot` and its `age_ms`
for inspection, and human output labels this as published state with unverified
listener ownership. `daemon_running` remains false because readiness could not
be verified; the published snapshot does not authorize reload or establish
applied routing, proxy selection or health. Those operations still require a
verified ready observation. Stale, dead, stopped and foreign observations keep
their existing classifications.

```bash
rust_proxy status
rust_proxy status --json
rust_proxy status --format toon
```

Live output includes configuration and routing generations, source freshness,
pending restart fields, the last reload result, health and selection observations.
`daemon.snapshot.routing_latency_ms` maps applied proxy IDs to the recent latency
estimates used by least-latency routing, in milliseconds. These estimates share
the heartbeat's health observation and exclude proxies without a current usable
measurement. They are separate from the cumulative averages in `proxy_health`.
An invalid file does not hide the running daemon's last applied configuration.
When a matching daemon snapshot exists, unreadable or invalid historical
statistics leave the daemon observation available. In machine output, `stats`
is null and `stats_error` gives the reason. Verified live health still comes
from the daemon.
Offline output still shows available configuration and historical statistics.
`rules_active` requires a complete owned routing generation: both reserved IPv4
sets, the first unique OUTPUT jump, and the exact ordered exclusions and REDIRECT.
Extra or conditional rules cannot be certified merely because the expected
REDIRECT is present. The value is unavailable when inspection fails or the sets
use unsupported extensions such as timeouts, counters, comments, or `nomatch`.

### `rust_proxy test`

Inspect how an IPv4 TCP destination would be routed.

```bash
rust_proxy test https://api.openai.com --json
rust_proxy test api.openai.com --no-dns --verbose
```

With a verified live daemon and successful DNS resolution, the command verifies
the complete routing generation before evaluating target membership and exclusions.
An incomplete or unrecognized generation cannot certify either proxied or direct
traffic. Without usable kernel evidence, the command uses the matching published
inventory, including retained provider ranges and
addresses shared with other target hostnames. `address_routes` explains source
matches and exclusions, while `prediction_basis` distinguishes `live_ipset`,
`applied_inventory`, and configuration-only predictions. `kernel_verified` is
true only for a successful live inspection.

Without a verified daemon, a DNS-enabled prediction compares every destination
address with the configured targets, enabled provider ranges and upstream
exclusions. A second hostname sharing a target address can match. Loopback and
known upstream addresses take precedence over target matches. The
`configured_prediction` field lists per-address evidence and sources that
could not be checked. Each enabled feed is fetched once for the prediction.
If missing information could change a decision, that address reports
`would_proxy: null`.

When a live daemon has neither usable kernel evidence nor a matching inventory,
`would_proxy` is `null` and the basis is `unknown`; missing evidence cannot prove
that an unlisted shared-IP destination will stay direct. Failed or IPv6-only DNS
lookups also report their cause instead of an empty successful resolution.
`--no-dns` uses hostname configuration and cannot establish actual IP membership.
This command predicts IPv4 TCP interception; it does not establish an
application tunnel or promise exact hostname isolation.

### `rust_proxy trace`

Probe an upstream connection and report each DNS, proxy selection, TCP, CONNECT,
and optional TLS phase.

```bash
rust_proxy trace https://api.openai.com --json
rust_proxy trace https://api.openai.com --tls --format toon
```

A completed trace returns exit code 0 only when every attempted phase succeeds.
DNS, selection, transport, proxy rejection, and requested TLS failures return
exit code 1 after printing the complete report. JSON and TOON include a
`success` boolean; errors on stderr do not contaminate the machine payload.
A failed local IPv4 lookup remains a failed diagnostic phase even if an upstream
proxy can resolve the destination independently.

When an identity-verified, fresh daemon snapshot is available, selection uses
its applied proxy configuration, effective failover preference, live health,
and recent routing latency. Otherwise it probes the current configuration with
unknown health; persisted historical statistics do not determine eligibility.
The report's `selection` object identifies the source, runtime status, applied
configuration/routing generations, and effective preference. Runtime observation
has a two-second deadline and falls back explicitly if unavailable or stale.

Credentials come from the current command's configuration and environment,
because public runtime snapshots omit secrets. The selected proxy ID and
canonical host/port must still match the daemon's applied endpoint; a removed
or changed endpoint fails selection before any proxy connection. Credentials
may differ from a daemon started with another environment or before a credential
rotation. Round-robin and weighted probes make an independent diagnostic choice
from observed eligible proxies; they do not predict the daemon's next scheduler
turn or alter its scheduling state.

For a proxy with several DNS addresses, `trace` tries each eligible address
through TCP, proxy TLS (when configured), and the CONNECT response. Those
attempts share the configured health-check timeout, capped at ten seconds.
The reported peer and phase timings belong to the address that established
the tunnel. An HTTP 407 ends the attempt for that proxy. With `--tls`, the
origin handshake runs inside the established tunnel with its own timeout.
Use `test` to inspect whether the machine's routing rules cover the destination.

### `rust_proxy check --validate-health-target`

Validate each proxy's effective health target through that proxy, using the
daemon's authentication, CONNECT/GET behavior, timeout, and per-proxy
`health_check_url` override.

```bash
rust_proxy check --validate-health-target --json
rust_proxy check --validate-health-target --strict --quiet
```

Reports identify each proxy's result and distinguish it from the supplemental
direct TCP probe of the default target. A direct failure does not imply that a
proxy cannot reach the target; an open direct port does not prove usable proxy
authentication or GET service. Failed proxy health checks produce warnings.
`--strict` returns exit code 2 for warnings, and `--quiet` prints failures while
remaining silent on success. Combining this option with `--test-connectivity`
shares one bounded probe round.

### Output formats
Commands use human output on an interactive terminal and one structured JSON
document when stdout is piped or redirected. This includes configuration
mutations, activation/deactivation, reload, dependency diagnostics, service
installation/generation, and completion installation/removal. `--json` and
`--format json|toon` explicitly select machine output; the existing environment
format preferences also apply. CI/agent environments and `NO_COLOR` select
machine output automatically.

```bash
rust_proxy list --format json
rust_proxy list --format toon
rust_proxy activate primary --json
rust_proxy deactivate --keep-rules --format toon
rust_proxy reload --wait --json
rust_proxy service install --dry-run --json
rust_proxy completions install --shell bash --dry-run --json
RUST_PROXY_OUTPUT_FORMAT=toon rust_proxy status --json
TOON_DEFAULT_FORMAT=toon rust_proxy list --json
```

Mutation results describe what was saved or changed. Saving a selected proxy
does not itself confirm that a running daemon applied it; use `reload --wait`
and `status` for the daemon's acknowledgement and observed state. Service
installation reports unit publication and manager reload separately from
starting or enabling the service. Previews include the proposed actions and
leave configuration, files, and service state unchanged.

When a parsed command fails before producing a result, machine output includes
`ok: false`, the command name, and an `error` object with the stable code
`command_failed`, its message, and any underlying `causes`. This covers errors
such as a duplicate proxy, an invalid target, unavailable configuration, or a
failed service operation. JSON/TOON selection and environment preferences apply
to failures as well as successes. Commands that already produced a detailed
diagnostic report keep that one report; a second error document is not appended.
Always check the exit status as well as the result: for example, `activate --run`
can save and report the selection before daemon startup subsequently fails.

Shell completion **generation** (`completions bash` or `completions generate bash`)
emits the raw script, since stdout is its file payload. Help/version output,
quiet-mode silence, and the long-running daemon log stream are also separate
from command result documents. Daemon logs and error diagnostics go to stderr;
command failures retain nonzero exit statuses. An interactive `activate --select`
requires terminal input and human output; scripts should supply a proxy ID.

### `rust_proxy diagnose`
Check system dependencies.

```bash
rust_proxy diagnose
```

### `rust_proxy completions`
Generate, install, or remove completions for Bash, Zsh, Fish, PowerShell, or
Elvish. Installation detects your shell, or accepts an explicit `--shell`.
Run it as the user who will use the completions.

```bash
rust_proxy completions install
rust_proxy completions install --shell bash --dry-run
rust_proxy completions install --shell fish

rust_proxy completions uninstall --shell fish
rust_proxy completions uninstall --all --dry-run
rust_proxy completions uninstall --all

# Generate a script for a custom installation location
rust_proxy completions generate zsh > _rust_proxy
rust_proxy completions bash > rust_proxy.bash
```

Installation creates the standard user completion directory and atomically
updates its script. Bash uses `XDG_DATA_HOME`; Fish, PowerShell, and Elvish use
`XDG_CONFIG_HOME`. Zsh uses `~/.zsh/completions/_rust_proxy` and reports the
required `fpath`/`compinit` setup. The command prints shell-specific activation
instructions, including the actual installed path for Bash and PowerShell.
Existing file permissions and managed symlinks are preserved during installation.
Uninstall removes only the selected completion file or symlink; an external
symlink target and shell startup files remain intact. Both installation and
removal support `--dry-run` without creating or changing files.

## Configuration

Config file location (precedence order):
1. Global `--config <path>` flag (available on every command)
2. `RUST_PROXY_CONFIG` environment variable — this is what `service generate`
   emits into systemd units, so service runs read the same file as manual runs
3. `~/.config/rust_proxy/config.toml` (XDG default)

State file location (selected independently of the config path):
- Global `--state-dir <directory>` takes precedence over `RUST_PROXY_STATE_DIR`.
- Without either override, statistics use `~/.local/state/rust_proxy/state.json`.
- The live observation is in `runtime.json` in the same directory.
- `RUST_PROXY_STATE_DIR` overrides that directory. Daemon and diagnostic CLI
  runs need the same config path and readable state directory to share a live
  observation; generated service units set both paths explicitly.

Persisted statistics, live runtime snapshots, and routing inventories must be
regular files of at most 64 MiB. Symlinks to regular files remain supported.
FIFOs, devices, directories, and oversized inputs are rejected without
quarantining or replacing them. An unreadable previous runtime snapshot blocks
publication so a newer owner's generation is not silently overwritten. PID
records are limited to 64 bytes. These checks prevent FIFO and device reads
from hanging diagnostic commands or holding a persistence transaction open.

Example config (copy-paste ready):

```toml
# ~/.config/rust_proxy/config.toml
active_proxy = "mesh-us"

[[proxies]]
id = "mesh-us"
url = "http://us-wa.proxymesh.com:31280"
[proxies.auth]
username_env = "PROXY_USER"
password_env = "PROXY_PASS"

[[targets]]
domain = "api.openai.com"
provider = "openai"

[[targets]]
domain = "api.anthropic.com"
provider = "anthropic"

[[targets]]
domain = "console.cloud.google.com"
provider = "google"

[settings]
routing_enabled = true # activate enables routing; deactivate disables it
listen_port = 12345
# Refresh DNS + provider ranges every 5 minutes
dns_refresh_secs = 300
# Ping proxies every 60 seconds
ping_interval_secs = 60
# Proxy ping timeout (ms)
ping_timeout_ms = 1500
# ipset name used for targets
ipset_name = "rust_proxy_targets"
# iptables chain name
chain_name = "RUST_PROXY"
# Whole-provider IPv4 range expansion is opt-in.
# Enable explicitly with: rust_proxy targets ranges --enable aws,cloudflare
include_aws_ip_ranges = false
include_cloudflare_ip_ranges = false
include_google_ip_ranges = false
# Connection retry settings (exponential backoff)
connect_max_retries = 3
connect_initial_backoff_ms = 100
connect_max_backoff_ms = 5000
# Maximum admitted connections, including upstream establishment
max_connections = 256
# Seconds without payload I/O before closing a tunnel; 0 disables idle expiry
connection_idle_timeout_secs = 0
# Maximum seconds for accepted tunnels to finish on shutdown; 0 cancels immediately
shutdown_drain_timeout_secs = 2
```

### Connection capacity and idle expiry

`settings.max_connections` controls the number of admitted connections, including
connections establishing an upstream and tunnels already forwarding traffic.
It defaults to 256 and accepts values from 1 through 65535. Clients beyond the
limit wait in the listener backlog. Increasing the limit on reload immediately
allows queued clients to proceed. Lowering it keeps existing tunnels alive and
waits for the admitted count to fall below the new limit before starting another
upstream connection.

`settings.connection_idle_timeout_secs` optionally releases slots held by idle
tunnels. The default, 0, disables expiry; a nonzero value may be at most 31536000
seconds (one year). Successful payload reads or writes in either direction reset
the idle deadline, so a one-way stream can remain active. A half-closed connection
can still receive its response. A stalled write eventually reaches the deadline,
and traffic counters retain only bytes successfully delivered.

Both settings reload through the file watcher or `rust_proxy reload --wait`.
Each admitted connection keeps the idle policy it received at admission; changing
or disabling expiry affects subsequent connections. For example, use
`max_connections = 512` and `connection_idle_timeout_secs = 120` to admit up to
512 connections while expiring new tunnels after two minutes without payload I/O.

### Graceful shutdown and tunnel draining

`settings.shutdown_drain_timeout_secs` sets how long accepted connections may
finish after SIGINT, SIGTERM, or an applied deactivation. The default is 2 seconds;
values from 0 through 300 are valid. Zero cancels outstanding tunnels and upstream
establishments immediately. The setting reloads live: an acknowledged
`rust_proxy reload --wait` applies the budget used by the next stop. A simultaneous
edit that disables routing uses the previously applied budget, so reload a longer
budget before requesting deactivation. A rejected or unapplied edit cannot change
the stop policy.

Shutdown first stops routing publishers and withdraws owned firewall routing
while the listener remains available. New connections then follow the host's
remaining routing policy. Already established, conntracked tunnels can continue
forwarding and completing half-closed responses within the drain budget. The
daemon retains its PID, recovery receipt and exclusive ownership through draining
and the bounded final statistics flush, preventing a replacement from taking over
mid-transfer. The tunnel owner and supervisor share one absolute deadline, so
delayed scheduling cannot start a fresh drain window. Once that deadline expires,
remaining work is cancelled and joined; counters preserve bytes actually delivered.

A failed listener or routing withdrawal cancels tunnels immediately. Other failed
workers and interrupted service startup allow at most two seconds, even when a
longer maintenance window is configured. Failed withdrawal is attempted once and
reports failure while retaining the PID and receipt for verified post-stop or
`cleanup-stale` recovery. Finalization cannot repeat kernel commands against names
that a partial cleanup may already have released.

Generated and bundled systemd units allow 330 seconds for the maximum drain and
bounded cleanup. Existing installations using longer drain budgets must update
their unit and run `systemctl daemon-reload` so an older manager timeout does not
cut the drain short. The daemon exits as soon as its admitted connections finish;
it does not wait out the configured budget unnecessarily.

### Metrics endpoint

Prometheus metrics are enabled by default at `http://127.0.0.1:9090/metrics`.
The same server exposes `/health` as a liveness endpoint. Configure
`settings.metrics_enabled`, `metrics_bind`, `metrics_port`, and `metrics_path`
to change the endpoint; these settings take effect after a daemon restart.

An enabled endpoint is validated and bound before the proxy listener opens or
firewall routing is installed. An occupied metrics port therefore causes a
startup error without admitting proxy traffic. `metrics_path` must be a literal
absolute HTTP path: `/health` is reserved, and captures, wildcards, query strings,
fragments, whitespace, and control characters are rejected by both `check` and
daemon validation. For example, `/observability/metrics` is a valid custom path.

The metrics listener admits at most 64 simultaneous connections. Each connection,
including an idle keep-alive or incomplete HTTP request, has a ten-second total
lifetime; scrapers can reconnect afterwards. Excess clients wait in the kernel
listen backlog. These limits preserve file descriptors for proxy forwarding and
state updates when metrics clients stall. Stopping the metrics server also closes
its accepted sockets.

### Load balancing

Set `settings.load_balance_strategy` to `single`, `round_robin`, `least_latency`,
or `weighted`. Weighted routing uses each proxy's `weight` as a relative share:
`3:1` and `3000000000:1000000000` produce the same smooth distribution. Equal
weights alternate fairly even at the maximum `u32` value; requests are not
grouped into weight-sized bursts. A health change preserves the turns earned
by other proxies. An unavailable proxy earns no additional credit until it
recovers. Editing the configured proxy IDs, order or weights starts a new
primary scheduling cycle. Retries use independent schedules.

Zero-weight proxies are excluded from normal weighted routing whenever the
configuration contains a positive weight. This remains true when every
positive-weight proxy is unhealthy: the configured degradation policy applies,
and a healthy zero-weight endpoint does not prevent degradation. If every
configured weight is zero, the first eligible proxy remains the fallback.
Explicit `try_all` and `use_last` degradation policies can still try configured
zero-weight endpoints. Unhealthy proxies are excluded from normal selection;
`least_latency` uses the first eligible proxy until usable latency samples exist.

Least-latency routing compares recent measurements using an exponentially
weighted average: each successful ping or health measurement contributes 25%
of the next estimate. This lets routing respond to slowdown and recovery
without old samples dominating after a long uptime. The cumulative ping average
and sample count shown in statistics remain historical totals. Recent estimates
belong to the current daemon and endpoint configuration; restarting or replacing
an endpoint clears them. Invalid latency measurements are ignored.

Latency sampling runs up to four probes concurrently, with an independent
schedule for each proxy. A stalled endpoint does not hold up completed samples
from other peers. Each endpoint waits `ping_interval_secs` after its attempt
finishes before sampling again, so `ping_timeout_ms` may exceed that interval
without overlapping probes. Reload cancels outstanding samples and starts the
new configuration's schedule; shutdown closes pending probe sockets.

Inspect the live estimates to understand least-latency selections:

```bash
rust_proxy status --json | jq '.daemon.snapshot.routing_latency_ms'
```

An unknown estimate is omitted; a measured zero remains a valid value. The map
describes the applied configuration and is unavailable when there is no live
snapshot. Health and the other eligibility rules still determine which proxies
can be selected.

### Connection recovery

With `settings.auto_failover = true`, a selected upstream that fails before
establishing its CONNECT tunnel can be replaced by another eligible proxy for
that connection. Attempts share one ten-second establishment budget, with time
reserved for the remaining candidates so a silent primary cannot consume it all.
After the first timeout, half of the time left is divided among the remaining
eligible proxies. Earlier candidates can use additional time, and fast failures
leave their unused time available. This also applies to `try_all` and `use_last`
when several configured proxies accept TCP but never answer CONNECT.
Alternative selection follows the configured strategy, retains zero-weight
exclusions, and uses separate bounded scheduling state from new connections.

Recovery does not rewrite the configured preference or declare a proxy unhealthy
because one destination failed. Health probes still drive global failover and
failback. Setting `auto_failover = false` disables these connection-level
alternatives. Once a tunnel is established, application data is never replayed
through another endpoint. The existing degradation policy and explicit opt-in
for direct fallback still govern connections with no eligible proxy.

Forwarding, proxy health checks, and latency probes retain recent successful
DNS answers for their upstream endpoints. If a later lookup fails or stalls,
they may use the same hostname and port's last answer for up to five minutes
after that successful lookup. A cached endpoint gives live DNS at most 250 ms,
capped at half the caller's remaining connection budget, so a resolver outage
leaves time to establish the tunnel. Without a usable saved answer, the usual
resolver and connection deadlines apply.

Health and latency probes can also use a recent saved upstream answer when
their native DNS worker reservation is full. They open no additional resolver
work and still perform the actual TCP, authenticated CONNECT, or complete GET
transaction within their existing deadline. A successful health transaction
can therefore drive failover or failback during resolver saturation; a 407,
connection refusal, or incomplete health response still records a failure.
An uncached, expired, or invalidated endpoint continues to defer without
changing its remote health or latency history.

Successful upstream discovery during startup, reload, and periodic refresh also
supplies this cache. The first client can therefore use a startup answer during
a subsequent DNS outage even when health and latency probes are disabled.
Discovery answers become available only after the matching routing generation
and socket policy are accepted; rejected or superseded changes cannot replace
the applied cache. Publication preserves the resolver's original completion
time, IPv4/IPv6 address order, and IPv6 scope information.

The cache is process-local and bounded to 256 endpoints with at most 64 addresses
per saved answer. Fresh successful resolution replaces the previous IPv4/IPv6
answer; a successful empty answer clears it. An answer with more than 64 addresses
is returned in full for the current connection and clears the saved fallback.
Reusing an answer does not renew its five-minute lifetime. Exact hostname
spelling and port identify an entry, so
relative names, absolute names with a trailing dot, and different ports remain
separate. Literal IPs do not need this cache. No application DNS, direct target
probe, or provider feed uses these saved upstream answers.

Saved addresses still require the current socket mark or applied firewall
exclusion, and HTTPS continues to validate the configured proxy hostname.
Authentication, TLS, TCP, or CONNECT errors do not restore an older DNS answer.
Fallback and DNS recovery are logged; the
`rust_proxy_upstream_dns_fallbacks_total` metric distinguishes `resolver_error`,
`resolver_timeout`, and `resolver_capacity` fallbacks without recording
hostnames or credentials as labels.

### Restarting during a source outage

Production startup tries fresh DNS and enabled provider feeds first. If a source
fails, the new daemon can recover its recently applied IPv4 entries from the
previous `runtime.json` and `routing.json` publications. Both publications must
belong to the same configuration, process identity and applied generation, have
trusted ownership without group or world write access, and come from the current
OS boot.
The old daemon may have stopped normally or crashed; its history does not count
as evidence that a daemon is still live or that firewall rules remain installed.
Healthy discovery does not open or lock historical publications. Optional
history is read only after a genuine source failure, so an unavailable history
file cannot delay startup when fresh answers are sufficient.

When a failed source does require history, the read has one ten-second budget
and remains cancellable during SIGINT or SIGTERM. The awaiting startup task owns
the publication lock; a timed-out native file read keeps only a pinned read path.
Fresh usable sources can therefore proceed to routing and managed readiness
without waiting for the abandoned read to finish. A late completion cannot
change the applied generation or revive an unavailable historical route.

Recovery accepts only sources enabled in both the previous applied configuration
and the current validated configuration. Upstream addresses also require the
same exact hostname and port. Removed targets, disabled provider feeds and
changed endpoints cannot restore their old routes. A fresh successful answer,
including an empty answer, takes precedence over history. Current settings and
credentials always control forwarding.

Every recovered source must be less than five minutes old, measured against its
original successful observation on both the wall clock and the boot clock.
Recovery preserves that original timestamp and clock anchor, so repeated
restarts cannot renew the allowance and clock rollback cannot make old data
young again. Startup rechecks age after discovery and firewall installation.
DNS clocks are captured when the native resolver completes, and provider clocks
when that feed completes. Waiting for slower sources, configuration admission or
publication does not renew either source's recovery allowance. The upstream
connector likewise preserves the native answer's age when delivery is delayed
or several callers share a lookup.
Legacy publications without the original boot-clock anchor require one fresh
successful run before they can support recovery; recovery across an OS reboot
is intentionally unavailable.

Retained sources appear as stale in status and routing explanations until fresh
discovery succeeds. Startup still verifies its listener and complete current
firewall generation before readiness. It then seeds the upstream connector's
bounded cache with only the original allowance remaining. This covers saved
IPv4 upstream addresses; an older IPv6-only answer has no persisted socket
address to restore. Fresh and historical answers share the same 256-endpoint
budget, with the selected proxy prioritized before optional backups. Unusable
optional backups continue through the normal partial-upstream admission policy.

### Degradation timing

When health checks find no eligible proxy, `settings.degradation_delay_secs`
starts a grace period. Connections fail closed during that period; after it
expires, new connections use the configured degradation policy even if the next
health round is still far away. Routing decisions and status use the same
monotonic deadline, so wall-clock corrections cannot change the grace period.
Healthy recovery or disabling health checks clears the pending transition.
With `single` and `auto_failover = false`, the effective proxy is the only
normal route. If it becomes unhealthy, the grace period starts even when a
standby is healthy. Afterward, an explicitly configured `try_all` or
`use_last` policy can serve a tunnel through a standby while the effective
proxy stays pinned. Recovery of the effective proxy restores normal routing.
Changing the delay on reload measures the new delay from the original failure
time; already admitted connections retain their captured configuration.

## Running as a systemd Service

For production deployments, run rust_proxy as a systemd service for automatic startup and restart on failure.

Generated and bundled units run `cleanup-stale --recorded-only` in `ExecStopPost`.
This removes recorded redirects after a crash, forced stop, stop timeout, or
partially failed startup even when no restart follows. Recovery shares the
daemon's executable, paths, and permissions, and reports failures to systemd.
The hardened unit can run this recovery hook even if the operator's config or
state directory has disappeared. The private ownership record and lock in
`/run` identify which routes may be removed.
Existing installations need the updated unit: rerun `service install --replace`
with the same config and state paths, or regenerate your custom unit and reload
systemd.

### Installation

Run the installer from the executable you intend systemd to start. This example
uses an existing config in `/etc/rust_proxy` and a state directory in `/var/lib`:

```bash
sudo install -d -m 0750 /var/lib/rust_proxy
sudo rust_proxy --state-dir /var/lib/rust_proxy \
  service install --config /etc/rust_proxy/config.toml
```

Add `--dry-run` to preview the unit and installation steps. Installation verifies
the hardened unit with `systemd-analyze verify`, publishes it at
`/etc/systemd/system/rust_proxy.service`, and runs `systemctl daemon-reload`.
Both installation and removal accept `--json` or `--format toon`; combining
either flag with `--dry-run` returns one structured plan without executing
systemd commands.
Repeating the command accepts an identical unit and preserves any differing
unit for manual review. To update an installed unit after changing the binary,
config path, or state path, add `--replace`:

```bash
sudo rust_proxy --state-dir /var/lib/rust_proxy \
  service install --config /etc/rust_proxy/config.toml --replace
```

Replacement validates the generated unit first, preserves an independent backup
of the previous regular file, and publishes the verified unit atomically. The
command prints the backup path; identical retries do not create extra backups.
Symlinks and other nonregular files are refused even with `--replace`.
Use `--replace --dry-run` to preview this workflow without writing files or
running systemd commands. Installation reloads systemd's unit definitions; use
`sudo systemctl restart rust_proxy` when you are ready to apply a changed unit
to a running daemon. To customize a unit manually, use
`service generate --hardened --output rust_proxy.service`.

Generated units can also run under an existing service account:

```bash
rust_proxy --state-dir /var/lib/rust_proxy service generate \
  --config /etc/rust_proxy/config.toml --user proxy --group proxy \
  --hardened --output rust_proxy.service
```

The generator supplies `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_NET_BIND_SERVICE`,
`CAP_DAC_OVERRIDE` and `CAP_CHOWN` as ambient capabilities, with the same
bounding set and `NoNewPrivileges=yes`. Custom-user units receive this
permission contract even without optional filesystem hardening. The daemon,
`cleanup-stale` and `deactivate` accept non-root callers only when the required
network and persistence capabilities are both effective and ambient, so the
native firewall helpers retain their permissions after execution.

Configuration and state files retain their operator's UID, GID and permissions;
new ordinary files inherit the selected directory's owner. Firewall recovery
records remain root-owned and private, allowing a root process and a custom-user
service to recover each other's crashed routing without trusting foreign-owned
records. Keep the selected config and state directories private and ensure they
exist before starting a hardened unit. Installing the system unit still requires
root.

```bash
# (Optional) Set up proxy credentials
sudo cp rust_proxy.env.example /etc/rust_proxy.env
sudo chmod 600 /etc/rust_proxy.env
sudo nano /etc/rust_proxy.env  # Edit with your credentials

# Enable the installed unit at boot and start it now
sudo systemctl enable --now rust_proxy
```

### Managing the Service

```bash
# Check status
sudo systemctl status rust_proxy

# View logs
sudo journalctl -u rust_proxy -f

# Apply live configuration changes
sudo systemctl reload rust_proxy

# Apply settings reported as pending restart
sudo systemctl restart rust_proxy

# Stop the service
sudo systemctl stop rust_proxy
```

### Removing the installed service

```bash
rust_proxy service uninstall --dry-run
rust_proxy service uninstall --dry-run --json
sudo rust_proxy service uninstall
```

Removal first confirms that systemd loaded the regular unit installed at
`/etc/systemd/system/rust_proxy.service`. It stops that service, verifies that
its main and control processes have exited, and recovers only firewall resources
identified by the private ownership receipt. The daemon's lifetime lock remains
held through the rest of removal, preventing a new daemon from racing cleanup.
The command then disables the service, archives its unchanged unit under a
unique name, and reloads systemd. The archive path is included in the result.

Stop, recovery, and disable failures retain the installed unit for inspection
and retry. A reload failure after archival reports the archive path and can be
retried with the same command. A missing local unit is checked against the
manager's state before removal is reported complete. If a separate vendor unit
becomes visible after reload, its path is reported explicitly.

Configuration, saved state, credentials, and systemd drop-ins are retained.
Uninstall does not need a readable configuration file, and its dry-run preview
does not contact systemd, require root, or create files and directories.

Installation verification, manager inspections, disabling, and reload each
have a 15-second execution limit. Stopping permits up to 340 seconds for the
daemon's drain and systemd stop hooks. A command fails if either output stream
exceeds 64 KiB. Terminating a timed-out `systemctl` client does not cancel a job
it already submitted: inspect `systemctl status rust_proxy.service` before
retrying.

### Configuration Notes

- The installed template runs as root. Generated custom-user units use the explicit capability contract above for iptables/ipset, marked sockets and persistence.
- The installer records the selected config and state paths. The bundled example unit uses `/root/.config/rust_proxy/config.toml` and `/root/.local/state/rust_proxy/state.json`.
- Proxy credentials can be set in `/etc/rust_proxy.env`
- Hardened units allow writes to `/run` for the daemon pidfile, ownership lock, and firewall recovery record. Firewall commands use the shared host lock at `/run/xtables.lock`.
- The hardened service retains `CAP_DAC_OVERRIDE` to access private operator config/state paths and `CAP_CHOWN` to preserve their ownership on replacement. Files are populated and chmodded before ownership transfer; `CAP_FOWNER` is not required.
- `systemctl start` waits for the daemon to bind its listeners, apply routing and publish its initial status. Startup errors fail the start job. Large target inventories or slow DNS can take longer; systemd's configured `TimeoutStartSec` governs this wait and can be adjusted in a unit drop-in.
- Preparing and rechecking startup configuration, loading saved state, and publishing the initial service status each have a ten-second startup budget and respond to SIGINT/SIGTERM. A failed initial publication rolls back startup without sending readiness to systemd. Shutdown withdraws routing for new flows, drains accepted tunnels within the applied budget and awaits final state persistence before releasing ownership. The process can then exit even when a cancelled native read is still blocked.
- The daemon serves committed routes while publishing its first status and while waiting for room in systemd's notification queue. Once the status is durable, it has up to ten seconds to deliver readiness. A stop signal interrupts the wait. If the manager remains unavailable, startup fails and the daemon cleans up its routing.
- A stalled configuration read during reload leaves the applied configuration and existing routing in use. Configuration reads and runtime identity checks run in bounded native workers outside the routing generation gate; a timed-out worker retains its slot until it exits, preventing repeated reloads from accumulating blocked readers. Watcher polling also stays off runtime worker threads so shutdown can reach cleanup while the configuration filesystem is unavailable.
- The installed unit asks systemd to restart a failed daemon after five seconds.

## Architecture

```
CLI
  │
  ▼
Config / State
  │
  ▼
Daemon
  │  ├─ DNS (targets) + Provider IP ranges
  │  ├─ ipset sync
  │  ├─ iptables NAT rules
  │  └─ Transparent proxy (CONNECT → upstream HTTP proxy)
  ▼
Upstream Proxy → Internet
```

### Qualifying Linux kernel routing

On a Linux test host with Python 3.10+, OpenSSL, util-linux, iproute2, iptables,
nftables and ipset, run the same packet-path test used by Linux CI against a
freshly built binary:

```bash
cargo build --locked
sudo tests/e2e/kernel_routing.py ./target/debug/rust_proxy
```

The fixture creates private network, mount and PID namespaces, mounts a
temporary `/run`, and connects the daemon to a second namespace with a veth
pair. Each generation registers a custom domain through the CLI. The fixture
receives the daemon's systemd readiness datagram, checks the sender PID and
immediately verifies the listener and routing state. It checks the original
CONNECT destination, payload, shared-IP hostname and distinct-IP direct control.
During an upstream outage it verifies direct fallback using NAT packet counters
and the origin's observed source address, then checks that recovery restores CONNECT. It kills the first daemon
with SIGKILL, restarts the production binary with a different chain, ipset and
listener port, and verifies the replacement recovers the old resources and
routes traffic. Further crash cases reject malformed or missing configuration
only after recovering the old redirects. The fixture also inserts a foreign
OUTPUT RETURN and duplicates an owned jump, verifies bypass/status reporting
and fatal drift detection, and checks cleanup plus working traffic after a
controlled restart. SIGTERM and failure cleanup must preserve foreign firewall
state and remove the PID file and ownership receipt. Acquisition cases kill the
daemon immediately after the marked chain commits, verify replacement traffic,
and require preservation of foreign or subsequently changed chains. Native
table flags are checked explicitly; legacy acquisition is also exercised when
its tools and kernel support are available, otherwise reported as unavailable.
Exit 0 means the packet
and teardown checks passed. Exit 77 reports missing Linux privileges, tools or
kernel support. The test prints its binary hash, kernel, firewall backend and
observed rules for the test record.

## Troubleshooting

### "This command must be run as root (sudo)."

```bash
sudo rust_proxy daemon
sudo rust_proxy deactivate
```

### Missing firewall tools

Install dependencies (Ubuntu/Debian):

```bash
sudo apt-get update
sudo apt-get install -y iptables ipset nftables
```

### "No active proxy configured"

```bash
rust_proxy proxy add <id> <host:port>
rust_proxy activate --select
```

### "Proxy CONNECT failed"

Check proxy credentials and connectivity:

```bash
rust_proxy proxy list
# verify credentials and reachability
```

### "No usable IPv4 coverage" at startup

Check DNS for configured domains and HTTPS connectivity for enabled provider
feeds. A nonempty domain list needs a usable IPv4 target; successful provider
downloads do not hide unresolved domain targets. For provider-only routing,
at least one enabled feed must supply ranges. To start intentionally idle,
use `targets = []` and disable all provider feeds, then add sources when ready.

```bash
rust_proxy targets add api.openai.com
rust_proxy targets ranges --json
```

## Limitations

### What rust_proxy Doesn't Do (Yet)

- **IPv6 support**: only IPv4 is supported today.
- **Non-Linux platforms**: uses `iptables` + `ipset` and is Linux-only.
- **TLS inspection**: no MITM or certificate injection.

### Direct Degradation Policy and the Self-Redirect Loop

When `degradation_policy = "direct"` fires, the daemon opens a plain TCP
connection to the original destination. That IP is, by definition, in the
`ipset` matched by the daemon's own NAT OUTPUT REDIRECT rule — so without a
self-exemption the connection would be redirected back into the daemon,
re-handled, degraded again, and loop until file descriptors run out.

rust_proxy breaks this loop with **SO_MARK**: direct-connect sockets are
tagged with a firewall mark before `connect(2)`, and an `-m mark ... -j RETURN`
rule ahead of the REDIRECT rule exempts exactly those sockets (never other
processes' traffic). Consequences:

- The daemon needs `CAP_NET_ADMIN` to set SO_MARK. It already needs it for
  iptables/ipset, so this adds no new privilege requirement for normal runs.
- If SO_MARK is unavailable at startup while `direct` + `allow_direct_fallback`
  are configured, the daemon refuses to install live firewall rules rather
  than risk the loop; with any other policy it starts but refuses Direct at
  use time.
- When SO_MARK is verified, an unresolved backup does not prevent startup or
  block a routing refresh while another configured upstream has a known route.
  Failed sources remain visible as stale, including backups without any prior
  successful lookup. All configured upstreams must have known routes when
  SO_MARK is unavailable; startup still rejects an entirely unresolved pool.
  The daemon keeps its verified socket-mark policy for its lifetime, and a
  socket that cannot receive the required mark is never dialed unmarked.
- Without SO_MARK, upstream IPv4 connections are restricted to addresses in
  the successfully applied bypass rules. A fresh DNS answer cannot introduce
  an unprotected connection back into the daemon. Mixed answers can still use
  approved addresses; newly added addresses become usable after a successful
  refresh. Retiring an existing exclusion requires a restart in this mode.
  IPv4-mapped IPv6 addresses follow the same rules; native IPv6 upstreams do
  not traverse the IPv4 NAT rules.
- A `-m owner --uid-owner` exemption was deliberately rejected: the daemon
  runs as root, and exempting uid 0 would silently bypass the proxy for every
  root process on the machine.

## FAQ

### Why "rust_proxy"?
It is a Rust-based proxy selector with minimal system footprint.

### Does this change system proxy settings?
No. It only applies runtime `iptables` rules while the daemon is running.

### Is my traffic decrypted or inspected?
No. The proxy uses CONNECT and does not terminate the application's TLS session.
An HTTPS upstream URL adds a separate TLS session between rust_proxy and the
upstream proxy while preserving the application's encrypted tunnel.

### Can I use environment variables for credentials?
Yes. Use `--username-env` and `--password-env` when adding a proxy. Each credential
field resolves in this order: an explicitly configured environment variable,
the explicit config field, then percent-decoded URL userinfo. A missing requested
environment variable fails validation instead of falling back. Set a complete,
nonempty username/password pair; usernames cannot contain a colon. CLI listings,
diagnostics and debug output redact credentials; the config file still stores
explicit credentials and must be protected appropriately.

Upstream proxy transport supports `http://host:port` and `https://host:port`,
with optional userinfo. Bare host/port inputs use HTTP; omitted ports default to
80 for HTTP and 443 for HTTPS. For example, add an encrypted upstream with:

```bash
rust_proxy proxy add secure-upstream https://proxy.example.com:443 \
  --username-env PROXY_USER --password-env PROXY_PASSWORD
```

An HTTPS upstream uses TLS to authenticate the configured proxy hostname or IP
against native system trust before sending CONNECT or proxy credentials. The
same verified transport is used by forwarding, health checks, `ping`, and
`trace`. TLS negotiation and waiting for native trust stay within the existing
connection or probe deadline. A failed TLS handshake never falls back to
plaintext. If native trust cannot be loaded, TLS requests fail and the next
request after five seconds retries the load. Repairing an empty or unreadable
trust store can therefore restore HTTPS forwarding without a restart. Once a
load succeeds, restart the daemon to adopt later certificate changes. The
connection to the proxy is encrypted, and applications retain their own
end-to-end TLS inside the CONNECT tunnel.

Provider feeds also recover from failed native trust initialization. AWS,
Cloudflare, and Google requests share one HTTP-client constructor, including
when a trust read outlives a request's ten-second budget. After construction
fails, the next feed request at least five seconds later retries it. Repairing
an empty or unreadable CA bundle can therefore restore feed updates without
restarting the daemon; concurrent requests do not spawn extra trust readers.
A successful client keeps its verified trust store until the process restarts.

Each TCP connection attempt has a five-second deadline. Timeouts and socket
errors follow the configured retry/backoff policy, within the same ten-second
overall CONNECT establishment deadline. Retries cannot extend that total budget.

When an upstream hostname resolves to multiple addresses, CONNECT forwarding
and health checks race at most four complete address attempts. A usable fallback
keeps the remaining overall deadline when all addresses fit in that pool; adding
an unusable address does not impose a separate one-second response limit. When
more addresses are queued, older fallback attempts can release slots so silent
backends do not prevent later addresses from being tried. The original selected
address and the oldest surviving attempt in each IP family keep their deadlines
through TLS and proxy negotiation. Fallbacks alternate families from the actual
TCP winner; IPv4-mapped IPv6 addresses use the IPv4 family. Losing sockets close
without receiving application traffic.

Native DNS lookups for routing discovery, proxy connections, health probes,
diagnostics, and provider feeds share a limit of 32 resolver workers. Waiting for
a worker counts against the caller's deadline. If an operating-system lookup
outlives its caller, it keeps its worker slot until it returns; repeated timeouts
cannot accumulate unlimited resolver work. Literal IPv4 and IPv6 endpoints
bypass that queue and remain usable when all resolver workers are occupied.
Discovery and probes together may use at most 28 of the 32 workers, reserving
four for live forwarding even when both kinds of background work stall.
Routing discovery, provider feeds and latency samples share a further
24-worker limit, leaving four workers for health checks. Latency samples have
their own four-worker cap within that background budget. When local DNS
capacity is occupied and no usable upstream answer is cached, a latency sample
defers for one second without changing the endpoint's latency or remote failure
history. These quotas stay held by
the native worker after its caller times out and are released only when it
returns.

Health checks use the same authenticated, bounded CONNECT parser as forwarding.
`407` means the proxy is unusable with the configured credentials. A `GET http://...`
target sends an absolute-form proxy request over the configured HTTP or HTTPS
proxy transport; `GET https://...` establishes an
authenticated CONNECT tunnel, validates TLS against native trust, and sends GET
to the origin without proxy credentials. GET health requires a complete 2xx
response within the probe deadline, including its declared body and chunked
trailers. Truncated, stalled, or conflicting framing fails the check. Health
responses are limited to 1 MiB of body and framing bytes, with an 8 KiB limit
per chunk/trailer line; choose a small health endpoint. Only chunked transfer
encoding is supported. A 204 needs no body, and a 205 must have a correctly
terminated empty body. CONNECT checks remain tunnel-establishment probes.
Each proxy's optional `health_check_url` overrides the global target with a GET.
Health deadlines are the configured timeout capped at ten seconds, covering the
entire probe; established forwarding tunnels do not have this idle timeout.

For an upstream hostname with several usable addresses, a health check can try
another address when a backend rejects, stalls, or truncates the transaction.
An HTTP GET succeeds only after its complete response; an HTTPS GET also requires
successful CONNECT and verified TLS on that address. Attempts share one probe
deadline, with at most four sockets active and losing sockets closed on success
or cancellation. A proxy's 407 response ends the probe for that configured
credential set. A 407 from the HTTPS origin is an origin failure and can still
allow another upstream address to succeed. Repeating a configured health GET
does not replay application traffic in established forwarding tunnels.

Health checks run continuously with at most 32 probes open and no overlapping
probes for the same proxy. Each proxy's next check becomes due one configured
interval after its previous result. The scheduler reserves capacity for the
effective proxy, the preferred proxy, and the highest-priority alternative
without a known failure. When every alternative has failed, that alternative
reservation instead probes the highest-priority remaining backup for recovery;
it stays excluded from health-driven failover until a probe succeeds. Silent
standby proxies therefore cannot consume all the slots needed for repeated
failure detection and recovery. Other proxies receive capacity in order of
when their checks became due, with configured priority breaking ties.

Failover requires a fresh successful replacement after all higher-priority
alternatives have failed. A success expires when its next probe becomes due;
a known failure remains excluded while its retry is pending. Failback requires
a fresh success from the preferred proxy and the configured recovery delay;
any failed probe restarts that delay, even below the exclusion threshold.
Reload and shutdown cancel outstanding probes, and observations from
an obsolete configuration cannot overwrite current health. Health probes and
forwarding share the same native TLS trust loader and its retry interval.

### How do I reset all rules?

```bash
sudo rust_proxy deactivate
```

## About Contributions

> *About Contributions:* Please don't take this the wrong way, but I do not accept outside contributions for any of my projects. I simply don't have the mental bandwidth to review anything, and it's my name on the thing, so I'm responsible for any problems it causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also have to worry about other "stakeholders," which seems unwise for tools I mostly make for myself for free. Feel free to submit issues, and even PRs if you want to illustrate a proposed fix, but know I won't merge them directly. Instead, I'll have Claude or Codex review submissions via `gh` and independently decide whether and how to address them. Bug reports in particular are welcome. Sorry if this offends, but I want to avoid wasted time and hurt feelings. I understand this isn't in sync with the prevailing open-source ethos that seeks community contributions, but it's the only way I can move at this velocity and keep my sanity.

## License

Licensed under the MIT License with OpenAI/Anthropic rider — see [LICENSE](LICENSE).

## Disclaimer

This tool modifies firewall rules. Use with care and ensure you can access your
machine via a local terminal if you are editing rules over SSH.
