#!/usr/bin/env python3
"""Run the production daemon and real IPv4 NAT in disposable Linux namespaces."""

import asyncio
import fcntl
import hashlib
import json
import os
import platform
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
from pathlib import Path


CLIENT = "198.18.0.1"
UPSTREAM = "198.18.0.2"
TARGET = "198.18.0.3"
CONTROL = "198.18.0.4"
FEED = "198.18.0.5"
ORIGIN_PORT = 18080
DRAIN_PORT = 18081
PROXY_PORT = 13128
PID_FILE = Path("/run/rust_proxy.pid")
RECEIPT = Path("/run/rust_proxy.firewall.json")
FIRST = ("RP_QUALIFY", "rp_qualify", 19080)
RESTART = ("RP_RESTART", "rp_restart", 19081)
WORK = Path("/run/rp-qualification")
SCRIPT = str(Path(__file__).resolve())
SERVICE_UID = 65534
OPERATOR_UID = 65533
SERVICE_CAPS = ("net_admin", "net_raw", "net_bind_service", "dac_override", "chown")
SERVICE_CAP_BITS = sum(1 << bit for bit in (12, 13, 10, 1, 0))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*argv, **kwargs):
    return subprocess.run(argv, check=True, text=True, stdout=subprocess.PIPE,
                          timeout=8, **kwargs).stdout


def unavailable(message):
    print(f"UNAVAILABLE: {message}", file=sys.stderr, flush=True)
    return 77


async def peer(ready, log, upstream=UPSTREAM, target=TARGET, control=CONTROL):
    """Serve two identifiable TCP origins and a CONNECT relay in the peer netns."""
    async def origin(reader, writer):
        try:
            address = writer.get_extra_info("peername")[0].encode()
            data = await asyncio.wait_for(reader.readline(), timeout=4)
            writer.write(address + b" " + data)
            await writer.drain()
        finally:
            writer.close()

    async def drain_origin(reader, writer):
        try:
            address = writer.get_extra_info("peername")[0].encode()
            while data := await asyncio.wait_for(reader.readline(), timeout=12):
                writer.write(address + b" " + data)
                await writer.drain()
            # A response after the client's FIN proves that draining preserves
            # half-close semantics, not only bidirectional traffic before EOF.
            writer.write(b"drain complete\n")
            await writer.drain()
        finally:
            writer.close()

    async def relay(reader, writer):
        while data := await asyncio.wait_for(reader.read(16384), timeout=12):
            writer.write(data)
            await writer.drain()
        writer.write_eof()
        await writer.drain()

    async def connect(reader, writer):
        backend = None
        try:
            # TCP latency probes can connect and close without a CONNECT.
            if not (request := await asyncio.wait_for(reader.readline(), timeout=4)):
                return
            if request == b"CONNECT health.test:443 HTTP/1.1\r\n":
                await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=4)
                status = b"503 Unavailable" if (ready.parent / "outage").exists() else b"200 OK"
                writer.write(b"HTTP/1.1 " + status + b"\r\n\r\n")
                await writer.drain()
                return
            with log.open("ab") as stream:
                stream.write(request)
            destinations = {f"CONNECT {ip}:{ORIGIN_PORT} HTTP/1.1\r\n".encode(): (ip, ORIGIN_PORT)
                            for ip in (target, control)}
            destinations[f"CONNECT {target}:{DRAIN_PORT} HTTP/1.1\r\n".encode()] = (target, DRAIN_PORT)
            if request not in destinations:
                writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                await writer.drain()
                return
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=4)
            receiver, backend = await asyncio.open_connection(
                *destinations[request], local_addr=(upstream, 0)
            )
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            if destinations[request][1] == DRAIN_PORT:
                await asyncio.gather(relay(reader, backend), relay(receiver, writer))
                return
            backend.write(await asyncio.wait_for(reader.readline(), timeout=4))
            await backend.drain()
            writer.write(await asyncio.wait_for(receiver.readline(), timeout=4))
            await writer.drain()
        finally:
            if backend:
                backend.close()
            writer.close()

    async def provider_feed(reader, writer):
        try:
            request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=4)
            with (ready.parent / "feed.log").open("ab") as stream:
                stream.write(request)
            headers = request.lower().split(b"\r\n")
            require(request.startswith(b"GET /ips-v4 HTTP/1.1\r\n")
                    and b"host: www.cloudflare.com" in headers
                    and any(header.startswith(b"user-agent: rust_proxy/") for header in headers),
                    f"unexpected production feed request: {request!r}")
            mode = (ready.parent / "feed-mode").read_text().strip()
            require(mode in ("ready", "error", "empty"), f"unknown feed mode {mode}")
            status = b"503 Unavailable" if mode == "error" else b"200 OK"
            body = f"{target}/32\n".encode() if mode == "ready" else b""
            writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()

    feed_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    feed_tls.load_cert_chain(ready.parent / "feed.crt", ready.parent / "feed.key")
    async with await asyncio.start_server(origin, target, ORIGIN_PORT), \
            await asyncio.start_server(origin, control, ORIGIN_PORT), \
            await asyncio.start_server(drain_origin, target, DRAIN_PORT), \
            await asyncio.start_server(connect, upstream, PROXY_PORT), \
            await asyncio.start_server(provider_feed, FEED, 443, ssl=feed_tls):
        ready.touch()
        await asyncio.Event().wait()


def prepare_provider_feed_fixture():
    """Trust a private CA while exercising the unchanged production HTTPS URL."""
    ca_key, ca_cert = WORK / "feed-ca.key", WORK / "feed-ca.crt"
    key, request, cert = WORK / "feed.key", WORK / "feed.csr", WORK / "feed.crt"
    extensions = WORK / "feed.ext"
    extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                          "keyUsage=critical,digitalSignature,keyEncipherment\n"
                          "extendedKeyUsage=serverAuth\n"
                          "subjectAltName=DNS:www.cloudflare.com\n")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-keyout", str(ca_key), "-out", str(ca_cert),
        "-subj", "/CN=rust_proxy isolated feed CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", stderr=subprocess.STDOUT)
    run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
        "-out", str(request), "-subj", "/CN=www.cloudflare.com", stderr=subprocess.STDOUT)
    run("openssl", "x509", "-req", "-in", str(request), "-CA", str(ca_cert),
        "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cert), "-days", "2",
        "-extfile", str(extensions), stderr=subprocess.STDOUT)
    (WORK / "feed-mode").write_text("ready")
    (WORK / "feed.log").touch()
    (WORK / "empty-cert-dir").mkdir()


def exchange(address, source, label):
    frame = b"\x00\xff" + os.urandom(48).hex().encode() + b"\n"
    with socket.create_connection((address, ORIGIN_PORT), timeout=4) as sock:
        sock.sendall(frame)
        with sock.makefile("rb") as response:
            require(response.readline(256) == source.encode() + b" " + frame,
                    f"{label}: wrong source address or changed payload")
    print(f"PASS {label}: origin saw {source}, {len(frame)} payload bytes", flush=True)


def wait_for(process, description, predicate):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        require(process.poll() is None, f"{description}: child exited {process.returncode}")
        if predicate():
            return
        time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for {description}")


def firewall():
    return run("iptables", "-t", "nat", "-S"), run("ipset", "save")


def service_credentials(caps=SERVICE_CAPS, ambient=True, uid=SERVICE_UID):
    selected = ",".join(["-all", *(f"+{cap}" for cap in caps)])
    return ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
            f"--bounding-set={selected}", f"--inh-caps={selected}",
            f"--ambient-caps={selected if ambient else '-all'}", "--no-new-privs", "--"]


def generated_post_stop(binary, env, scenario, uid=0):
    """Execute the generated hook and identity, without pretending this is systemd."""
    unit_path = WORK / f"{scenario}.service"
    run(binary, "service", "generate", "--output", str(unit_path), "--user", str(uid),
        "--group", str(uid), "--hardened", env=env)
    directives = {}
    for line in unit_path.read_text().splitlines():
        if line and not line.startswith(("#", "[")):
            name, value = line.split("=", 1)
            directives.setdefault(name, []).append(value)
    require(directives.get("User") == [str(uid)] and directives.get("Group") == [str(uid)],
            "generated recovery hook changed the requested service identity")
    for directive in ("ExecStartPre", "ExecStopPost"):
        require(len(directives.get(directive, [])) == 1,
                f"generated service must contain one {directive} command")
    require(directives["ExecStopPost"][0]
            == directives["ExecStartPre"][0] + " --recorded-only",
            "post-stop must reuse pre-start's executable and restrict cleanup to receipts")
    command = shlex.split(directives["ExecStopPost"][0])
    # These fixture paths use the generator's quoted literal tokens, not shell
    # evaluation. ':' disables environment expansion; '%%' represents one '%'.
    require(command == [":" + binary.replace("%", "%%"), "cleanup-stale", "--recorded-only"],
            f"post-stop command changed executable, arguments or failure handling: {command}")
    command[0] = command[0][1:].replace("%%", "%")
    post_env = {name: value for name, value in env.items()
                if name not in ("RUST_PROXY_CONFIG", "RUST_PROXY_STATE_DIR", "XTABLES_LOCKFILE")}
    for assignment in directives.get("Environment", []):
        values = shlex.split(assignment)
        require(len(values) == 1, "fixture expects one literal environment assignment")
        name, value = values[0].split("=", 1)
        post_env[name] = value.replace("%%", "%")
    for name in ("RUST_PROXY_CONFIG", "RUST_PROXY_STATE_DIR"):
        require(post_env.get(name) == env[name], f"post-stop lost the operator's {name}")
    write_paths = [path for assignment in directives.get("ReadWritePaths", [])
                   for path in shlex.split(assignment)]
    require(set(write_paths) == {"/run", "-" + str(Path(env["RUST_PROXY_CONFIG"]).parent),
                                 "-" + env["RUST_PROXY_STATE_DIR"]},
            f"manager namespace depends on optional operator directories: {write_paths}")
    caps = " ".join("CAP_" + cap.upper() for cap in SERVICE_CAPS)
    require(directives.get("AmbientCapabilities") == [caps]
            and directives.get("CapabilityBoundingSet") == [caps]
            and directives.get("NoNewPrivileges") == ["yes"],
            "generated recovery permissions differ from the capability fixture")
    return command, post_env


def qualify_service_post_stop(binary, env, log, baseline, scenario, config_failure,
                              command_prefix=(), expected_uid=0):
    """A forced stop must restore direct traffic without starting another daemon."""
    config = Path(env["RUST_PROXY_CONFIG"])
    write_config(config, FIRST)
    post_stop = generated_post_stop(binary, env, scenario, expected_uid)
    qualify_daemon(binary, env, log, FIRST, baseline, signal.SIGKILL, scenario=scenario,
                   command_prefix=command_prefix, expected_uid=expected_uid, post_stop=post_stop)
    try:
        with socket.create_connection(("selected.test", ORIGIN_PORT), timeout=2):
            raise RuntimeError("SIGKILL control still reached the target through dead REDIRECT")
    except OSError:
        pass
    print("PASS forced-stop control: retained REDIRECT blocks new target connections", flush=True)

    # The receipt owns the old generation even if configuration disappeared or
    # became invalid after startup. Preserve the input for later fixture stages.
    saved_config = config.read_bytes()
    saved_directory = None
    if config_failure == "missing-directories":
        state_dir = Path(env["RUST_PROXY_STATE_DIR"])
        require(state_dir.parent == config.parent and config.parent != WORK,
                "missing-directory case requires the fixture's private operator subtree")
        saved_directory = config.parent.with_name(f"{scenario}.saved-directory")
        config.parent.rename(saved_directory)
        require(not config.parent.exists() and not state_dir.exists(),
                "selected operator directories remain visible after rotation")
    else:
        require(config_failure == "invalid", "unknown post-stop config failure")
        config.write_text("[invalid configuration\n")
    command, post_env = post_stop
    previous_requests = log.read_bytes()
    try:
        if expected_uid == 0:
            # Share the stale owner's /run and PID namespace, but give recovery
            # a real network namespace with none of its chains or ipsets.
            before = firewall(), RECEIPT.read_bytes(), PID_FILE.read_bytes()
            foreign = subprocess.run(["unshare", "--net", "--", *command], env=post_env,
                                     text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     timeout=15)
            require(foreign.returncode != 0 and "owning network namespace" in foreign.stdout,
                    f"post-stop in another network namespace did not refuse: {foreign.stdout}")
            require(before == (firewall(), RECEIPT.read_bytes(), PID_FILE.read_bytes()),
                    "wrong-namespace post-stop changed routing or released recovery evidence")
        result = json.loads(run(*command_prefix, *command, env=post_env))
        require(result["cleared"] and result["ownership_source"] == "receipt",
                f"post-stop did not recover the dead owner's receipt: {result}")
        require(firewall() == baseline and not RECEIPT.exists() and not PID_FILE.exists(),
                "post-stop changed foreign resources or left owned NAT/PID/receipt state")
        exchange("selected.test", CLIENT, f"direct after {scenario} with {config_failure} config")
        require(log.read_bytes() == previous_requests,
                "post-stop direct control unexpectedly established a proxy tunnel")
        repeated = json.loads(run(*command_prefix, *command, env=post_env))
        require(not repeated["cleared"] and firewall() == baseline
                and not RECEIPT.exists() and not PID_FILE.exists(),
                "repeated post-stop without a receipt changed routing or failed idempotence")
        print(f"PASS {scenario}: generated post-stop restored routing without restart; "
              "missing receipt needs no valid config", flush=True)
    finally:
        if saved_directory is not None:
            require(not config.parent.exists(), "post-stop recreated operator directories")
            saved_directory.rename(config.parent)
        else:
            config.write_bytes(saved_config)
            if expected_uid != 0:
                os.chown(config, OPERATOR_UID, OPERATOR_UID)
                config.chmod(0o600)


def operator_files(env, require_state=True):
    paths = [Path(env["RUST_PROXY_CONFIG"]), Path(env["RUST_PROXY_STATE_DIR"]) / "runtime.json"]
    state = Path(env["RUST_PROXY_STATE_DIR"]) / "state.json"
    if require_state or state.exists():
        paths.append(state)
    for path in paths:
        metadata = path.stat()
        require((metadata.st_uid, metadata.st_gid, metadata.st_mode & 0o777)
                == (OPERATOR_UID, OPERATOR_UID, 0o600),
                f"capability service changed operator file ownership/mode: {path}")


def qualify_capability_service(binary, original_env, log, baseline):
    """Use actual Linux credentials, native firewall helpers and private operator files."""
    operator = Path("/run/rp-operator")
    state = operator / "state"
    operator.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    config = operator / "config.toml"
    write_config(config, FIRST)
    existing_state = state / "state.json"
    existing_state.write_text('{"proxies": {}}')
    for path in (operator, state, config, existing_state):
        os.chown(path, OPERATOR_UID, OPERATOR_UID)
        path.chmod(0o700 if path.is_dir() else 0o600)
    env = dict(original_env, RUST_PROXY_CONFIG=str(config), RUST_PROXY_STATE_DIR=str(state))
    credentials = service_credentials()

    # Each incomplete contract must fail before claiming ownership or touching
    # the real firewall. File capabilities alone cannot retain helper privileges.
    cases = [("ordinary account", (), True), ("no ambient capabilities", SERVICE_CAPS, False)]
    cases += [(f"missing {cap}", tuple(c for c in SERVICE_CAPS if c != cap), True)
              for cap in ("net_admin", "net_raw", "dac_override", "chown")]
    original_files = (config.read_bytes(), existing_state.read_bytes())
    for description, caps, ambient in cases:
        rejected = subprocess.run([*service_credentials(caps, ambient), binary, "daemon"],
                                  env=env, text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=10)
        require(rejected.returncode > 0 and "CAP_" in rejected.stdout,
                f"{description} did not fail at the privilege gate: {rejected.stdout}")
        require(firewall() == baseline and not PID_FILE.exists() and not RECEIPT.exists(),
                f"{description} changed firewall ownership before rejection")
        require((config.read_bytes(), existing_state.read_bytes()) == original_files,
                f"{description} changed operator files before rejection")
    print("PASS incomplete non-root capability contracts rejected before ownership or routing",
          flush=True)

    # A root-owned crash record must be usable by a different service UID.
    qualify_daemon(binary, env, log, FIRST, baseline, signal.SIGKILL,
                   scenario="capability-root-predecessor")
    (state / "runtime.json").rename(state / "root-runtime.saved.json")
    write_config(config, RESTART)
    qualify_daemon(binary, env, log, RESTART, baseline, signal.SIGKILL,
                   scenario="capability-service-replacement", command_prefix=credentials,
                   expected_uid=SERVICE_UID, verify_operator=True)
    # Root startup must in turn accept the service's root-owned receipt.
    write_config(config, RESTART)
    qualify_daemon(binary, env, log, RESTART, baseline, signal.SIGTERM,
                   scenario="capability-root-replacement")
    require(firewall() == baseline and not RECEIPT.exists() and not PID_FILE.exists(),
            "root replacement did not recover and clean the custom-user generation")
    operator_files(env)

    # Exercise both manual capability-bearing recovery commands against real
    # crash evidence, including the operator-owned config update by deactivate.
    write_config(config, FIRST)
    qualify_daemon(binary, env, log, FIRST, baseline, signal.SIGKILL,
                   scenario="capability-manual-recovery", command_prefix=credentials,
                   expected_uid=SERVICE_UID, verify_operator=True)
    run(*credentials, binary, "deactivate", env=env)
    require(firewall() == baseline and RECEIPT.exists(),
            "capability deactivate did not clear its own routing and retain crash evidence")
    run(*credentials, binary, "cleanup-stale", env=env)
    require(firewall() == baseline and not RECEIPT.exists() and not PID_FILE.exists(),
            "capability cleanup-stale left ownership evidence or changed foreign routing")
    operator_files(env)

    # A clean custom-user shutdown must also flush a newly created statistics
    # file to the operator's owner, then release all privileged resources.
    existing_state.rename(state / "pre-graceful-state.saved.json")
    write_config(config, FIRST)
    qualify_daemon(binary, env, log, FIRST, baseline, signal.SIGTERM,
                   scenario="capability-graceful", command_prefix=credentials,
                   expected_uid=SERVICE_UID, verify_operator=True)
    operator_files(env)
    require(firewall() == baseline and not RECEIPT.exists() and not PID_FILE.exists(),
            "custom-user graceful shutdown left owned resources")
    qualify_service_post_stop(binary, env, log, baseline, "post-stop-capability", "missing-directories",
                              command_prefix=credentials, expected_uid=SERVICE_UID)
    operator_files(env)
    installation = subprocess.run([*credentials, binary, "service", "install"], env=env,
                                  text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=10)
    require(installation.returncode > 0 and "installation requires root" in installation.stdout,
            f"service installation lost its root-only gate: {installation.stdout}")
    print("PASS custom-user routing, cross-UID recovery, operator ownership and manual cleanup",
          flush=True)


def write_config(config, resources, refresh_secs=3600):
    chain, ipset, listen_port = resources
    health = resources == RESTART
    config.write_text(f'''active_proxy = "peer"
targets = []
[[proxies]]
id = "peer"
url = "http://{UPSTREAM}:{PROXY_PORT}"
[settings]
listen_port = {listen_port}
dns_refresh_secs = {refresh_secs}
ping_interval_secs = 3600
ping_timeout_ms = 1000
chain_name = "{chain}"
ipset_name = "{ipset}"
include_aws_ip_ranges = false
include_cloudflare_ip_ranges = false
include_google_ip_ranges = false
health_check_enabled = {str(health).lower()}
health_check_target = "CONNECT health.test:443"
health_check_interval_secs = 1
health_check_timeout_ms = 1000
consecutive_failures_threshold = 1
degradation_policy = "{'direct' if health else 'fail_closed'}"
allow_direct_fallback = {str(health).lower()}
degradation_delay_secs = 0
metrics_enabled = false
''')


def qualify_graceful_drain(binary, env, config, log, baseline):
    """Withdraw real NAT before draining, preserving existing conntrack flows."""
    for stop in (signal.SIGTERM, signal.SIGINT):
        work = WORK / f"graceful-drain-{stop.name}"
        work.mkdir()
        write_config(config, FIRST)
        with config.open("a") as stream:
            stream.write("shutdown_drain_timeout_secs = 8\n")
        run(binary, "targets", "add", "selected.test", env=env)
        notify = str(work / "notify")
        local_env = dict(env, RUST_PROXY_STATE_DIR=str(work / "state"), NOTIFY_SOCKET=notify)
        before_requests = log.read_text().splitlines()
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as manager, \
                (work / "daemon.log").open("w+") as daemon_log:
            manager.bind(notify)
            manager.settimeout(15)
            process = subprocess.Popen([binary, "daemon"], env=local_env,
                                       stdout=daemon_log, stderr=subprocess.STDOUT)
            try:
                require(manager.recv(256) == b"READY=1", "drain fixture missed service readiness")
                receipt = RECEIPT.read_bytes()
                pid = PID_FILE.read_bytes()
                require(int(pid) == process.pid, "drain fixture published another daemon's PID")
                sent, received = 0, 0
                with socket.create_connection(("selected.test", DRAIN_PORT), timeout=4) as client, \
                        client.makefile("rb") as response:
                    def transfer(label):
                        nonlocal sent, received
                        frame = b"\x00\xff" + os.urandom(48).hex().encode() + b"\n"
                        client.sendall(frame)
                        expected = UPSTREAM.encode() + b" " + frame
                        require(response.readline(256) == expected,
                                f"{label}: established conntrack flow lost its upstream or payload")
                        sent += len(frame)
                        received += len(expected)

                    transfer("before stop")
                    stopped_at = time.monotonic()
                    process.send_signal(stop)
                    wait_for(process, "new-flow routing withdrawal before tunnel drain",
                             lambda: firewall() == baseline)
                    require(RECEIPT.read_bytes() == receipt and PID_FILE.read_bytes() == pid,
                            "routing withdrawal prematurely finalized ownership")
                    for command in ([binary, "daemon"],
                                    [binary, "cleanup-stale", "--recorded-only"]):
                        refused = subprocess.run(command, env=local_env, text=True,
                                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                                 timeout=4)
                        require(refused.returncode > 0,
                                f"competing owner entered during live drain: {refused.stdout}")
                        require(RECEIPT.read_bytes() == receipt and PID_FILE.read_bytes() == pid
                                and firewall() == baseline,
                                "competing owner changed draining daemon's recovery evidence")
                    exchange("selected.test", CLIENT, "new traffic stays direct during drain")
                    # Pass both old hard-coded deadlines without relying on a
                    # delayed stop signal or a replacement upstream connection.
                    remaining = stopped_at + 3.25 - time.monotonic()
                    if remaining > 0:
                        time.sleep(remaining)
                    require(process.poll() is None, "daemon exited at the old drain deadline")
                    transfer("after old drain deadline")
                    client.shutdown(socket.SHUT_WR)
                    tail = b"drain complete\n"
                    require(response.readline(256) == tail,
                            "server's response after client half-close was truncated")
                    received += len(tail)
                    require(response.read(1) == b"", "completed tunnel did not deliver EOF")
                require(process.wait(timeout=4) == 0, "completed drain did not exit normally")
                counters = json.loads((work / "state" / "state.json").read_text())["proxies"]["peer"]
                require((counters["bytes_sent"], counters["bytes_received"]) == (sent, received),
                        f"final drain accounting lost or duplicated bytes: {counters}")
                require(log.read_text().splitlines()
                        == before_requests + [f"CONNECT {TARGET}:{DRAIN_PORT} HTTP/1.1"],
                        "drain replayed traffic or proxied a new direct connection")
                require(firewall() == baseline and not PID_FILE.exists() and not RECEIPT.exists(),
                        "completed drain retained owned resources or changed foreign routing")
                print(f"PASS {stop.name} withdraws new-flow routing, preserves live tunnels "
                      "and ownership, and flushes exact final bytes", flush=True)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=3)
                if sys.exc_info()[0]:
                    daemon_log.seek(0)
                    print(daemon_log.read(), file=sys.stderr)


def qualify_source_only_startup(binary, env, config, log, baseline):
    """Cold provider-only and idle starts use the real resolver, HTTPS and NAT."""
    chain, ipset, _ = FIRST
    write_config(config, FIRST)
    expected_connect = f"CONNECT {TARGET}:{ORIGIN_PORT} HTTP/1.1"
    for scenario in ("idle", "provider", "idle-restart"):
        if scenario == "provider":
            run(binary, "targets", "ranges", "--enable", "cloudflare", env=env)
        before_requests = log.read_text().splitlines()
        with (WORK / f"source-{scenario}.log").open("w+") as daemon_log:
            with subprocess.Popen([binary, "daemon"], env=env, stdout=daemon_log,
                                  stderr=subprocess.STDOUT) as daemon:
                observed = {}

                def ready():
                    status = json.loads(run(binary, "status", "--json", env=env))
                    return (status["daemon_running"] and status["rules_active"]
                            and status["daemon"]["snapshot"]["identity"]["pid"] == daemon.pid)

                def applied(names, after=0, stale=False):
                    report = json.loads(run(binary, "targets", "routes", "--json", env=env))
                    if not report["inventory_available"] or report["routing_generation"] <= after:
                        return False
                    sources = {source["source"]: source for source in report["sources"]
                               if source["kind"] in ("dns", "provider")}
                    if sources.keys() != names or any(source["stale"] != stale
                                                     for source in sources.values()):
                        return False
                    observed.update(report=report, sources=sources)
                    return True

                try:
                    wait_for(daemon, f"{scenario} daemon readiness", ready)
                    initial_sources = {"provider:cloudflare"} if scenario == "provider" else set()
                    wait_for(daemon, f"{scenario} initial source inventory",
                             lambda: applied(initial_sources))
                    require(run("iptables", "-t", "nat", "-S").splitlines()
                            .count(f"-A OUTPUT -j {chain}") == 1,
                            f"{scenario} did not install exactly one owned OUTPUT jump")
                    if scenario == "provider":
                        provider = observed["sources"]["provider:cloudflare"]
                        require(provider["entries"] == [f"{TARGET}/32"]
                                and provider["last_success_at"] is not None,
                                f"provider-only startup published incorrect coverage: {provider}")
                        require("GET /ips-v4 HTTP/1.1" in (WORK / "feed.log").read_text(),
                                "provider-only startup did not fetch the production HTTPS feed")
                        run("ipset", "test", ipset, TARGET)
                        exchange("selected.test", UPSTREAM, "provider-only startup tunnels its range")
                        exchange("unlisted.test", CLIENT, "provider-only startup leaves other IPs direct")
                        before_generation = observed["report"]["routing_generation"]
                        (WORK / "feed-mode").write_text("error")
                        daemon.send_signal(signal.SIGHUP)
                        wait_for(daemon, "provider-only feed failure retains coverage",
                                 lambda: applied(initial_sources, before_generation, stale=True))
                        retained = observed["sources"]["provider:cloudflare"]
                        require(retained["entries"] == provider["entries"]
                                and retained["last_success_at"] == provider["last_success_at"],
                                "failed feed replaced the last usable provider-only generation")
                        exchange("selected.test", UPSTREAM, "provider-only routing survives feed outage")
                        before_generation = observed["report"]["routing_generation"]
                        run(binary, "targets", "ranges", "--disable", "cloudflare", env=env)
                        wait_for(daemon, "withdrawal of the last provider range",
                                 lambda: applied(set(), before_generation))
                        (WORK / "feed-mode").write_text("ready")
                        expected_requests = before_requests + [expected_connect, expected_connect]
                    elif scenario == "idle":
                        exchange("selected.test", CLIENT, "zero-source startup leaves traffic direct")
                        before_generation = observed["report"]["routing_generation"]
                        run(binary, "targets", "add", "selected.test", env=env)
                        wait_for(daemon, "first domain added to an idle daemon",
                                 lambda: applied({"dns:selected.test"}, before_generation))
                        run("ipset", "test", ipset, TARGET)
                        exchange("selected.test", UPSTREAM, "idle daemon starts routing after target add")
                        before_generation = observed["report"]["routing_generation"]
                        run(binary, "targets", "remove", "selected.test", env=env)
                        wait_for(daemon, "last domain removed from the running daemon",
                                 lambda: applied(set(), before_generation))
                        expected_requests = before_requests + [expected_connect]
                    else:
                        # This is the exact configuration left by the preceding
                        # live removal, with no rewrite or extra target added.
                        expected_requests = before_requests
                    require(not any(line.startswith(f"add {ipset} ")
                                    for line in run("ipset", "save", ipset).splitlines()),
                            f"{scenario} kept a withdrawn route in the kernel")
                    exchange("selected.test", CLIENT, f"{scenario} empty routing stays direct")
                    require(log.read_text().splitlines() == expected_requests,
                            f"{scenario} established unexpected upstream tunnels")
                    daemon.send_signal(signal.SIGTERM)
                    require(daemon.wait(timeout=15) == 0, f"{scenario} shutdown failed")
                finally:
                    if daemon.poll() is None:
                        daemon.kill()
                        daemon.wait(timeout=3)
                    if sys.exc_info()[0]:
                        daemon_log.seek(0)
                        print(daemon_log.read(), file=sys.stderr)
        require(firewall() == baseline, f"{scenario} startup/teardown changed foreign routing")
        require(not PID_FILE.exists() and not RECEIPT.exists(),
                f"{scenario} teardown retained ownership evidence")
        print(f"PASS {scenario} startup and source transitions through production routing", flush=True)

    for failure in ("error", "empty", "unresolved-domain"):
        write_config(config, FIRST)
        run(binary, "targets", "ranges", "--enable", "cloudflare", env=env)
        (WORK / "feed-mode").write_text("ready" if failure == "unresolved-domain" else failure)
        if failure == "unresolved-domain":
            run(binary, "targets", "add", "unresolved.test", env=env)
        refused = subprocess.run([binary, "daemon"], env=env, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
        expected = ("No configured target has usable IPv4 coverage" if failure == "unresolved-domain"
                    else "No enabled provider feed has usable IPv4 coverage")
        require(refused.returncode > 0 and expected in refused.stdout,
                f"{failure} startup was not refused with its coverage failure:\n{refused.stdout}")
        require(firewall() == baseline and not PID_FILE.exists() and not RECEIPT.exists(),
                f"{failure} startup left routing or ownership evidence behind")
        print(f"PASS {failure} startup refuses unusable source coverage and rolls back", flush=True)
    (WORK / "feed-mode").write_text("ready")


def acquisition_wrapper():
    """Forward real firewall writes, injecting only at their command boundary."""
    fixture = Path(os.environ["RP_KERNEL_ACQUISITION_FIXTURE"])
    settings = json.loads((fixture / "settings.json").read_text())
    program = Path(sys.argv[0]).name
    executable = settings["executables"][program]
    args = sys.argv[1:]
    if args == ["--version"] or (program == "nft" and args != ["-j", "-f", "-"]):
        os.execv(executable, [executable, *args])
    payload = sys.stdin.buffer.read()
    chain = settings["chain"]
    marker = f"rust_proxy:acquiring:v1:{settings['ipset']}"
    if program == "nft":
        try:
            commands = json.loads(payload)["nftables"]
            creates_chain = any(command.get("create", {}).get("chain")
                                == {"family": "ip", "table": "nat", "name": chain}
                                for command in commands)
            rules = [command.get("add", {}).get("rule", {}) for command in commands]
            acquiring = creates_chain and any(
                (rule.get("family"), rule.get("table"), rule.get("chain"), rule.get("comment"))
                == ("ip", "nat", chain, marker) for rule in rules
            )
        except (ValueError, TypeError, KeyError, AttributeError):
            # Unrecognized/malformed input still reaches the real command;
            # the fixture must never manufacture its validation result.
            acquiring = False
    else:
        acquiring = marker.encode() in payload and f"-N {chain}\n".encode() in payload
    phase = settings["mode"]
    final_marker = f"rust_proxy:v1:{settings['ipset']}".encode()
    publication = (program == "iptables-restore" and final_marker in payload
                   and ((phase == "promotion" and b"REDIRECT" not in payload)
                        or (phase in ("startup", "reload") and b"REDIRECT" in payload)))
    if publication and (fixture / "armed").exists() and not (fixture / "event.json").exists():
        parent = os.getppid()
        require(json.loads(RECEIPT.read_text())["identity"]["pid"] == parent,
                "publication wrapper is not a child of the recorded daemon")
        # Insert after the daemon's final inspection, immediately before the real
        # transaction. Neither --noflush nor a successful restore exit proves
        # that a declared/flushed chain preserved this independent policy.
        foreign = ["-m", "comment", "--comment", "rp-publication-foreign", "-j", "RETURN"]
        run(settings["executables"]["iptables"], "-t", "nat", "-A", chain, *foreign)
        rules = run(settings["executables"]["iptables"], "-t", "nat", "-S", chain)
        foreign_rule = next(line for line in rules.splitlines()
                            if "rp-publication-foreign" in line)
        event = {"parent_pid": parent, "phase": phase, "foreign_rule": foreign_rule,
                 "sets": run("ipset", "save")}
        result = subprocess.run([executable, *args], input=payload, timeout=8)
        event["returncode"] = result.returncode
        pending_event = fixture / "event.pending.json"
        pending_event.write_text(json.dumps(event))
        pending_event.rename(fixture / "event.json")
        return result.returncode
    if not acquiring or phase not in ("race", "crash"):
        return subprocess.run([executable, *args], input=payload, timeout=8).returncode

    parent = os.getppid()
    require(json.loads(RECEIPT.read_text())["identity"]["pid"] == parent,
            "acquisition wrapper is not a child of the recorded daemon")
    event = {"parent_pid": parent, "wrapper_pid": os.getpid(), "program": program}
    if settings["mode"] == "race":
        # This is a separate real command after the daemon's absence probes.
        # The acquisition must reject this chain without appending its marker.
        run(settings["executables"]["iptables"], "-t", "nat", "-N", chain)
        run(settings["executables"]["iptables"], "-t", "nat", "-A", chain,
            "-m", "comment", "--comment", "rp-acquisition-foreign", "-j", "RETURN")
        event["foreign_firewall"] = firewall()
    result = subprocess.run([executable, *args], input=payload, timeout=8)
    event["returncode"] = result.returncode
    if settings["mode"] == "crash" and result.returncode == 0:
        # Freeze the entire daemon before returning success to its command
        # runner. No later set creation/checkpoint can run while the harness
        # inspects the actual kernel, even on a delayed CI worker.
        os.kill(parent, signal.SIGSTOP)
    pending_event = fixture / "event.pending.json"
    pending_event.write_text(json.dumps(event))
    pending_event.rename(fixture / "event.json")
    return result.returncode


def acquisition_environment(env, scenario, mode, resources):
    fixture = WORK / scenario
    fixture.mkdir(mode=0o700)
    commands = fixture / "bin"
    commands.mkdir(mode=0o700)
    executables = {name: shutil.which(name) for name in ("iptables", "iptables-restore", "nft")}
    for name in ("iptables-restore", "nft"):
        if executables[name]:
            (commands / name).symlink_to(SCRIPT)
    (fixture / "settings.json").write_text(json.dumps({
        "executables": executables, "chain": resources[0], "ipset": resources[1], "mode": mode,
    }))
    return dict(env, PATH=str(commands) + os.pathsep + env.get("PATH", ""),
                RP_KERNEL_ACQUISITION_FIXTURE=str(fixture)), fixture


def rejected_command(binary, env, command, description):
    result = subprocess.run([binary, command], env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
    require(result.returncode > 0, f"{description} unexpectedly succeeded: {result.stdout}")
    return result


def qualify_foreign_acquisition(binary, env, config, baseline, mode):
    chain, _, _ = FIRST
    write_config(config, FIRST)
    run(binary, "targets", "add", "selected.test", env=env)
    command_env = env
    fixture = None
    if mode == "race":
        command_env, fixture = acquisition_environment(env, "acquisition-race", mode, FIRST)
    else:
        run("iptables", "-t", "nat", "-N", chain)
        if mode == "nonempty":
            run("iptables", "-t", "nat", "-A", chain, "-m", "comment",
                "--comment", "rp-acquisition-foreign", "-j", "RETURN")
    expected = firewall()
    startup = rejected_command(binary, command_env, "daemon", f"{mode} foreign-chain startup")
    if fixture is not None:
        require((fixture / "event.json").exists(),
                f"startup failed before the foreign-chain race: {startup.stdout}")
        event = json.loads((fixture / "event.json").read_text())
        require(event["returncode"] > 0, "exclusive acquisition accepted a raced foreign chain")
        expected = tuple(event["foreign_firewall"])
        receipt = json.loads(RECEIPT.read_text())
        require(receipt["acquisition"] == "reserved"
                and receipt["identity"]["pid"] == event["parent_pid"],
                "failed raced acquisition lost its reserved ownership evidence")
    else:
        require("unowned chain" in startup.stdout,
                f"startup did not reject the preexisting foreign chain: {startup.stdout}")
        require(not RECEIPT.exists(), "preexisting foreign chain acquired an ownership receipt")
    receipt_bytes = RECEIPT.read_bytes() if RECEIPT.exists() else None
    require(firewall() == expected, f"{mode} acquisition changed foreign firewall state")
    if receipt_bytes is not None:
        command, post_env = generated_post_stop(binary, env, f"foreign-post-stop-{mode}")
        rejected = subprocess.run(command, env=post_env, text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=15)
        require(rejected.returncode > 0 and firewall() == expected
                and RECEIPT.read_bytes() == receipt_bytes,
                f"generated post-stop accepted or changed a foreign chain: {rejected.stdout}")
        print("PASS generated post-stop preserves foreign acquisition and reports failure",
              flush=True)
    rejected_command(binary, env, "cleanup-stale", f"{mode} foreign-chain cleanup")
    require(firewall() == expected
            and (RECEIPT.read_bytes() if RECEIPT.exists() else None) == receipt_bytes,
            f"{mode} cleanup changed the foreign chain or discarded ownership evidence")

    # Remove only this fixture's known foreign rule/chain, after proving the
    # daemon and cleanup command both preserve them. Normal cleanup then owns
    # removal of any receipt and PID evidence left by the failed acquisition.
    if mode != "empty":
        run("iptables", "-t", "nat", "-D", chain, "-m", "comment",
            "--comment", "rp-acquisition-foreign", "-j", "RETURN")
    run("iptables", "-t", "nat", "-X", chain)
    run(binary, "cleanup-stale", env=env)
    require(firewall() == baseline and not RECEIPT.exists() and not PID_FILE.exists(),
            f"{mode} fixture did not return to the original foreign baseline")
    print(f"PASS {mode} foreign chain preserved through acquisition and cleanup refusal", flush=True)


def qualify_legacy_inspection_wait(binary, env, daemon):
    # This is the private /run mounted by isolated(). Hold the actual legacy
    # lock until the status helper has opened it, then let that same command
    # finish. A failed inspection must never be accepted as a successful one.
    with Path(env["XTABLES_LOCKFILE"]).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with subprocess.Popen([binary, "status", "--json"], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as status:
            def inspecting():
                for children in Path(f"/proc/{status.pid}/task").glob("*/children"):
                    try:
                        for pid in children.read_text().split():
                            for fd in Path(f"/proc/{pid}/fd").iterdir():
                                if os.path.samestat(fd.stat(), os.fstat(lock.fileno())):
                                    return True
                    except (FileNotFoundError, ProcessLookupError):
                        continue
                return False

            try:
                wait_for(status, "status inspection waiting for xtables", inspecting)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
            output, errors = status.communicate(timeout=8)
            require(status.returncode == 0, f"legacy status failed: {errors}")
            observed = json.loads(output)
            require(observed["rules_active"] is True
                    and observed["daemon"]["snapshot"]["identity"]["pid"] == daemon.pid,
                    "legacy inspection lost the live generation during lock contention")
    print("PASS legacy inspection waits for the xtables lock", flush=True)


def qualify_publication_race(binary, env, config, baseline, phase, scenario_prefix=""):
    scenario = f"{scenario_prefix}publication-{phase}"
    chain, ipset, _ = FIRST
    write_config(config, FIRST)
    run(binary, "targets", "add", "selected.test", env=env)
    command_env, fixture = acquisition_environment(env, scenario, phase, FIRST)
    if phase != "reload":
        (fixture / "armed").touch()
    with (WORK / f"{scenario}.log").open("w+") as daemon_log:
        with subprocess.Popen([binary, "daemon"], env=command_env, stdout=daemon_log,
                              stderr=subprocess.STDOUT) as daemon:
            try:
                if phase == "reload":
                    def ready():
                        status = json.loads(run(binary, "status", "--json", env=env))
                        return (status["daemon_running"] and status["rules_active"]
                                and status["daemon"]["snapshot"]["identity"]["pid"] == daemon.pid)
                    wait_for(daemon, "routing before concurrent publication", ready)
                    if scenario_prefix == "legacy-":
                        qualify_legacy_inspection_wait(binary, env, daemon)
                    exchange("selected.test", UPSTREAM, "target forwarding before publication race")
                    (fixture / "armed").touch()
                    # A different literal upstream changes the exclusion list.
                    # Keep the preferred working endpoint and all target sources.
                    run(binary, "proxy", "add", "race-backup", f"http://{CONTROL}:{PROXY_PORT}",
                        env=env)
                    daemon.send_signal(signal.SIGHUP)
                exit_status = daemon.wait(timeout=15)
                daemon_log.seek(0)
                output = daemon_log.read()
                require((fixture / "event.json").exists(),
                        f"{phase} failed before the publication race: {output}")
                event = json.loads((fixture / "event.json").read_text())
                require(event["parent_pid"] == daemon.pid and event["returncode"] == 0,
                        f"{phase} did not execute the real successful transaction: {event}")
                require(exit_status > 0,
                        f"{phase} accepted concurrent foreign policy instead of failing: {output}")
                rules = run("iptables", "-t", "nat", "-S", chain)
                require(rules.splitlines().count(event["foreign_rule"]) == 1,
                        f"{phase} publication or rollback erased the independent policy: {rules}")
                require(run("ipset", "save") == event["sets"],
                        f"{phase} publication failure destroyed confirmed routing sets")
                receipt_bytes = RECEIPT.read_bytes()
                receipt = json.loads(receipt_bytes)
                require(receipt["identity"]["pid"] == daemon.pid
                        and receipt["acquisition"] == "both_sets" and PID_FILE.exists(),
                        f"{phase} failure discarded the ownership needed for recovery")
                if phase == "reload":
                    snapshot = json.loads((Path(env["RUST_PROXY_STATE_DIR"]) / "runtime.json").read_text())
                    require(snapshot["identity"]["pid"] == daemon.pid
                            and all(proxy["id"] != "race-backup"
                                    for proxy in snapshot["applied"]["config"]["proxies"]),
                            "rejected kernel generation became the published configuration")
                rejected_command(binary, env, "cleanup-stale", f"{phase} concurrent-policy recovery")
                require(run("iptables", "-t", "nat", "-S", chain) == rules
                        and run("ipset", "save") == event["sets"]
                        and RECEIPT.read_bytes() == receipt_bytes,
                        f"{phase} recovery changed foreign policy, sets, or retry evidence")
                require(f"-A OUTPUT -j {chain}" not in
                        run("iptables", "-t", "nat", "-S", "OUTPUT").splitlines(),
                        f"{phase} recovery still directs clients into the dead daemon")
                # Only this fixture owns the injected rule. After the preservation
                # checks, remove exactly that rule and let normal recovery finish.
                run("iptables", "-t", "nat", "-D", chain, "-m", "comment", "--comment",
                    "rp-publication-foreign", "-j", "RETURN")
                run(binary, "cleanup-stale", env=env)
                require(firewall() == baseline and not RECEIPT.exists() and not PID_FILE.exists(),
                        f"{phase} retry did not restore the foreign baseline")
                exchange("selected.test", CLIENT, f"direct after rejected {phase} publication")
                print(f"PASS {scenario}: concurrent policy preserved, generation rejected, "
                      "receipt retained, and owned recovery completed", flush=True)
            finally:
                if daemon.poll() is None:
                    daemon.kill()
                    daemon.wait(timeout=3)
                if sys.exc_info()[0]:
                    daemon_log.seek(0)
                    print(daemon_log.read(), file=sys.stderr)


def qualify_acquisition_crash(binary, env, config, log, baseline, changed, scenario_prefix=""):
    scenario = scenario_prefix + ("acquisition-changed" if changed else "acquisition-crash")
    chain, ipset, _ = FIRST
    write_config(config, FIRST)
    run(binary, "targets", "add", "selected.test", env=env)
    command_env, fixture = acquisition_environment(env, scenario, "crash", FIRST)
    with (WORK / f"{scenario}.log").open("w+") as daemon_log:
        with subprocess.Popen([binary, "daemon"], env=command_env, stdout=daemon_log,
                              stderr=subprocess.STDOUT) as daemon:
            try:
                wait_for(daemon, "atomic acquisition command", (fixture / "event.json").exists)
                event = json.loads((fixture / "event.json").read_text())
                require(event["parent_pid"] == daemon.pid and event["returncode"] == 0,
                        "wrapper did not observe the real daemon's successful acquisition")
                process_state = next(line.split()[1] for line in
                                     Path(f"/proc/{daemon.pid}/status").read_text().splitlines()
                                     if line.startswith("State:"))
                require(process_state == "T", "acquisition daemon was not stopped at the boundary")
                receipt_bytes = RECEIPT.read_bytes()
                receipt = json.loads(receipt_bytes)
                selected = "nf_tables" if "(nf_tables)" in run("iptables", "--version") else "legacy"
                require(receipt["identity"]["pid"] == int(PID_FILE.read_text()) == daemon.pid
                        and receipt["acquisition"] == "reserved"
                        and receipt["schema_version"] == 3 and receipt["firewall_backend"] == selected
                        and (receipt["chain_name"], receipt["ipset_name"]) == (chain, ipset),
                        "acquisition advanced past the reserved receipt before the crash")
                pending = run("iptables", "-t", "nat", "-S", chain).splitlines()
                require(len(pending) == 2 and pending[0] == f"-N {chain}",
                        f"atomic acquisition did not leave exactly one marked rule: {pending}")
                run("iptables", "-t", "nat", "-C", chain, "-d", "127.0.0.0/8",
                    "-m", "comment", "--comment", f"rust_proxy:acquiring:v1:{ipset}",
                    "-j", "RETURN")
                rules, members = firewall()
                require([line for line in rules.splitlines() if line not in pending]
                        == baseline[0].splitlines() and members == baseline[1],
                        "acquisition created sets/OUTPUT routing or changed foreign resources")
                daemon.kill()
                require(daemon.wait(timeout=3) == -signal.SIGKILL,
                        "acquisition interruption was not a real SIGKILL")
                # Namespace PID 1 adopts the stopped daemon's command wrapper.
                # Its only work after publishing the event is returning status.
                wrapper_deadline = time.monotonic() + 3
                while time.monotonic() < wrapper_deadline:
                    reaped, wrapper_status = os.waitpid(event["wrapper_pid"], os.WNOHANG)
                    if reaped:
                        require(os.waitstatus_to_exitcode(wrapper_status) == 0,
                                "acquisition wrapper did not exit successfully")
                        break
                    time.sleep(0.02)
                else:
                    raise RuntimeError("acquisition wrapper did not exit after daemon SIGKILL")
                require(RECEIPT.read_bytes() == receipt_bytes and firewall() == (rules, members),
                        "SIGKILL did not preserve the exact pending acquisition evidence")
            finally:
                if daemon.poll() is None:
                    daemon.kill()
                    daemon.wait(timeout=3)
                if sys.exc_info()[0]:
                    daemon_log.seek(0)
                    print(daemon_log.read(), file=sys.stderr)

    if not changed:
        qualify_switched_acquisition_cleanup(binary, env, config, scenario, selected)
    if changed:
        run("iptables", "-t", "nat", "-A", chain, "-m", "comment",
            "--comment", "rp-acquisition-foreign", "-j", "RETURN")
        changed_firewall = firewall()
        for command in ("cleanup-stale", "daemon"):
            rejected_command(binary, env, command, "changed pending-chain recovery")
            require(firewall() == changed_firewall and RECEIPT.read_bytes() == receipt_bytes,
                    "recovery changed a foreign rule or discarded the pending receipt")
        run("iptables", "-t", "nat", "-D", chain, "-m", "comment",
            "--comment", "rp-acquisition-foreign", "-j", "RETURN")
        print("PASS changed pending chain and receipt preserved on cleanup and restart", flush=True)

    # Changed configuration must not hide the pending predecessor's names.
    replacement = ("RP_AFTER_ACQUIRE", "rp_after_acquire", 19082)
    write_config(config, replacement)
    qualify_daemon(binary, env, log, replacement, baseline, signal.SIGTERM,
                   scenario=f"{scenario}-replacement")
    require(firewall() == baseline and not RECEIPT.exists() and not PID_FILE.exists(),
            "replacement did not recover and clean the pending acquisition")
    print(f"PASS {scenario}: real SIGKILL after atomic creation recovered before proxy traffic",
          flush=True)


def qualify_switched_acquisition_cleanup(binary, env, config, scenario, selected):
    # Both alternatives agree with each other, but expose the wrong NAT table.
    # There are no acquired ipsets to give the caller a second indication.
    alternate = "legacy" if selected == "nf_tables" else "nft"
    commands = WORK / f"{scenario}-alternate-tools"
    commands.mkdir(mode=0o700)
    for name, alias in [("iptables", f"iptables-{alternate}"),
                        ("iptables-restore", f"iptables-{alternate}-restore")]:
        tool = shutil.which(alias)
        if not tool:
            print(f"UNAVAILABLE matched backend switch: missing {alias}", flush=True)
            return
        (commands / name).symlink_to(tool)
    switched = dict(env, PATH=str(commands) + os.pathsep + env.get("PATH", ""))
    probe = subprocess.run(["iptables", "-t", "nat", "-S"], env=switched, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
    if probe.returncode:
        print(f"UNAVAILABLE matched backend switch: {probe.stderr}", flush=True)
        return
    require(f"-N {FIRST[0]}" not in probe.stdout.splitlines(),
            "alternate backend already contains the reserved chain")
    original = (firewall(), RECEIPT.read_bytes(), PID_FILE.read_bytes(), config.read_bytes())
    for command in ("cleanup-stale", "deactivate", "daemon"):
        result = rejected_command(binary, switched, command, "matched backend switch")
        require(f"Recorded firewall backend is {selected}" in result.stdout,
                f"{command} did not identify the recorded backend: {result.stdout}")
        require((firewall(), RECEIPT.read_bytes(), PID_FILE.read_bytes(), config.read_bytes())
                == original and run("iptables", "-t", "nat", "-S", env=switched) == probe.stdout,
                f"{command} changed ownership, intent, or the native or alternate firewall")
    print(f"PASS {selected} chain-only recovery evidence survives matched {alternate} switch",
          flush=True)


def qualify_legacy_acquisition(binary, env, config, log):
    names = {"iptables": "iptables-legacy", "iptables-restore": "iptables-legacy-restore",
             "iptables-save": "iptables-legacy-save"}
    executables = {name: shutil.which(legacy) for name, legacy in names.items()}
    missing = [names[name] for name, path in executables.items() if path is None]
    if missing:
        print(f"UNAVAILABLE legacy acquisition: missing {', '.join(missing)}", flush=True)
        return
    probe = subprocess.run([executables["iptables"], "-t", "nat", "-S"], text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
    if probe.returncode:
        print(f"UNAVAILABLE legacy acquisition: kernel NAT inspection failed: {probe.stderr}",
              flush=True)
        return
    commands = WORK / "legacy-tools"
    commands.mkdir(mode=0o700)
    for name, executable in executables.items():
        (commands / name).symlink_to(executable)
    previous_path = os.environ.get("PATH")
    legacy_path = str(commands) + os.pathsep + (previous_path or "")
    try:
        # Helpers inspect the same backend as the daemon; the aliases and
        # both NAT tables are confined to this disposable namespace.
        os.environ["PATH"] = legacy_path
        legacy_env = dict(env, PATH=legacy_path)
        legacy_baseline = firewall()
        qualify_acquisition_crash(binary, legacy_env, config, log, legacy_baseline, False,
                                  scenario_prefix="legacy-")
        for phase in ("promotion", "startup", "reload"):
            qualify_publication_race(binary, legacy_env, config, legacy_baseline, phase,
                                     scenario_prefix="legacy-")
    finally:
        if previous_path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = previous_path


def qualify_dormant_table(binary, env, config, baseline):
    tables = json.loads(run("nft", "-j", "list", "tables"))["nftables"]
    nat = [entry["table"] for entry in tables if "table" in entry
           and entry["table"].get("family") == "ip" and entry["table"].get("name") == "nat"]
    require(len(nat) == 1 and not nat[0].get("flags"),
            "dormant-table fixture requires one originally unflagged ip/nat table")
    original = run("nft", "-j", "list", "table", "ip", "nat")
    write_config(config, FIRST)
    run(binary, "targets", "add", "selected.test", env=env)
    try:
        run("nft", "-f", "-", input="add table ip nat { flags dormant; }\n")
        dormant = run("nft", "-j", "list", "table", "ip", "nat")
        startup = rejected_command(binary, env, "daemon", "dormant foreign-table startup")
        require("dormant" in startup.stdout and not RECEIPT.exists() and not PID_FILE.exists(),
                f"dormant table was not rejected before ownership publication: {startup.stdout}")
        require(run("nft", "-j", "list", "table", "ip", "nat") == dormant
                and firewall() == baseline,
                "rejected startup reactivated or changed the foreign dormant table")
    finally:
        # Only the fixture's temporary flag is restored; never flush/delete
        # the foreign table or any of its existing chains and rules.
        run("nft", "-f", "-", input="add table ip nat\n")
    require(run("nft", "-j", "list", "table", "ip", "nat") == original
            and firewall() == baseline, "dormant fixture failed to restore its original flag state")
    print("PASS dormant foreign NAT table rejected without reactivation or ownership receipt",
          flush=True)


def qualify_mismatched_cleanup(binary, env):
    if "(nf_tables)" not in run("iptables", "--version"):
        print("UNAVAILABLE mismatched cleanup: requires the native nf_tables primary backend",
              flush=True)
        return
    legacy = shutil.which("iptables-legacy")
    legacy_restore = shutil.which("iptables-legacy-restore")
    if not legacy or not legacy_restore:
        print("UNAVAILABLE mismatched cleanup: missing legacy firewall tools", flush=True)
        return
    if any("(legacy)" not in run(tool, "--version") for tool in (legacy, legacy_restore)):
        print("UNAVAILABLE mismatched cleanup: legacy aliases do not select the legacy backend",
              flush=True)
        return
    probe = subprocess.run([legacy, "-t", "nat", "-S"], text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
    if probe.returncode:
        print(f"UNAVAILABLE mismatched cleanup: legacy NAT inspection failed: {probe.stderr}",
              flush=True)
        return
    chain = FIRST[0]
    require(f"-N {chain}" not in probe.stdout.splitlines(),
            "mismatched-backend fixture found an existing legacy chain")
    native_before = firewall()
    receipt_before, pid_before = RECEIPT.read_bytes(), PID_FILE.read_bytes()
    run("iptables", "-t", "nat", "-C", "OUTPUT", "-j", chain)
    run(legacy, "-t", "nat", "-N", chain)
    run(legacy, "-t", "nat", "-A", chain, "-m", "comment",
        "--comment", "rp-backend-mismatch-foreign", "-j", "RETURN")
    legacy_foreign = run(legacy, "-t", "nat", "-S")
    commands = WORK / "mismatched-restore-tools"
    commands.mkdir(mode=0o700)
    (commands / "iptables-restore").symlink_to(legacy_restore)
    mismatched_env = dict(env, PATH=str(commands) + os.pathsep + env.get("PATH", ""))
    result = rejected_command(binary, mismatched_env, "cleanup-stale", "mismatched-backend cleanup")
    require("iptables and iptables-restore use different backends" in result.stdout,
            f"cleanup did not identify the backend mismatch: {result.stdout}")
    require(firewall() == native_before and run(legacy, "-t", "nat", "-S") == legacy_foreign
            and RECEIPT.read_bytes() == receipt_before and PID_FILE.read_bytes() == pid_before,
            "mismatched cleanup changed a backend, ipset, live OUTPUT jump, receipt or PID")

    # This foreign chain belongs to the fixture. Leave the crashed daemon's
    # native objects and ownership evidence intact for the ordinary restart.
    run(legacy, "-t", "nat", "-D", chain, "-m", "comment",
        "--comment", "rp-backend-mismatch-foreign", "-j", "RETURN")
    run(legacy, "-t", "nat", "-X", chain)
    require(run(legacy, "-t", "nat", "-S") == probe.stdout,
            "mismatched-backend fixture changed unrelated legacy state")
    print("PASS mismatched cleanup preserved both firewall backends, ipsets and ownership evidence",
          flush=True)


def isolated(binary, namespace_fds):
    # Verify separation from the launching process using inherited namespace
    # descriptors, before mount, address, firewall or daemon operations.
    require(os.getpid() == 1 and os.geteuid() == 0, "fresh PID namespace with root required")
    for name, fd in zip(("mnt", "net", "pid"), namespace_fds, strict=True):
        require(not os.path.samestat(os.stat(f"/proc/self/ns/{name}"), os.fstat(fd)),
                f"refusing to run in the original {name} namespace")
        os.close(fd)
    try:
        run("mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", "/run")
        if not os.path.samefile("/var/run", "/run"):
            run("mount", "--bind", "/run", "/var/run")
        os.environ["XTABLES_LOCKFILE"] = "/run/xtables.lock"
        WORK.mkdir(mode=0o700)
        hosts = WORK / "hosts"
        hosts.write_text(f"127.0.0.1 localhost\n{TARGET} selected.test shared.test\n"
                         f"{CONTROL} unlisted.test\n2001:db8::1 unresolved.test\n"
                         f"{FEED} www.cloudflare.com\n")
        run("mount", "--bind", str(hosts), "/etc/hosts")
        run("ip", "link", "set", "lo", "up")
        run("ip", "netns", "add", "rp-peer")
        run("ip", "link", "add", "rp-client", "type", "veth", "peer", "name", "rp-far")
        run("ip", "link", "set", "rp-far", "netns", "rp-peer")
        run("ip", "addr", "add", f"{CLIENT}/24", "dev", "rp-client")
        run("ip", "link", "set", "rp-client", "up")
        run("ip", "-n", "rp-peer", "link", "set", "lo", "up")
        run("ip", "-n", "rp-peer", "addr", "add", f"{UPSTREAM}/24", "dev", "rp-far")
        run("ip", "-n", "rp-peer", "link", "set", "rp-far", "up")
        for address in (TARGET, CONTROL, FEED):
            run("ip", "-n", "rp-peer", "addr", "add", f"{address}/32", "dev", "rp-far")
        # Foreign entries must survive teardown, including their contents.
        run("ipset", "create", "rp_foreign", "hash:net")
        run("ipset", "add", "rp_foreign", "203.0.113.0/24")
        run("iptables", "-t", "nat", "-N", "RP_FOREIGN")
        run("iptables", "-t", "nat", "-A", "RP_FOREIGN", "-p", "tcp", "-m", "set",
            "--match-set", "rp_foreign", "dst", "-j", "REDIRECT", "--to-ports", "1")
    except subprocess.CalledProcessError as error:
        return unavailable(f"isolated namespace/kernel setup failed: {error}")

    prepare_provider_feed_fixture()
    config = WORK / "config.toml"
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("RUST_PROXY_") and k != "NOTIFY_SOCKET"
           and k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    env.update(RUST_PROXY_CONFIG=str(config), RUST_PROXY_STATE_DIR=str(WORK / "state"),
               RUST_LOG="info", RUST_PROXY_OUTPUT_FORMAT="json",
               SSL_CERT_FILE=str(WORK / "feed-ca.crt"),
               SSL_CERT_DIR=str(WORK / "empty-cert-dir"))
    ready, log = WORK / "peer.ready", WORK / "connect.log"
    log.touch()
    baseline = firewall()
    with subprocess.Popen(["ip", "netns", "exec", "rp-peer", sys.executable,
                           SCRIPT, "--peer", str(ready), str(log)]) as remote:
        try:
            wait_for(remote, "peer listeners", ready.exists)
            exchange("selected.test", CLIENT, "direct before startup")
            qualify_source_only_startup(binary, env, config, log, baseline)
            write_config(config, FIRST)
            qualify_daemon(binary, env, log, FIRST, baseline, signal.SIGKILL,
                           verify_target_withdrawal=True)
            qualify_mismatched_cleanup(binary, env)
            # No successful cleanup-stale invocation: the replacement must recover its
            # predecessor using the old receipt even though every name changed.
            write_config(config, RESTART)
            qualify_daemon(binary, env, log, RESTART, baseline, signal.SIGTERM)
            require(firewall() == baseline, "firewall teardown differed from initial foreign state")
            for path in (PID_FILE, RECEIPT):
                require(not path.exists(), f"owned state survived teardown: {path}")
            exchange("selected.test", CLIENT, "direct after shutdown")
            print("PASS clean teardown with foreign firewall rules and members preserved")

            write_config(config, FIRST, refresh_secs=1)
            qualify_daemon(binary, env, log, FIRST, baseline, signal.SIGTERM,
                           scenario="rejected-reload")
            require(firewall() == baseline, "failed-reload exercise left routing behind")

            qualify_restart_routing_outage(binary, env, log, baseline)
            qualify_stalled_restart_history(binary, env, log, baseline)

            qualify_graceful_drain(binary, env, config, log, baseline)

            qualify_service_post_stop(binary, env, log, baseline, "post-stop-root", "invalid")
            qualify_capability_service(binary, env, log, baseline)
            qualify_interrupted_service_startup(binary, env, config, baseline)

            for failure in ("invalid", "missing"):
                write_config(config, FIRST)
                qualify_daemon(binary, env, log, FIRST, baseline, signal.SIGKILL,
                               scenario=f"crash-{failure}")
                qualify_failed_restart(binary, env, config, baseline, failure)

            for drift in ("preempted", "duplicate", "changed-chain"):
                write_config(config, FIRST, refresh_secs=1 if drift == "duplicate" else 3600)
                qualify_daemon(binary, env, log, FIRST, baseline, None,
                               scenario=f"drift-{drift}", output_drift=drift)
                write_config(config, FIRST)
                qualify_daemon(binary, env, log, FIRST, baseline, signal.SIGTERM,
                               scenario=f"recovered-{drift}")
                require(firewall() == baseline,
                        f"restart after {drift} changed foreign firewall state")
                print(f"PASS controlled restart restored target traffic after {drift} OUTPUT drift",
                      flush=True)
            for phase in ("promotion", "startup", "reload"):
                qualify_publication_race(binary, env, config, baseline, phase)
            for mode in ("empty", "nonempty", "race"):
                qualify_foreign_acquisition(binary, env, config, baseline, mode)
            for changed in (False, True):
                qualify_acquisition_crash(binary, env, config, log, baseline, changed)
            if "(nf_tables)" in run("iptables", "--version"):
                qualify_dormant_table(binary, env, config, baseline)
                write_config(config, FIRST)
                qualify_daemon(binary, env, log, FIRST, baseline, None,
                               scenario="drift-dormant", output_drift="dormant")
                qualify_legacy_acquisition(binary, env, config, log)
                require(firewall() == baseline, "legacy acquisition changed the native firewall")
        finally:
            remote.kill()
    return 0


def qualify_restart_routing_outage(binary, original_env, log, baseline):
    """A new production daemon must use bounded history, then replace it on recovery."""
    work = WORK / "restart-routing-outage"
    work.mkdir(mode=0o700)
    config = work / "config.toml"
    env = dict(original_env, RUST_PROXY_CONFIG=str(config),
               RUST_PROXY_STATE_DIR=str(work / "state"))
    resources = ("RP_DNS_RESTART", "rp_dns_restart", 19084)
    target_name = "restart-target.invalid"
    upstream_name = "restart-upstream.invalid"
    target_source = f"dns:{target_name}"
    upstream_source = f"upstream:{upstream_name}"
    hosts = WORK / "hosts"
    original_hosts = hosts.read_text()
    named_hosts = (original_hosts + f"{TARGET} {target_name}\n"
                   f"{UPSTREAM} {upstream_name}\n")
    # Only this already-private mount namespace changes NSS. Files-only lookup
    # makes withdrawal a real native resolver error without external DNS timing.
    original_nss = Path("/etc/nsswitch.conf").read_text()
    nss_lines = original_nss.splitlines()
    require(any(line.partition(":")[0].strip() == "hosts" for line in nss_lines),
            "restart outage fixture needs an explicit NSS hosts database")
    nss_fixture = work / "nsswitch.conf"
    nss_fixture.write_text("\n".join(
        "hosts: files" if line.partition(":")[0].strip() == "hosts" else line
        for line in nss_lines) + "\n")
    run("mount", "--bind", str(nss_fixture), "/etc/nsswitch.conf")
    before_requests = log.read_text().splitlines()

    def inventory():
        report = json.loads(run(binary, "targets", "routes", "--json", env=env))
        require(report["inventory_available"], "restart daemon has no applied route inventory")
        return report, {source["source"]: source for source in report["sources"]}

    def success_clocks(daemon, report):
        status = json.loads(run(binary, "status", "--json", env=env))
        snapshot = status["daemon"]["snapshot"]
        require(snapshot["identity"]["pid"] == daemon.pid,
                "source clocks were reported by a different daemon")
        applied = snapshot["applied"]
        if applied["routing_generation"] != report["routing_generation"]:
            return None
        return {source["source"]: source.get("last_success_boot_nanos")
                for source in applied["sources"]}

    def cleared(description):
        require(firewall() == baseline and not PID_FILE.exists() and not RECEIPT.exists(),
                f"{description}: routing or ownership evidence survived cleanup")

    def daemon_stage(name, operation):
        with (work / f"{name}.log").open("w+") as daemon_log, \
                subprocess.Popen([binary, "daemon"], env=env, stdout=daemon_log,
                                 stderr=subprocess.STDOUT) as daemon:
            try:
                def ready():
                    status = json.loads(run(binary, "status", "--json", env=env))
                    return (status["daemon_running"] and status["rules_active"]
                            and status["daemon"]["snapshot"]["identity"]["pid"] == daemon.pid)

                wait_for(daemon, f"{name} restart routing readiness", ready)
                result = operation(daemon)
                daemon.send_signal(signal.SIGTERM)
                require(daemon.wait(timeout=15) == 0, f"{name}: graceful stop failed")
                cleared(name)
                return result
            finally:
                if daemon.poll() is None:
                    daemon.kill()
                    daemon.wait(timeout=3)
                if sys.exc_info()[0]:
                    daemon_log.seek(0)
                    print(daemon_log.read(), file=sys.stderr)

    try:
        hosts.write_text(named_hosts)
        write_config(config, resources)
        run(binary, "proxy", "update", "peer", "--url",
            f"http://{upstream_name}:{PROXY_PORT}", env=env)
        run(binary, "targets", "add", target_name, env=env)

        def first_generation(daemon):
            report, sources = inventory()
            clocks = success_clocks(daemon, report)
            require(sources[target_source]["entries"] == [TARGET]
                    and sources[upstream_source]["entries"] == [UPSTREAM]
                    and all(not sources[name]["stale"] for name in (target_source, upstream_source)),
                    "initial named sources did not resolve freshly")
            require(clocks is not None
                    and all(isinstance(clocks.get(name), int) and clocks[name] > 0
                            for name in (target_source, upstream_source)),
                    "fresh sources did not record their original monotonic success clocks")
            exchange(TARGET, UPSTREAM, "fresh named target/upstream before restart")
            return ({name: sources[name]["last_success_at"]
                     for name in (target_source, upstream_source)}, clocks)

        original_success, original_clocks = daemon_stage("initial", first_generation)
        require(all(original_success.values()), "successful source timestamps were not published")
        hosts.write_text(original_hosts)

        def retained_generation(daemon):
            before, sources = inventory()
            clocks = success_clocks(daemon, before)
            require(sources[target_source]["entries"] == [TARGET]
                    and sources[upstream_source]["entries"] == [UPSTREAM]
                    and all(sources[name]["stale"]
                            and sources[name]["last_success_at"] == original_success[name]
                            for name in (target_source, upstream_source)),
                    "restart lost source coverage, hid failure, or refreshed historical age")
            require(clocks is not None
                    and all(clocks.get(name) == original_clocks[name]
                            for name in (target_source, upstream_source)),
                    "restart reset or discarded an original source success clock")
            run("ipset", "test", resources[1], TARGET)
            exchange(TARGET, UPSTREAM, "restarted daemon tunnels while both native lookups fail")
            exchange(CONTROL, CLIENT, "restart fallback leaves an unlisted address direct")
            hosts.write_text(original_hosts + f"{CONTROL} {target_name}\n"
                             f"{UPSTREAM} {upstream_name}\n")
            daemon.send_signal(signal.SIGHUP)

            def replaced():
                report, current = inventory()
                clocks = success_clocks(daemon, report)
                return (report["routing_generation"] > before["routing_generation"]
                        and current[target_source]["entries"] == [CONTROL]
                        and current[upstream_source]["entries"] == [UPSTREAM]
                        and all(not current[name]["stale"]
                                and current[name]["last_success_at"] != original_success[name]
                                for name in (target_source, upstream_source))
                        and clocks is not None
                        and all(isinstance(clocks.get(name), int)
                                and clocks[name] > original_clocks[name]
                                for name in (target_source, upstream_source)))

            wait_for(daemon, "fresh answers replacing restart fallback", replaced)
            exchange(TARGET, CLIENT, "fresh DNS withdraws the restored old target address")
            exchange(CONTROL, UPSTREAM, "fresh DNS moves the restored target to its new address")

        daemon_stage("retained", retained_generation)
        expected = before_requests + [
            f"CONNECT {address}:{ORIGIN_PORT} HTTP/1.1" for address in (TARGET, TARGET, CONTROL)
        ]
        require(log.read_text().splitlines() == expected,
                "restart or recovery established an unexpected CONNECT destination")

        hosts.write_text(original_hosts)
        run(binary, "proxy", "update", "peer", "--url",
            f"http://{upstream_name}:{PROXY_PORT + 1}", env=env)
        rejected = rejected_command(binary, env, "daemon", "changed endpoint restart")
        require("Refusing to start without known upstream routes" in rejected.stdout,
                f"changed endpoint did not reject stale endpoint history: {rejected.stdout}")
        cleared("changed endpoint refusal")
        run(binary, "proxy", "update", "peer", "--url",
            f"http://{upstream_name}:{PROXY_PORT}", env=env)
        run(binary, "targets", "remove", target_name, env=env)
        run(binary, "targets", "add", "unresolved.test", env=env)
        rejected = rejected_command(binary, env, "daemon", "withdrawn target restart")
        require("No configured target has usable IPv4 coverage" in rejected.stdout,
                f"withdrawn target was revived from history: {rejected.stdout}")
        cleared("withdrawn target refusal")
        exchange(CONTROL, CLIENT, "removed cached target stays direct after refused restart")
        require(log.read_text().splitlines() == expected,
                "a rejected restart contacted a cached upstream")
        print("PASS production restart retained recent DNS routes and upstream dialing, "
              "then replaced fresh answers and refused changed endpoints/withdrawn targets",
              flush=True)
    finally:
        hosts.write_text(original_hosts)
        nss_fixture.write_text(original_nss)


def routing_counters(chain):
    counters = {}
    for line in run("iptables-save", "-c", "-t", "nat").splitlines():
        fields = line.split()
        if fields[1:3] != ["-A", chain]:
            continue
        if "--mark" in fields and fields[-2:] == ["-j", "RETURN"]:
            rule = "marked"
        elif "REDIRECT" in fields and "--match-set" in fields:
            rule = "redirect"
        else:
            continue
        require(rule not in counters, f"duplicate {rule} rule in {chain}")
        counters[rule] = int(fields[0].removeprefix("[").split(":")[0])
    require(counters.keys() == {"marked", "redirect"}, f"missing routing counters: {counters}")
    return counters


def qualify_direct_recovery(binary, daemon, env, log, chain, expected):
    outage = WORK / "outage"

    def degraded():
        return json.loads(run(binary, "status", "--json", env=env))["degradation"]["active"]

    before_requests = log.read_text().splitlines()
    outage.touch()
    wait_for(daemon, "direct degradation after failed health check", lambda: degraded() is True)
    before = routing_counters(chain)
    exchange("selected.test", CLIENT, "target reached directly during upstream outage")
    after = routing_counters(chain)
    require(after["redirect"] > before["redirect"] and after["marked"] > before["marked"],
            f"expected a redirected client and a marked daemon connection: {before} -> {after}")
    require(log.read_text().splitlines() == before_requests, "fallback used an upstream tunnel")
    print(f"PASS SO_MARK during outage: packet counters {before} -> {after}", flush=True)

    outage.unlink()
    wait_for(daemon, "upstream health recovery", lambda: degraded() is False)
    exchange("selected.test", UPSTREAM, "recovered upstream carries new target traffic")
    require(log.read_text().splitlines() == before_requests + [expected],
            "recovery did not establish exactly one target tunnel")


def qualify_stalled_restart_history(binary, original_env, log, baseline):
    """Fresh routes must start after optional native history I/O times out."""
    work = WORK / "stalled-restart-history"
    work.mkdir(mode=0o700)
    library = work / "stalled-regular-read.so"
    run("cc", "-std=c11", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
        str(Path(SCRIPT).with_name("stalled_regular_read.c")), "-o", str(library), "-ldl",
        stderr=subprocess.STDOUT)
    hosts = WORK / "hosts"
    original_hosts = hosts.read_text()
    outage_target = "stalled-history-outage.invalid"
    original_nss = Path("/etc/nsswitch.conf").read_text()
    nss_lines = original_nss.splitlines()
    require(any(line.partition(":")[0].strip() == "hosts" for line in nss_lines),
            "stalled history fixture needs an explicit NSS hosts database")
    nss_fixture = work / "nsswitch.conf"
    nss_fixture.write_text("\n".join(
        "hosts: files" if line.partition(":")[0].strip() == "hosts" else line
        for line in nss_lines) + "\n")
    run("mount", "--bind", str(nss_fixture), "/etc/nsswitch.conf")
    resources = ("RP_HISTORY_READ", "rp_history_read", 19085)
    before_requests = log.read_text().splitlines()
    expected_requests = []
    try:
        for filename in ("runtime.json", "routing.json"):
            case = work / filename.removesuffix(".json")
            case.mkdir(mode=0o700)
            config = case / "config.toml"
            state = case / "state"
            env = dict(original_env, RUST_PROXY_CONFIG=str(config),
                       RUST_PROXY_STATE_DIR=str(state))
            write_config(config, resources)
            run(binary, "targets", "add", "selected.test", env=env)
            run(binary, "targets", "add", outage_target, env=env)
            hosts.write_text(original_hosts + f"{CONTROL} {outage_target}\n")

            for phase in ("initial", "stalled"):
                notify = str(case / f"{phase}.notify")
                local_env = dict(env, NOTIFY_SOCKET=notify)
                target = state / filename
                armed = case / "armed"
                entered = case / "entered"
                release = case / "release"
                if phase == "stalled":
                    hosts.write_text(original_hosts)
                    try:
                        socket.getaddrinfo(outage_target, ORIGIN_PORT,
                                           socket.AF_INET, socket.SOCK_STREAM)
                    except socket.gaierror:
                        pass
                    else:
                        raise RuntimeError("history read control did not fail native resolution")
                    saved = target.stat()
                    armed.write_text("armed")
                    local_env.update(LD_PRELOAD=str(library),
                                     RUST_PROXY_STALLED_READ_TARGET=str(target),
                                     RUST_PROXY_STALLED_READ_ARMED=str(armed),
                                     RUST_PROXY_STALLED_READ_ENTERED=str(entered),
                                     RUST_PROXY_STALLED_READ_RELEASE=str(release))

                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as manager, \
                        (case / f"{phase}.log").open("w+") as daemon_log:
                    manager.bind(notify)
                    manager.setblocking(False)
                    with subprocess.Popen([binary, "daemon"], env=local_env, stdout=daemon_log,
                                          stderr=subprocess.STDOUT) as daemon:
                        try:
                            def native_reader_open():
                                for descriptor in Path(f"/proc/{daemon.pid}/fd").iterdir():
                                    try:
                                        metadata = descriptor.stat()
                                    except FileNotFoundError:
                                        continue
                                    if (metadata.st_dev, metadata.st_ino) == \
                                            (saved.st_dev, saved.st_ino):
                                        return True
                                return False

                            def ready():
                                try:
                                    message = manager.recv(64)
                                except BlockingIOError:
                                    return False
                                require(message == b"READY=1",
                                        f"unexpected readiness payload: {message!r}")
                                return True

                            if phase == "stalled":
                                wait_for(daemon, f"{filename} native history read",
                                         lambda: entered.exists() and entered.read_bytes() == b"1")
                                require(firewall() == baseline and not RECEIPT.exists()
                                        and not PID_FILE.exists() and not ready(),
                                        "stalled history admitted routing or readiness prematurely")
                                require(native_reader_open() and not release.exists(),
                                        "fault fixture did not retain the native history reader")
                                # Only future reads become normal. The entered
                                # native read still waits for its release marker.
                                armed.rename(case / "armed-used")
                            wait_for(daemon, f"{filename} {phase} managed readiness", ready)
                            status = json.loads(run(binary, "status", "--json", env=env))
                            require(status["daemon_running"] and status["rules_active"]
                                    and status["daemon"]["snapshot"]["identity"]["pid"] == daemon.pid,
                                    "managed readiness did not identify live owned routing")
                            report = json.loads(run(binary, "targets", "routes", "--json", env=env))
                            sources = {source["source"]: source for source in report["sources"]}
                            require(report["inventory_available"]
                                    and sources["dns:selected.test"]["entries"] == [TARGET]
                                    and not sources["dns:selected.test"]["stale"],
                                    "fresh target coverage was lost behind optional history")
                            exchange(TARGET, UPSTREAM,
                                     f"{filename} {phase}: fresh target through CONNECT")
                            expected_requests.append(f"CONNECT {TARGET}:{ORIGIN_PORT} HTTP/1.1")
                            if phase == "stalled":
                                require(native_reader_open() and not release.exists(),
                                        "startup waited for the fault fixture to release history")
                                missing = sources[f"dns:{outage_target}"]
                                require(missing["entries"] == [] and missing["stale"],
                                        "timed-out history supplied unverified old routes")
                                exchange(CONTROL, CLIENT, "unavailable historical target stays direct")
                                committed_generation = report["routing_generation"]
                                release.write_text("released")
                                wait_for(daemon, "abandoned history reader completion",
                                         lambda: not native_reader_open())
                                after = json.loads(run(binary, "targets", "routes", "--json", env=env))
                                require(after["inventory_available"]
                                        and after["routing_generation"] == committed_generation
                                        and after["sources"] == report["sources"],
                                        "late native history read changed the applied generation")
                                exchange(CONTROL, CLIENT, "late history cannot revive an old target")
                                exchange(TARGET, UPSTREAM, "fresh target survives late history completion")
                                expected_requests.append(f"CONNECT {TARGET}:{ORIGIN_PORT} HTTP/1.1")
                            else:
                                require(sources[f"dns:{outage_target}"]["entries"] == [CONTROL],
                                        "control did not publish real history for the missing target")
                            daemon.send_signal(signal.SIGTERM)
                            require(daemon.wait(timeout=15) == 0,
                                    f"{filename} {phase}: graceful shutdown failed")
                            require(firewall() == baseline and not RECEIPT.exists()
                                    and not PID_FILE.exists(),
                                    "native history scenario retained owned firewall state")
                            if phase == "stalled":
                                daemon_log.seek(0)
                                output = daemon_log.read()
                                require("Historical routing inventory exceeded its ten-second "
                                        "configuration I/O budget" in output,
                                        f"history fallback did not use its production deadline: {output}")
                                print(f"PASS {filename} native history timeout permits managed "
                                      "readiness, fresh CONNECT traffic and unchanged late completion",
                                      flush=True)
                        finally:
                            if daemon.poll() is None:
                                daemon.kill()
                                daemon.wait(timeout=5)
                            if sys.exc_info()[0]:
                                daemon_log.seek(0)
                                print(daemon_log.read(), file=sys.stderr)
        require(log.read_text().splitlines() == before_requests + expected_requests,
                "native history recovery established an unexpected CONNECT destination")
    finally:
        hosts.write_text(original_hosts)
        nss_fixture.write_text(original_nss)


def qualify_interrupted_service_startup(binary, env, config, baseline):
    # This suite already runs in a private mount namespace. As in the restart
    # outage fixture, files-only NSS makes an absent name a real native error
    # without relying on external DNS timeouts, and is restored on every exit.
    original_nss = Path("/etc/nsswitch.conf").read_text()
    nss_lines = original_nss.splitlines()
    require(any(line.partition(":")[0].strip() == "hosts" for line in nss_lines),
            "startup interruption fixture needs an explicit NSS hosts database")
    nss_fixture = WORK / "interrupt-startup-nsswitch.conf"
    nss_fixture.write_text("\n".join(
        "hosts: files" if line.partition(":")[0].strip() == "hosts" else line
        for line in nss_lines) + "\n")
    run("mount", "--bind", str(nss_fixture), "/etc/nsswitch.conf")
    try:
        outage_target = "interrupt-startup-outage.invalid"
        try:
            socket.getaddrinfo(outage_target, ORIGIN_PORT, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror:
            pass
        else:
            raise RuntimeError("startup history control did not fail native resolution")
        for stop, phase in ((stop, phase) for stop in (signal.SIGTERM, signal.SIGINT)
                            for phase in ("history", "publication", "history-timeout")):
            work = WORK / f"interrupt-startup-{stop.name}-{phase}"
            state = work / "state"
            blocked = work / "publication"
            state.mkdir(parents=True)
            blocked.mkdir()
            (blocked / "runtime.json").write_text("{}")
            (state / "runtime.json").symlink_to(blocked / "runtime.json")
            write_config(config, FIRST)
            with config.open("a") as stream:
                stream.write("shutdown_drain_timeout_secs = 300\n")
            run(binary, "targets", "add", "selected.test", env=env)
            if phase != "publication":
                run(binary, "targets", "add", outage_target, env=env)
            require("shutdown_drain_timeout_secs = 300" in config.read_text().splitlines(),
                    "startup cancellation lost its long drain policy during CLI serialization")
            notify = str(work / "notify")
            local_env = dict(env, RUST_PROXY_STATE_DIR=str(state), NOTIFY_SOCKET=notify)
            directory = os.open(blocked, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(directory, fcntl.LOCK_EX)
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as manager:
                    manager.bind(notify)
                    manager.setblocking(False)
                    process = subprocess.Popen([binary, "daemon"], env=local_env, text=True,
                                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    client = response = None
                    try:
                        def directory_open():
                            descriptors = Path(f"/proc/{process.pid}/fd").iterdir()
                            return any(os.path.realpath(fd) == str(blocked) for fd in descriptors)

                        if phase != "publication":
                            wait_for(process, "blocked pre-routing history read", directory_open)
                            require(firewall() == baseline and not PID_FILE.exists()
                                    and not RECEIPT.exists(),
                                    "history read acquired routing or ownership publication prematurely")
                        if phase != "history":
                            if phase == "publication":
                                # Fresh discovery must skip optional history.
                                # The first descriptor itself must follow NAT;
                                # waiting for NAT here would hide an early read.
                                wait_for(process, "blocked fresh service publication", directory_open)
                            else:
                                # Keep the lock held across the failed source's
                                # history timeout and the later publication. The
                                # fresh selected target must still serve traffic.
                                wait_for(process, "blocked post-routing service publication",
                                         lambda: directory_open()
                                         and f"-A OUTPUT -j {FIRST[0]}" in firewall()[0].splitlines())
                            require(f"-A OUTPUT -j {FIRST[0]}" in firewall()[0].splitlines(),
                                    "service cancellation control never installed live routing")
                            exchange("selected.test", UPSTREAM,
                                     "committed routes serve while the first heartbeat is blocked")
                            receipt = RECEIPT.read_bytes()
                            pid = PID_FILE.read_bytes()
                            require(int(pid) == process.pid, "unexpected startup PID evidence")
                            PID_FILE.write_text("invalid\n")
                            # Hold a real tunnel across the eight-second stop gate.
                            # The peer's twelve-second inactivity timeout cannot
                            # satisfy this gate for the 300-second maintenance policy.
                            client = socket.create_connection(("selected.test", DRAIN_PORT), timeout=4)
                            response = client.makefile("rb")
                            frame = b"\x00\xff" + os.urandom(48).hex().encode() + b"\n"
                            client.sendall(frame)
                            require(response.readline(256) == UPSTREAM.encode() + b" " + frame,
                                    "startup cancellation lost the tunnel's source or payload")
                        process.send_signal(stop)
                        output, _ = process.communicate(timeout=8)
                        if response is not None:
                            try:
                                require(response.read(1) == b"",
                                        "startup interruption did not close its held tunnel")
                            except ConnectionResetError:
                                pass
                        if phase == "history":
                            require(process.returncode == 0,
                                    f"{stop.name} did not cancel optional history cleanly: "
                                    f"{process.returncode}, {output}")
                            require(firewall() == baseline and not PID_FILE.exists()
                                    and not RECEIPT.exists(),
                                    "cancelled history read changed routing or ownership evidence")
                        else:
                            if phase == "history-timeout":
                                require("Ignoring unusable historical routing inventory" in output,
                                        f"blocked history never yielded to fresh discovery: {output}")
                            else:
                                require("Ignoring unusable historical routing inventory" not in output,
                                        f"fresh discovery attempted optional history: {output}")
                            require(process.returncode > 0 and
                                    "Interrupted service startup could not finish cleanup" in output,
                                    f"{stop.name} hid the rollback failure: "
                                    f"{process.returncode}, {output}")
                            require(firewall() == baseline and RECEIPT.read_bytes() == receipt
                                    and PID_FILE.read_text() == "invalid\n",
                                    "failed PID finalization changed evidence or left live routing")
                        require((blocked / "runtime.json").read_text() == "{}",
                                "interrupted startup replaced the blocked runtime publication")
                        try:
                            manager.recv(64)
                        except BlockingIOError:
                            pass
                        else:
                            raise RuntimeError("interrupted service sent readiness before publication")
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=5)
                        if response is not None:
                            response.close()
                        if client is not None:
                            client.close()
                if phase != "history":
                    PID_FILE.write_bytes(pid)
                    run(binary, "cleanup-stale", "--recorded-only", env=env)
                    require(not RECEIPT.exists() and not PID_FILE.exists() and firewall() == baseline,
                            "retry after correcting the PID failed to finalize ownership")
                    print(f"PASS {stop.name} during {phase} service publication reports failed "
                          "cleanup and preserves recoverable evidence", flush=True)
                else:
                    print(f"PASS {stop.name} cancels optional history before routing or readiness",
                          flush=True)
            finally:
                os.close(directory)
    finally:
        nss_fixture.write_text(original_nss)


def qualify_failed_restart(binary, env, config, baseline, failure):
    # Leave the predecessor's real REDIRECT and receipt in place, then make its
    # configuration unusable. Recovery must not depend on parsing that file.
    if failure == "invalid":
        config.write_text("[settings\ninvalid = true\n")
    else:
        config.rename(WORK / "config.saved-before-missing.toml")
    restarted = subprocess.run([binary, "daemon"], env=env, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
    require(restarted.returncode > 0,
            f"restart with {failure} config did not reject startup: {restarted.stdout}")
    require(firewall() == baseline,
            f"restart with {failure} config left stale routing: {restarted.stdout}")
    for path in (PID_FILE, RECEIPT):
        require(not path.exists(), f"{failure} config recovery retained owned state: {path}")
    exchange("selected.test", CLIENT, f"direct after rejected {failure}-config restart")
    print(f"PASS rejected {failure} config after recovering predecessor firewall state", flush=True)


def qualify_output_drift(binary, daemon, env, chain, baseline, drift):
    if drift == "dormant":
        # All iptables rules and members stay in place. Only the native
        # hooks change, so an iptables-only readback would look healthy.
        installed = firewall()
        try:
            run("nft", "-f", "-", input="add table ip nat { flags dormant; }\n")
            require(firewall() == installed, "dormant flag changed the iptables view")
            exchange("selected.test", CLIENT, "dormant NAT hooks stop redirecting target traffic")
            status = json.loads(run(binary, "status", "--json", env=env))
            require(status["daemon_running"] and status["rules_active"] is False,
                    "status certified dormant hooks or lost the live listener")
            daemon.send_signal(signal.SIGHUP)
            require(daemon.wait(timeout=15) > 0, "reload accepted a dormant NAT table")
            require(firewall() == baseline and not RECEIPT.exists() and not PID_FILE.exists(),
                    "dormant routing cleanup changed foreign state or left owned resources")
            tables = json.loads(run("nft", "-j", "list", "tables"))["nftables"]
            require(any(table.get("family") == "ip" and table.get("name") == "nat"
                        and table.get("flags") in ("dormant", ["dormant"])
                        for table in (entry.get("table", {}) for entry in tables)),
                    "daemon reactivated the administrator's dormant NAT table")
        finally:
            # Restore only the fixture's flag, after checking the daemon left it alone.
            run("nft", "-f", "-", input="add table ip nat\n")
        print("PASS live dormant NAT detected with inactive hooks and foreign rules preserved",
              flush=True)
        return
    if drift == "changed-chain":
        # Stop the owner without cleanup, then make a legitimate independent
        # change underneath its still-valid marker. Recovery must immediately
        # detach the dead listener without destroying the added policy.
        daemon.kill()
        require(daemon.wait(timeout=5) == -signal.SIGKILL, "crash fixture did not stop the owner")
        foreign = ["-m", "comment", "--comment", "rp-preserve-during-recovery", "-j", "RETURN"]
        run("iptables", "-t", "nat", "-A", chain, *foreign)
        before = run("iptables", "-t", "nat", "-S", chain)
        rejected_command(binary, env, "cleanup-stale", "foreign rule in the owned chain")
        require(run("iptables", "-t", "nat", "-S", chain) == before and RECEIPT.exists(),
                "recovery erased a foreign rule or lost retry evidence")
        require(f"-A OUTPUT -j {chain}" not in run("iptables", "-t", "nat", "-S", "OUTPUT").splitlines(),
                "recovery still routes clients into the dead listener")
        exchange("selected.test", CLIENT, "direct while foreign policy is preserved")
        run("iptables", "-t", "nat", "-D", chain, *foreign)
        run(binary, "cleanup-stale", env=env)
        require(firewall() == baseline and not RECEIPT.exists() and not PID_FILE.exists(),
                "retry did not release the recovered generation")
        print("PASS crash recovery detached the dead listener and preserved foreign chain rules")
        return
    foreign_rule = None
    if drift == "preempted":
        run("iptables", "-t", "nat", "-I", "OUTPUT", "1", "-m", "comment",
            "--comment", "rp-foreign-preemption", "-j", "RETURN")
        foreign_rule = next(line for line in run("iptables", "-t", "nat", "-S", "OUTPUT").splitlines()
                            if line.startswith("-A OUTPUT "))
        # The owned jump still exists, but a real client now bypasses it. Status
        # must reject this shape even before a reload or refresh notices drift.
        run("iptables", "-t", "nat", "-C", "OUTPUT", "-j", chain)
        exchange("selected.test", CLIENT, "foreign OUTPUT RETURN bypasses the existing owned jump")
    else:
        run("iptables", "-t", "nat", "-A", "OUTPUT", "-j", chain)

    if drift == "preempted":
        status = json.loads(run(binary, "status", "--json", env=env))
        require(status["rules_active"] is False, f"status accepted {drift} OUTPUT routing")
        require(daemon.poll() is None, "daemon exited before the requested drift verification")
        daemon.send_signal(signal.SIGHUP)
    # The duplicate case receives no signal or config edit: periodic refresh
    # must detect drift even when every DNS answer and exclusion is unchanged.
    exit_status = daemon.wait(timeout=15)
    require(exit_status > 0, f"{drift} routing drift did not cause a failure exit: {exit_status}")
    rules, members = firewall()
    if foreign_rule is not None:
        lines = rules.splitlines()
        require(lines.count(foreign_rule) == 1, "daemon changed the preempting foreign rule")
        lines.remove(foreign_rule)
        require(lines == baseline[0].splitlines() and members == baseline[1],
                "drift cleanup changed foreign state or left owned resources")
        # This fixture owns the fault injection. The daemon must leave it alone;
        # remove it explicitly only after verifying that preservation above.
        run("iptables", "-t", "nat", "-D", "OUTPUT", "-m", "comment",
            "--comment", "rp-foreign-preemption", "-j", "RETURN")
    require(firewall() == baseline, f"{drift} cleanup did not remove every owned jump and set")
    for path in (PID_FILE, RECEIPT):
        require(not path.exists(), f"{drift} cleanup retained owned state: {path}")
    exchange("selected.test", CLIENT, f"direct after {drift} routing cleanup")
    print(f"PASS fatal {drift} OUTPUT drift detected with foreign policies preserved", flush=True)


def qualify_target_withdrawal(binary, daemon, env, log, ipset, expected):
    observed = {}

    def applied_sources(names, after=0):
        report = json.loads(run(binary, "targets", "routes", "--json", env=env))
        if not report["inventory_available"] or report["routing_generation"] <= after:
            return False
        sources = {source["source"]: source for source in report["sources"]
                   if source["kind"] == "dns"}
        if sources.keys() != names:
            return False
        observed.update(report=report, sources=sources)
        return True

    wait_for(daemon, "partial target generation with an IPv6-only source",
             lambda: applied_sources({"dns:selected.test", "dns:unresolved.test"}))
    pending = observed["sources"]["dns:unresolved.test"]
    require(pending["entries"] == [] and pending["stale"] is True
            and pending["last_success_at"] is None,
            f"IPv6-only source unexpectedly had usable IPv4 coverage: {pending}")
    before_generation = observed["report"]["routing_generation"]
    before_requests = log.read_text().splitlines()

    removed = json.loads(run(binary, "targets", "remove", "selected.test", env=env))
    require(removed == {"ok": True, "removed": True, "domain": "selected.test"},
            f"target removal was not accepted: {removed}")
    wait_for(daemon, "withdrawal of the last resolved target",
             lambda: applied_sources({"dns:unresolved.test"}, before_generation))
    require(not any(line.startswith(f"add {ipset} ")
                    for line in run("ipset", "save", ipset).splitlines()),
            "withdrawn target remains in the live IPv4 routing set")
    exchange("selected.test", CLIENT, "removed target stays direct while another target is unresolved")
    exchange("shared.test", CLIENT, "shared address is withdrawn with its last resolved source")
    require(log.read_text().splitlines() == before_requests,
            "withdrawn address still established an upstream tunnel")

    # Reconcile again while the only remaining domain is still IPv6-only.
    # A repeated failure must neither resurrect withdrawn routes nor reject
    # the intentionally empty generation as an unusable startup.
    before_generation = observed["report"]["routing_generation"]
    reload_result = json.loads(run(binary, "reload", env=env))
    require(reload_result.get("signal_sent") is True
            and reload_result.get("pid") == daemon.pid,
            f"reload did not acknowledge the running daemon: {reload_result}")
    wait_for(daemon, "refresh of the intentionally empty target generation",
             lambda: applied_sources({"dns:unresolved.test"}, before_generation))
    require(not any(line.startswith(f"add {ipset} ")
                    for line in run("ipset", "save", ipset).splitlines()),
            "repeated refresh revived a withdrawn target")
    exchange("selected.test", CLIENT, "withdrawal survives repeated reconciliation")
    require(log.read_text().splitlines() == before_requests,
            "repeated refresh unexpectedly tunneled the withdrawn target")

    # Restore the original target generation before the independent crash
    # control compares its original kernel snapshot and recovery receipt.
    before_generation = observed["report"]["routing_generation"]
    run(binary, "targets", "add", "selected.test", env=env)
    run(binary, "targets", "remove", "unresolved.test", env=env)
    wait_for(daemon, "restored target routing after withdrawal",
             lambda: applied_sources({"dns:selected.test"}, before_generation))
    run("ipset", "test", ipset, TARGET)
    exchange("selected.test", UPSTREAM, "target forwarding recovers after explicit re-add")
    require(log.read_text().splitlines() == before_requests + [expected],
            "restored target did not establish exactly one upstream tunnel")
    print("PASS explicit target withdrawal, empty refresh, and re-add through the production daemon",
          flush=True)


def qualify_rejected_reload(binary, daemon, env, log, ipset):
    """A rejected candidate must not freeze DNS or replace the active generation."""
    hosts = WORK / "hosts"
    original = hosts.read_text()
    config = Path(env["RUST_PROXY_CONFIG"])
    requests = log.read_text().splitlines()

    def applied():
        report = json.loads(run(binary, "status", "--json", env=env))
        return report["daemon"]["snapshot"]["applied"]

    try:
        # The new target exists, but only in IPv6. The request passes
        # configuration validation and fails during route publication.
        request = config.read_text().replace("selected.test", "unresolved.test")
        config.write_text(request)
        daemon.send_signal(signal.SIGHUP)
        wait_for(daemon, "rejection of IPv6-only replacement",
                 lambda: applied()["last_reload_result"] == "rejected")
        before = applied()
        run("ipset", "test", ipset, TARGET)

        # Change only the resolver fixture. No new watcher event or signal.
        moved = original.replace(f"{TARGET} selected.test shared.test",
                                 f"{TARGET} shared.test\n{CONTROL} selected.test")
        hosts.write_text(moved)

        def routed(name, address):
            report = json.loads(run(binary, "targets", "routes", "--json", env=env))
            return (report["inventory_available"]
                    and report["routing_generation"] > before["routing_generation"]
                    and {s["source"]: s["entries"] for s in report["sources"]
                         if s["kind"] == "dns"} == {f"dns:{name}": [address]})

        wait_for(daemon, "DNS refresh of the retained configuration",
                 lambda: routed("selected.test", CONTROL))
        during = applied()
        require(during["config_generation"] == before["config_generation"]
                and during["last_reload_result"] == "rejected",
                "ordinary DNS refresh incorrectly acknowledged the rejected configuration")
        run("ipset", "test", ipset, CONTROL)
        exchange(TARGET, CLIENT, "old address withdrawn after reload rejection")
        exchange(CONTROL, UPSTREAM, "refreshed address tunnels while the edit is rejected")

        # The same pending request must take effect as soon as it gains IPv4
        # coverage, without a second configuration save or SIGHUP.
        hosts.write_text(moved.replace("2001:db8::1 unresolved.test", f"{TARGET} unresolved.test"))
        wait_for(daemon, "automatic retry of the pending configuration",
                 lambda: routed("unresolved.test", TARGET))
        after = applied()
        require(after["config_generation"] > before["config_generation"]
                and after["last_reload_result"] == "applied" and config.read_text() == request,
                "recovered candidate was not published intact")
        exchange(CONTROL, CLIENT, "previously applied address released on recovery")
        exchange(TARGET, UPSTREAM, "pending target tunnels after resolver recovery")
        require(log.read_text().splitlines() == requests + [
            f"CONNECT {address}:{ORIGIN_PORT} HTTP/1.1" for address in (CONTROL, TARGET)
        ], "unexpected tunnel destinations across rejected reload and recovery")
    finally:
        hosts.write_text(original)


def qualify_daemon(binary, env, log, resources, baseline, stop_signal,
                   scenario=None, output_drift=None, verify_target_withdrawal=False,
                   command_prefix=(), expected_uid=0, verify_operator=False, post_stop=None):
    chain, ipset, listen_port = resources
    scenario = scenario or chain
    # Exercise normal custom-domain onboarding, including the canonical name
    # that reaches DNS and the absence of an inferred provider.
    added = json.loads(run(binary, "targets", "add", "Selected.Test.", env=env))
    require(added == {"ok": True, "added": True, "domain": "selected.test", "provider": None},
            f"unexpected custom-domain registration: {added}")
    if verify_target_withdrawal:
        run(binary, "targets", "add", "unresolved.test", env=env)
    previous_requests = log.read_text().splitlines()
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as manager, \
            (WORK / f"{scenario}.log").open("w+") as daemon_log:
        notify_path = str(WORK / f"{scenario}.notify")
        manager.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        manager.bind(notify_path)
        manager.settimeout(15)
        with subprocess.Popen([*command_prefix, binary, "daemon"],
                              env=dict(env, NOTIFY_SOCKET=notify_path),
                              stdout=daemon_log,
                              stderr=subprocess.STDOUT) as daemon:
            try:
                def ready():
                    observation = json.loads(run(binary, "status", "--json", env=env))
                    return (observation["daemon_running"] and observation["rules_active"]
                            and observation["daemon"]["snapshot"]["identity"]["pid"] == daemon.pid)

                # A real manager receives the sender's kernel credentials. Check
                # readiness immediately at notification, without a polling grace.
                cred_size = struct.calcsize("3i")
                message, controls, flags, _ = manager.recvmsg(256, socket.CMSG_SPACE(cred_size))
                senders = [struct.unpack("3i", value) for level, kind, value in controls
                           if (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS)]
                require(message == b"READY=1" and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                        and len(senders) == 1 and senders[0][:2] == (daemon.pid, expected_uid),
                        f"unexpected service notification {message!r} from {senders}")
                require(ready(), "daemon announced readiness before its listener or routes were ready")
                print(f"PASS service readiness from PID {daemon.pid} with live routing", flush=True)
                rules, members = firewall()
                print(rules, members, sep="\n", flush=True)
                require(rules.splitlines().count(f"-A OUTPUT -j {chain}") == 1,
                        f"expected exactly one OUTPUT jump to {chain}")
                output_rules = [line for line in rules.splitlines() if line.startswith("-A OUTPUT ")]
                require(output_rules[0] == f"-A OUTPUT -j {chain}",
                        "owned OUTPUT jump did not precede foreign policies")
                require(all(line in rules.splitlines() for line in baseline[0].splitlines())
                        and all(line in members.splitlines() for line in baseline[1].splitlines()),
                        "foreign rules or set members changed during startup")
                set_names = {line.split()[1] for line in members.splitlines()
                             if line.startswith("create ")}
                require({ipset, ipset + "_tmp"} <= set_names, "owned routing set missing")
                run("ipset", "test", ipset, TARGET)
                run("iptables", "-t", "nat", "-C", chain, "-p", "tcp", "-m", "set",
                    "--match-set", ipset, "dst", "-j", "REDIRECT", "--to-ports", str(listen_port))
                receipt_bytes = RECEIPT.read_bytes()
                receipt = json.loads(receipt_bytes)
                receipt_metadata = RECEIPT.stat()
                require((receipt_metadata.st_uid, receipt_metadata.st_gid,
                         receipt_metadata.st_mode & 0o777) == (0, 0, 0o600),
                        "privileged receipt did not remain root:root and private through checkpoints")
                require(int(PID_FILE.read_text()) == receipt["identity"]["pid"] == daemon.pid
                        and Path(receipt["config_path"]) == Path(env["RUST_PROXY_CONFIG"])
                        and (receipt["chain_name"], receipt["ipset_name"], receipt["listen_port"])
                        == resources, "PID or firewall receipt disagrees with running generation")
                if post_stop is not None:
                    command, post_env = post_stop
                    rejected = subprocess.run([*command_prefix, *command], env=post_env,
                                              text=True, stdout=subprocess.PIPE,
                                              stderr=subprocess.STDOUT, timeout=10)
                    require(rejected.returncode > 0 and RECEIPT.read_bytes() == receipt_bytes
                            and int(PID_FILE.read_text()) == daemon.pid
                            and firewall() == (rules, members),
                            "generated post-stop altered a live daemon's ownership or routing")
                    print("PASS generated post-stop refuses a live owner without mutation",
                          flush=True)
                if expected_uid != 0:
                    credentials = dict(line.split(":", 1) for line in
                                       Path(f"/proc/{daemon.pid}/status").read_text().splitlines())
                    require(all(int(uid) == expected_uid for uid in credentials["Uid"].split()),
                            "service fixture did not change all real/effective/saved filesystem UIDs")
                    for name in ("CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd"):
                        require(int(credentials[name], 16) == SERVICE_CAP_BITS,
                                f"service has unexpected {name}: {credentials[name]}")
                    require(int(credentials["NoNewPrivs"]) == 1,
                            "custom-user fixture did not enforce NoNewPrivileges")
                    # Both root and the custom identity must refuse a live owner.
                    for prefix in ((), command_prefix):
                        for command in ("daemon", "cleanup-stale"):
                            contender = subprocess.run([*prefix, binary, command], env=env,
                                                       text=True, stdout=subprocess.PIPE,
                                                       stderr=subprocess.STDOUT, timeout=10)
                            require(contender.returncode > 0,
                                    f"live cross-UID {command} unexpectedly succeeded")
                            require(RECEIPT.read_bytes() == receipt_bytes
                                    and firewall() == (rules, members),
                                    f"live cross-UID {command} changed ownership or routing")
                    print("PASS exact ambient service capabilities and live cross-UID exclusion",
                          flush=True)
                if verify_operator:
                    operator_files(env, require_state=False)
                    # Read as the actual operator with no capabilities. A
                    # readable snapshot does not imply permission to inspect
                    # another UID's /proc descriptors for live socket ownership.
                    observed = json.loads(run(*service_credentials((), uid=OPERATOR_UID),
                                              sys.executable, "-c",
                                              "import json,sys; print(json.dumps(json.load(open(sys.argv[1]))))",
                                              str(Path(env["RUST_PROXY_STATE_DIR"]) / "runtime.json")))
                    require(observed["identity"]["pid"] == daemon.pid,
                            "operator cannot read its own private state after service publication")
                    operator_prefix = service_credentials((), uid=OPERATOR_UID)
                    status = json.loads(run(*operator_prefix, binary, "status", "--json", env=env))
                    require(status["daemon"]["status"] == "permission_limited"
                            and status["daemon"]["snapshot"]["identity"]["pid"] == daemon.pid
                            and status["daemon"]["age_ms"] <= 5000,
                            "ordinary operator lost the fresh published observation")
                    require(status["daemon_running"] is False
                            and status["applied_proxy"] is None
                            and status["effective_proxy"] is None
                            and status["proxy_health_source"] == "persisted_history",
                            "permission-limited observation was promoted to verified live state")
                    reload = subprocess.run([*operator_prefix, binary, "reload"],
                                            env=env, text=True, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, timeout=10)
                    require(reload.returncode > 0 and
                            json.loads(reload.stdout)["signal_sent"] is False,
                            "unverified listener observation authorized a reload")
                if resources == RESTART:
                    old_chain, old_set, _ = FIRST
                    require(old_chain not in rules.split()
                            and {old_set, old_set + "_tmp"}.isdisjoint(set_names),
                            "replacement left predecessor firewall objects behind")
                    print("PASS replacement recovered the old chain and both sets before traffic")
                # A direct localhost readiness probe must never become a
                # CONNECT to the listener's own address.
                with socket.create_connection(("127.0.0.1", listen_port), timeout=4) as probe:
                    require(probe.recv(1) == b"", "unexpected data on a non-redirected connection")
                exchange("selected.test", UPSTREAM, "target through CONNECT")
                exchange("shared.test", UPSTREAM, "unlisted hostname sharing the target address")
                exchange("unlisted.test", CLIENT, "distinct unlisted address stays direct")
                expected = f"CONNECT {TARGET}:{ORIGIN_PORT} HTTP/1.1"
                require(log.read_text().splitlines() == previous_requests + [expected, expected],
                        f"unexpected CONNECT authorities: {log.read_text()!r}")
                print(f"PASS original destination: peer received {expected} twice")
                if verify_target_withdrawal:
                    qualify_target_withdrawal(binary, daemon, env, log, ipset, expected)
                if scenario == "rejected-reload":
                    qualify_rejected_reload(binary, daemon, env, log, ipset)
                if resources == RESTART:
                    qualify_direct_recovery(binary, daemon, env, log, chain, expected)
                if output_drift is not None:
                    qualify_output_drift(binary, daemon, env, chain, baseline, output_drift)
                    return
                daemon.send_signal(stop_signal)
                status = daemon.wait(timeout=15)
                if stop_signal == signal.SIGKILL:
                    require(status == -signal.SIGKILL, f"unexpected crash status {status}")
                    require(int(PID_FILE.read_text()) == daemon.pid
                            and RECEIPT.read_bytes() == receipt_bytes,
                            "crash did not preserve the old ownership evidence")
                    require(firewall() == (rules, members),
                            "crash control did not retain the original NAT and set contents")
                    print(f"PASS SIGKILL left PID {daemon.pid}, receipt and old routing in place")
                else:
                    require(status == 0, f"graceful termination returned {status}")
            finally:
                if daemon.poll() is None:
                    daemon.kill()
                    daemon.wait(timeout=3)
                if sys.exc_info()[0]:
                    daemon_log.seek(0)
                    print(daemon_log.read(), file=sys.stderr)


def main():
    if Path(sys.argv[0]).name in ("nft", "iptables-restore"):
        return acquisition_wrapper()
    if sys.argv[1:2] == ["--peer"]:
        asyncio.run(peer(*map(Path, sys.argv[2:])))
        return 0
    if sys.argv[1:2] == ["--isolated"] and len(sys.argv) == 6:
        return isolated(sys.argv[2], list(map(int, sys.argv[3:])))
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} /path/to/built/rust_proxy", file=sys.stderr)
        return 2
    if sys.platform != "linux" or os.geteuid() != 0:
        return unavailable("requires Linux root with namespace and firewall capabilities")
    for tool in ("unshare", "mount", "ip", "iptables", "iptables-restore", "iptables-save", "ipset",
                 "setpriv", "openssl"):
        if not shutil.which(tool):
            return unavailable(f"missing {tool}")
    firewall_version = run("iptables", "--version").strip()
    if "(nf_tables)" in firewall_version and not shutil.which("nft"):
        return unavailable("the nf_tables backend requires nft for exclusive chain acquisition")
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    require(os.path.isfile(binary) and os.access(binary, os.X_OK), "binary must be executable")
    options = ["unshare", "--net", "--mount", "--propagation", "private",
               "--pid", "--fork", "--kill-child", "--mount-proc"]
    if subprocess.run(options + ["true"], timeout=5).returncode:
        return unavailable("cannot create disposable network, mount and PID namespaces")
    print(f"Linux {platform.release()}, {firewall_version}, "
          f"binary SHA256 {hashlib.sha256(Path(binary).read_bytes()).hexdigest()}", flush=True)
    fds = [os.open(f"/proc/self/ns/{ns}", os.O_RDONLY) for ns in ("mnt", "net", "pid")]
    try:
        return subprocess.run(options + [sys.executable, SCRIPT, "--isolated", binary,
                                         *map(str, fds)], pass_fds=fds, timeout=120).returncode
    finally:
        for fd in fds:
            os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
