#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Monitor active SSH tunnel_client sessions, key identity, and forwarded ports."""

import argparse
import datetime
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import time

AUTH_KEYS_PATH = "/home/tunnel_client/.ssh/authorized_keys"
STATE_DIR = "/var/lib/tunnel-monitor"
ACTIVE_PATH = os.path.join(STATE_DIR, "active.json")
EVENTS_PATH = os.path.join(STATE_DIR, "events.log")
RECONCILE_INTERVAL = 30.0
PORT_SAMPLE_INTERVAL = 3.0
SELECT_TIMEOUT = 3.0

ACCEPTED_RE = re.compile(
    r"^Accepted publickey for tunnel_client from (\S+) port (\d+) ssh\d+: (\S+) (\S+)$"
)
CLOSED_RE = re.compile(
    r"^pam_unix\(sshd:session\): session closed for user tunnel_client$"
)
KEYGEN_RE = re.compile(
    r"^(\d+)\s+(SHA256:\S+|MD5:\S+)\s+(.*?)\s+\(([^)]+)\)$"
)
SS_PID_RE = re.compile(r"pid=(\d+),")

_stop_requested = False
_auth_cache = {"sig": None, "map": {}}


def log(msg):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sys.stderr.write("[{}] {}\n".format(ts, msg))
    sys.stderr.flush()


def handle_signal(signum, _frame):
    global _stop_requested
    _stop_requested = True
    log("Received signal {}, shutting down...".format(signum))


def format_ts(epoch):
    return datetime.datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")


def format_duration(seconds):
    total = max(0, int(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return "{}d{}h{}m".format(days, hours, minutes)
    if hours > 0:
        return "{}h{}m".format(hours, minutes)
    if minutes > 0:
        return "{}m{}s".format(minutes, secs)
    return "{}s".format(secs)


def load_authorized_keys_map(path=AUTH_KEYS_PATH):
    try:
        st = os.stat(path)
        sig = (st.st_mtime, st.st_size)
    except OSError as exc:
        log("Failed to stat {}: {}".format(path, exc))
        return _auth_cache["map"]

    if sig == _auth_cache["sig"]:
        return _auth_cache["map"]

    fp_map = {}
    pending_comments = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError as exc:
        log("Failed to read {}: {}".format(path, exc))
        return _auth_cache["map"]

    for raw in lines:
        line = raw.strip()
        if not line:
            pending_comments = []
            continue
        if line.startswith("#"):
            text = line.lstrip("#").strip()
            if text:
                pending_comments.append(text)
            continue

        label_from_comment = " / ".join(pending_comments).strip()
        pending_comments = []

        try:
            proc = subprocess.run(
                ["ssh-keygen", "-lf", "-"],
                input=line + "\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=5,
            )
        except Exception as exc:
            log("ssh-keygen error: {}".format(exc))
            continue

        if proc.returncode != 0:
            continue

        for out_line in proc.stdout.splitlines():
            m = KEYGEN_RE.match(out_line.strip())
            if not m:
                continue
            _bits, fp, key_comment, key_type = m.groups()
            key_comment = key_comment.strip()
            if key_comment == "no comment":
                key_comment = ""
            label = label_from_comment or key_comment or fp
            fp_map[fp] = {
                "label": label,
                "key_comment": key_comment,
                "key_type": key_type,
            }

    _auth_cache["sig"] = sig
    _auth_cache["map"] = fp_map
    log("Loaded {} SSH key(s) from {}".format(len(fp_map), path))
    return fp_map


def scan_tunnel_procs():
    priv_pids = set()
    children = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return priv_pids, children

    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open("/proc/{}/cmdline".format(pid), "rb") as f:
                raw = f.read()
        except OSError:
            continue
        cmdline = raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        if cmdline == "sshd: tunnel_client [priv]":
            priv_pids.add(pid)
        elif cmdline == "sshd: tunnel_client":
            try:
                with open("/proc/{}/status".format(pid), "r", encoding="utf-8", errors="replace") as sf:
                    for line in sf:
                        if line.startswith("PPid:"):
                            ppid = int(line.split(":", 1)[1].strip())
                            children[ppid] = pid
                            break
            except (OSError, ValueError):
                continue

    return priv_pids, children


def proc_start_epoch(pid):
    try:
        with open("/proc/{}/stat".format(pid), "r", encoding="utf-8") as f:
            data = f.read()
        rparen = data.rfind(")")
        fields = data[rparen + 2:].split()
        starttime_ticks = int(fields[19])
        clk_tck = os.sysconf("SC_CLK_TCK")
        btime = 0
        with open("/proc/stat", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("btime "):
                    btime = int(line.split()[1])
                    break
        if btime > 0 and clk_tck > 0:
            return btime + (starttime_ticks / float(clk_tck))
    except Exception:
        pass
    return time.time()


def get_ssh_peer_from_ss(priv_pid):
    target_tag = "pid={},".format(priv_pid)
    try:
        proc = subprocess.run(
            ["ss", "-tnp", "sport", "=", ":22"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=5,
        )
    except Exception:
        return None, None
    if proc.returncode != 0:
        return None, None
    for line in proc.stdout.splitlines():
        if target_tag not in line:
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        peer = parts[4]
        if peer.startswith("[") and "]:" in peer:
            ip, port = peer[1:].rsplit("]:", 1)
            return ip, int(port) if port.isdigit() else 0
        if ":" in peer:
            ip, port = peer.rsplit(":", 1)
            return ip, int(port) if port.isdigit() else 0
    return None, None


def get_forwarded_ports_by_pid():
    ports = {}
    try:
        proc = subprocess.run(
            ["ss", "-tnp"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=5,
        )
    except Exception:
        return ports
    if proc.returncode != 0:
        return ports

    for line in proc.stdout.splitlines():
        if '"sshd"' not in line:
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        peer = parts[4]
        if not (peer.startswith("127.0.0.1:") or peer.startswith("[::1]:")):
            continue
        port = peer.rsplit(":", 1)[-1]
        if not port.isdigit():
            continue
        for m in SS_PID_RE.finditer(line):
            pid = int(m.group(1))
            ports.setdefault(pid, set()).add(int(port))
    return ports


def sample_forwarded_ports(active):
    if not active:
        return False

    need_children = any(not rec.get("child_pid") for rec in active.values())
    children = scan_tunnel_procs()[1] if need_children else {}
    ports_by_pid = get_forwarded_ports_by_pid()
    changed = False

    for pid_str, rec in active.items():
        pid = int(pid_str)
        child_pid = rec.get("child_pid")
        if not child_pid and pid in children:
            child_pid = children[pid]
            rec["child_pid"] = child_pid
            changed = True
        if not child_pid:
            continue

        current = ports_by_pid.get(child_pid, set())
        seen = set(int(p) for p in rec.get("seen_ports", []) if str(p).isdigit())
        if current and not current.issubset(seen):
            seen.update(current)
            rec["seen_ports"] = sorted(seen)
            changed = True
        elif "seen_ports" not in rec:
            rec["seen_ports"] = sorted(seen)
            changed = True

    if changed:
        save_active(active)
    return changed


def backfill_from_journal(pid):
    try:
        proc = subprocess.run(
            ["journalctl", "_PID={}".format(pid), "-t", "sshd", "-o", "json", "--no-pager"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=10,
        )
    except Exception as exc:
        log("journalctl backfill failed for PID {}: {}".format(pid, exc))
        return None

    if proc.returncode != 0:
        return None

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        msg = obj.get("MESSAGE", "")
        m = ACCEPTED_RE.match(msg)
        if not m:
            continue
        ip, port, key_type, fp = m.groups()
        ts_us = obj.get("__REALTIME_TIMESTAMP")
        connected_ts = int(ts_us) / 1000000.0 if ts_us else proc_start_epoch(pid)
        return {
            "source_ip": ip,
            "source_port": int(port),
            "key_type": key_type,
            "fingerprint": fp,
            "connected_ts": connected_ts,
        }
    return None


def ensure_state_dir():
    if not os.path.isdir(STATE_DIR):
        os.makedirs(STATE_DIR, mode=0o750)
    else:
        os.chmod(STATE_DIR, 0o750)


def load_active():
    if not os.path.exists(ACTIVE_PATH):
        return {}
    try:
        with open(ACTIVE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception as exc:
        log("Failed to load {}: {}".format(ACTIVE_PATH, exc))
    return {}


def save_active(active):
    ensure_state_dir()
    fd, tmp_path = tempfile.mkstemp(prefix=".active.", suffix=".tmp", dir=STATE_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(active, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
        os.chmod(tmp_path, 0o640)
        os.replace(tmp_path, ACTIVE_PATH)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def format_event_line(event_type, pid, rec, reason="", duration_sec=None, event_ts=None):
    ts = format_ts(event_ts if event_ts is not None else time.time())
    label = rec.get("label") or rec.get("key_comment") or "unknown"
    ip = rec.get("source_ip") or "unknown"
    port = rec.get("source_port") or 0
    fp = rec.get("fingerprint") or "unknown"
    key_comment = rec.get("key_comment") or ""
    seen_ports = sorted(set(int(p) for p in rec.get("seen_ports", []) if str(p).isdigit()))

    parts = [
        ts,
        event_type,
        "pid={}".format(pid),
        "label={}".format(label),
        "peer={}:{}".format(ip, port),
        "fp={}".format(fp),
    ]
    if key_comment:
        parts.append("comment={}".format(key_comment))
    if duration_sec is not None:
        parts.append("duration={}".format(format_duration(duration_sec)))
    if event_type == "DISCONNECT":
        parts.append("ports={}".format(",".join(str(p) for p in seen_ports) if seen_ports else "-"))
    if reason:
        parts.append("reason={}".format(reason))
    return "\t".join(parts) + "\n"


def append_event(event_type, pid, rec, reason="", duration_sec=None, event_ts=None):
    ensure_state_dir()
    line = format_event_line(event_type, pid, rec, reason=reason, duration_sec=duration_sec, event_ts=event_ts)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    fd = os.open(EVENTS_PATH, flags, 0o640)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


def enrich_record(rec, fp_map):
    fp = rec.get("fingerprint", "unknown")
    info = fp_map.get(fp)
    if info:
        rec["label"] = info["label"]
        rec["key_comment"] = info["key_comment"]
        if not rec.get("key_type") or rec.get("key_type") == "unknown":
            rec["key_type"] = info["key_type"]
    else:
        if fp == "unknown":
            rec["label"] = "unknown(log_rotated)"
        elif not rec.get("label"):
            rec["label"] = fp
    return rec


def reconcile(active, is_startup=False):
    fp_map = load_authorized_keys_map()
    priv_pids, children = scan_tunnel_procs()
    ports_by_pid = get_forwarded_ports_by_pid() if priv_pids else {}
    changed = False

    # Prune dead PIDs
    for pid_str in list(active.keys()):
        try:
            pid = int(pid_str)
        except ValueError:
            active.pop(pid_str, None)
            changed = True
            continue
        if pid not in priv_pids:
            rec = active.pop(pid_str)
            dur = time.time() - float(rec.get("connected_ts", time.time()))
            append_event("DISCONNECT", pid, rec, reason="process_exited", duration_sec=dur)
            log("Pruned exited PID {} ({})".format(pid, rec.get("label", "unknown")))
            changed = True

    # Update child_pid, seen_ports, and refresh labels for tracked PIDs
    for pid_str, rec in active.items():
        pid = int(pid_str)
        child_pid = children.get(pid)
        if rec.get("child_pid") != child_pid:
            rec["child_pid"] = child_pid
            changed = True
        if child_pid:
            seen = set(int(p) for p in rec.get("seen_ports", []) if str(p).isdigit())
            current = ports_by_pid.get(child_pid, set())
            if current and not current.issubset(seen):
                seen.update(current)
                rec["seen_ports"] = sorted(seen)
                changed = True
            elif "seen_ports" not in rec:
                rec["seen_ports"] = sorted(seen)
                changed = True
        old_label = rec.get("label")
        enrich_record(rec, fp_map)
        if rec.get("label") != old_label:
            changed = True

    # Backfill untracked live PIDs
    for pid in sorted(priv_pids):
        pid_str = str(pid)
        if pid_str in active:
            continue
        child_pid = children.get(pid)
        seen_ports = sorted(ports_by_pid.get(child_pid, set())) if child_pid else []
        info = backfill_from_journal(pid)
        if info:
            rec = {
                "pid": pid,
                "child_pid": child_pid,
                "source_ip": info["source_ip"],
                "source_port": info["source_port"],
                "key_type": info["key_type"],
                "fingerprint": info["fingerprint"],
                "connected_ts": info["connected_ts"],
                "connected_at": format_ts(info["connected_ts"]),
                "seen_ports": seen_ports,
                "source": "journal_backfill",
            }
            enrich_record(rec, fp_map)
            active[pid_str] = rec
            reason = "startup_backfill" if is_startup else "reconcile_backfill"
            append_event("CONNECT", pid, rec, reason=reason, event_ts=info["connected_ts"])
            log("Backfilled PID {} -> {} ({}:{})".format(
                pid, rec["label"], rec["source_ip"], rec["source_port"]
            ))
        else:
            ip, port = get_ssh_peer_from_ss(pid)
            start_ts = proc_start_epoch(pid)
            rec = {
                "pid": pid,
                "child_pid": child_pid,
                "source_ip": ip or "unknown",
                "source_port": port or 0,
                "key_type": "unknown",
                "fingerprint": "unknown",
                "connected_ts": start_ts,
                "connected_at": format_ts(start_ts),
                "seen_ports": seen_ports,
                "source": "proc_only",
            }
            enrich_record(rec, fp_map)
            active[pid_str] = rec
            reason = "startup_no_log" if is_startup else "reconcile_no_log"
            append_event("CONNECT", pid, rec, reason=reason, event_ts=start_ts)
            log("Tracked PID {} without auth log ({}:{})".format(
                pid, rec["source_ip"], rec["source_port"]
            ))
        changed = True

    if changed or is_startup:
        save_active(active)


def handle_journal_line(line, active):
    line = line.strip()
    if not line:
        return
    try:
        obj = json.loads(line)
    except ValueError:
        return

    msg = obj.get("MESSAGE", "")
    pid_raw = obj.get("_PID")
    if not pid_raw or not str(pid_raw).isdigit():
        return
    pid = int(pid_raw)
    pid_str = str(pid)

    m = ACCEPTED_RE.match(msg)
    if m:
        ip, port, key_type, fp = m.groups()
        ts_us = obj.get("__REALTIME_TIMESTAMP")
        connected_ts = int(ts_us) / 1000000.0 if ts_us else time.time()
        fp_map = load_authorized_keys_map()
        _, children = scan_tunnel_procs()
        is_new = pid_str not in active
        rec = {
            "pid": pid,
            "child_pid": children.get(pid),
            "source_ip": ip,
            "source_port": int(port),
            "key_type": key_type,
            "fingerprint": fp,
            "connected_ts": connected_ts,
            "connected_at": format_ts(connected_ts),
            "seen_ports": [],
            "source": "live",
        }
        enrich_record(rec, fp_map)
        active[pid_str] = rec
        save_active(active)
        if is_new:
            append_event("CONNECT", pid, rec, event_ts=connected_ts)
            log("CONNECT PID {} -> {} ({}:{}, {})".format(
                pid, rec["label"], ip, port, fp
            ))
        return

    if CLOSED_RE.match(msg):
        if pid_str in active:
            rec = active.pop(pid_str)
            save_active(active)
            ts_us = obj.get("__REALTIME_TIMESTAMP")
            end_ts = int(ts_us) / 1000000.0 if ts_us else time.time()
            dur = end_ts - float(rec.get("connected_ts", end_ts))
            append_event(
                "DISCONNECT", pid, rec, reason="session_closed",
                duration_sec=dur, event_ts=end_ts
            )
            log("DISCONNECT PID {} -> {} (duration {}, ports={})".format(
                pid, rec.get("label", "unknown"), format_duration(dur),
                ",".join(str(p) for p in rec.get("seen_ports", [])) or "-"
            ))


def rebuild_history_from_journal():
    ensure_state_dir()
    fp_map = load_authorized_keys_map()
    proc = subprocess.run(
        ["journalctl", "-t", "sshd", "-o", "json", "--no-pager"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    if proc.returncode != 0:
        raise SystemExit("journalctl failed: {}".format(proc.stderr))

    sessions = {}
    lines = []
    for raw in proc.stdout.splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except ValueError:
            continue
        msg = obj.get("MESSAGE", "")
        pid_raw = obj.get("_PID")
        if not pid_raw or not str(pid_raw).isdigit():
            continue
        pid = int(pid_raw)
        ts_us = obj.get("__REALTIME_TIMESTAMP")
        ts = int(ts_us) / 1000000.0 if ts_us else time.time()

        m = ACCEPTED_RE.match(msg)
        if m:
            ip, port, key_type, fp = m.groups()
            rec = {
                "pid": pid,
                "source_ip": ip,
                "source_port": int(port),
                "key_type": key_type,
                "fingerprint": fp,
                "connected_ts": ts,
                "seen_ports": [],
            }
            enrich_record(rec, fp_map)
            sessions[pid] = rec
            lines.append(format_event_line(
                "CONNECT", pid, rec, reason="journal_history", event_ts=ts
            ))
            continue

        if CLOSED_RE.match(msg):
            rec = sessions.pop(pid, None)
            if rec:
                dur = ts - float(rec.get("connected_ts", ts))
                lines.append(format_event_line(
                    "DISCONNECT", pid, rec, reason="journal_history",
                    duration_sec=dur, event_ts=ts
                ))

    fd, tmp_path = tempfile.mkstemp(prefix=".events.", suffix=".tmp", dir=STATE_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.writelines(lines)
        os.chmod(tmp_path, 0o640)
        os.replace(tmp_path, EVENTS_PATH)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    print("Rebuilt {} with {} event(s) from journald.".format(EVENTS_PATH, len(lines)))


def main():
    parser = argparse.ArgumentParser(description="Monitor SSH tunnel_client sessions")
    parser.add_argument(
        "--rebuild-history",
        action="store_true",
        help="Rebuild events.log from existing journald sshd logs and exit",
    )
    args = parser.parse_args()

    if args.rebuild_history:
        rebuild_history_from_journal()
        return

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    ensure_state_dir()
    active = load_active()
    reconcile(active, is_startup=True)

    last_reconcile = time.time()
    last_port_sample = time.time()

    while not _stop_requested:
        cmd = ["journalctl", "-f", "-n", "0", "-o", "json", "-t", "sshd"]
        log("Starting journalctl stream...")
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=None,
                universal_newlines=True,
                bufsize=1,
            )
        except Exception as exc:
            log("Failed to spawn journalctl: {}".format(exc))
            time.sleep(3)
            continue

        try:
            while not _stop_requested:
                ready, _, _ = select.select([proc.stdout], [], [], SELECT_TIMEOUT)
                if ready:
                    line = proc.stdout.readline()
                    if not line:
                        log("journalctl stream ended (EOF), restarting...")
                        break
                    handle_journal_line(line, active)

                now = time.time()
                if now - last_port_sample >= PORT_SAMPLE_INTERVAL:
                    sample_forwarded_ports(active)
                    last_port_sample = now
                if now - last_reconcile >= RECONCILE_INTERVAL:
                    reconcile(active, is_startup=False)
                    last_reconcile = now
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        if not _stop_requested:
            time.sleep(2)
            reconcile(active, is_startup=False)
            last_reconcile = time.time()
            last_port_sample = time.time()

    save_active(active)
    log("Stopped cleanly.")


if __name__ == "__main__":
    main()
