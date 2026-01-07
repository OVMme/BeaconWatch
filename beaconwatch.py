#!/usr/bin/env python3
"""
BeaconWatch – Simple Beaconing Detection MVP

Monitors outgoing connections and tries to detect periodic "beacon" traffic
that might indicate C2 communication.

Requirements:
    pip install psutil

Note: On some systems you may need to run this script with elevated privileges
(Admin / sudo) to see all connections.
"""

import psutil
import time
import argparse
from collections import defaultdict
from statistics import mean
from datetime import datetime
import csv
import os
from typing import Dict, List, Tuple, Optional

ConnectionKey = Tuple[int, str, int]  # (pid, remote_ip, remote_port)


def safe_process_name(pid: int) -> str:
    """Return process name for PID, or placeholder on error."""
    if pid is None:
        return "unknown"
    try:
        proc = psutil.Process(pid)
        return proc.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "unknown"


def ensure_log_dir(path: str) -> None:
    """Ensure directory for log file exists."""
    directory = os.path.dirname(path)
    if directory and not os.path.exists(directory):
        os.makedirs(directory, exist_ok=True)


def log_event(
    log_path: str,
    timestamp: float,
    key: ConnectionKey,
    process_name: str,
) -> None:
    """Append a single connection event to CSV log file."""
    ensure_log_dir(log_path)
    file_exists = os.path.exists(log_path)
    with open(log_path, mode="a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(
                ["timestamp_iso", "timestamp_unix", "pid", "process", "remote_ip", "remote_port"]
            )
        writer.writerow(
            [
                datetime.fromtimestamp(timestamp).isoformat(),
                f"{timestamp:.3f}",
                key[0],
                process_name,
                key[1],
                key[2],
            ]
        )


def collect_events(
    poll_interval: float,
    duration: Optional[float],
    min_port: int = 1,
    log_path: Optional[str] = None,
) -> Tuple[Dict[ConnectionKey, List[float]], Dict[ConnectionKey, str]]:
    """
    Monitor network connections and collect timestamps for new outgoing connections.

    Returns:
        events: dict[(pid, ip, port)] -> list[timestamps]
        proc_names: dict[(pid, ip, port)] -> process_name
    """
    events: Dict[ConnectionKey, List[float]] = defaultdict(list)
    proc_names: Dict[ConnectionKey, str] = {}
    prev_keys: set[ConnectionKey] = set()

    start_time = time.time()

    print("[*] BeaconWatch is running...")
    print(f"    Poll interval : {poll_interval} seconds")
    if duration is not None:
        print(f"    Total runtime : {duration} seconds")
    else:
        print("    Total runtime : until manually stopped (Ctrl+C)")
    print("------------------------------------------------------")

    try:
        while True:
            now = time.time()
            if duration is not None and (now - start_time) >= duration:
                break

            current_keys: set[ConnectionKey] = set()

            try:
                conns = psutil.net_connections(kind="inet")
            except Exception as e:
                print(f"[!] Error reading connections: {e}")
                time.sleep(poll_interval)
                continue

            for conn in conns:
                raddr = conn.raddr
                if not raddr:
                    continue  
                if conn.pid is None:
                    continue  
                if hasattr(raddr, "port"):
                    remote_port = raddr.port
                    remote_ip = raddr.ip
                else:
                    remote_ip, remote_port = raddr
                if remote_port < min_port:
                    continue

                key: ConnectionKey = (conn.pid, remote_ip, remote_port)
                current_keys.add(key)


                if key not in prev_keys:
                    ts = now
                    events[key].append(ts)
                    if key not in proc_names:
                        proc_names[key] = safe_process_name(conn.pid)
                    if log_path:
                        log_event(log_path, ts, key, proc_names[key])

            prev_keys = current_keys
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print("\n[!] Stopped by user.")

    return events, proc_names


def analyze_beacons(
    events: Dict[ConnectionKey, List[float]],
    proc_names: Dict[ConnectionKey, str],
    min_events: int = 4,
    min_periodicity_score: float = 75.0,
) -> List[dict]:
    """
    Analyze collected timestamps to detect periodic beacon patterns.

    Returns:
        List of dicts with analysis results for suspicious keys.
    """
    findings = []

    for key, timestamps in events.items():
        if len(timestamps) < min_events:
            continue

        timestamps_sorted = sorted(timestamps)
        diffs = [
            timestamps_sorted[i + 1] - timestamps_sorted[i]
            for i in range(len(timestamps_sorted) - 1)
        ]
        if not diffs:
            continue

        avg_interval = mean(diffs)
        max_dev = max(abs(d - avg_interval) for d in diffs)
        jitter_ratio = max_dev / avg_interval if avg_interval > 0 else 0.0
        periodicity_score = (1.0 - min(jitter_ratio, 1.0)) * 100.0  

        if periodicity_score < min_periodicity_score:
            continue

        pid, remote_ip, remote_port = key
        process_name = proc_names.get(key, "unknown")
        event_count = len(timestamps)


        port_risk = 0
        common_ports_low_risk = {80, 443, 53, 123, 587, 25, 110, 143}
        if remote_port not in common_ports_low_risk:
            port_risk = 20

        count_risk = min(30, (event_count - min_events + 1) * 5)
        base_risk = periodicity_score * 0.6
        risk_score = min(100, int(base_risk + port_risk + count_risk))

        findings.append(
            {
                "pid": pid,
                "process": process_name,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "avg_interval": avg_interval,
                "periodicity_score": periodicity_score,
                "event_count": event_count,
                "risk_score": risk_score,
                "first_seen": min(timestamps_sorted),
                "last_seen": max(timestamps_sorted),
            }
        )

    findings.sort(key=lambda x: x["risk_score"], reverse=True)
    return findings


def print_report(findings: List[dict]) -> None:
    """Pretty-print suspicious beaconing findings."""
    if not findings:
        print("\n[+] No strong beaconing patterns detected based on current thresholds.")
        return

    print("\n==== BeaconWatch – Suspicious Beaconing Detected ====\n")
    for idx, f in enumerate(findings, 1):
        first_seen = datetime.fromtimestamp(f["first_seen"]).isoformat(sep=" ", timespec="seconds")
        last_seen = datetime.fromtimestamp(f["last_seen"]).isoformat(sep=" ", timespec="seconds")
        print(f"#{idx}")
        print(f"  Process     : {f['process']} (PID {f['pid']})")
        print(f"  Destination : {f['remote_ip']}:{f['remote_port']}")
        print(f"  Events      : {f['event_count']} connections")
        print(f"  Avg Interval: {f['avg_interval']:.2f} seconds")
        print(f"  Periodicity : {f['periodicity_score']:.1f} / 100")
        print(f"  Risk Score  : {f['risk_score']} / 100")
        print(f"  First Seen  : {first_seen}")
        print(f"  Last Seen   : {last_seen}")
        print("-" * 55)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="BeaconWatch – Simple C2 beaconing detection tool (MVP)."
    )
    parser.add_argument(
        "-i",
        "--interval",
        type=float,
        default=3.0,
        help="Polling interval in seconds (default: 3.0)",
    )
    parser.add_argument(
        "-d",
        "--duration",
        type=float,
        default=300.0,
        help="Total monitoring duration in seconds (default: 300 = 5 minutes). "
             "Use 0 for infinite until Ctrl+C.",
    )
    parser.add_argument(
        "-m",
        "--min-events",
        type=int,
        default=4,
        help="Minimum number of connection events required to analyze a flow (default: 4)",
    )
    parser.add_argument(
        "--periodicity",
        type=float,
        default=75.0,
        help="Minimum periodicity score (0–100) to flag as beaconing (default: 75)",
    )
    parser.add_argument(
        "--min-port",
        type=int,
        default=1,
        help="Minimum remote port to include (default: 1 – include all)",
    )
    parser.add_argument(
        "--log-file",
        type=str,
        default="reports/beaconwatch_log.csv",
        help="Path to CSV log file for raw events (default: reports/beaconwatch_log.csv)",
    )
    parser.add_argument(
        "--no-log",
        action="store_true",
        help="Disable writing CSV log file",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    duration = None if args.duration == 0 else args.duration
    log_path = None if args.no_log else args.log_file

    events, proc_names = collect_events(
        poll_interval=args.interval,
        duration=duration,
        min_port=args.min_port,
        log_path=log_path,
    )

    print("\n[*] Monitoring finished. Analyzing patterns...")
    findings = analyze_beacons(
        events,
        proc_names,
        min_events=args.min_events,
        min_periodicity_score=args.periodicity,
    )
    print_report(findings)


if __name__ == "__main__":
    main()