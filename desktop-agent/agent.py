#!/usr/bin/env python3
"""
AGESAPI Transparent Desktop Endpoint Monitoring Agent
Collects CPU, RAM, Disk, Network, and Top Process metrics with explicit user consent
and sends them to the AGESAPI backend over authenticated HTTPS/HTTP.
"""
import argparse
import os
import platform
import socket
import sys
import time
import psutil
import requests


def collect_metrics():
    cpu_percent = psutil.cpu_percent(interval=1)
    ram_percent = psutil.virtual_memory().percent
    disk_percent = psutil.disk_usage("/").percent
    net = psutil.net_io_counters()
    network_rx_kb = round(net.bytes_recv / 1024.0, 2)
    network_tx_kb = round(net.bytes_sent / 1024.0, 2)

    processes = []
    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        try:
            info = proc.info
            processes.append({
                "pid": info["pid"],
                "name": info["name"],
                "cpu_percent": round(info.get("cpu_percent") or 0.0, 2),
                "memory_percent": round(info.get("memory_percent") or 0.0, 2),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    processes.sort(key=lambda p: p["cpu_percent"], reverse=True)
    return {
        "os": f"{platform.system()} {platform.release()}",
        "hostname": socket.gethostname(),
        "cpu_percent": cpu_percent,
        "ram_percent": ram_percent,
        "disk_percent": disk_percent,
        "network_rx_kb": network_rx_kb,
        "network_tx_kb": network_tx_kb,
        "top_processes": processes[:10],
    }


def main():
    parser = argparse.ArgumentParser(description="AGESAPI Desktop Endpoint Monitoring Agent")
    parser.add_argument("--api-url", default=os.getenv("AGESAPI_URL", "http://localhost:5000/api"), help="Backend API base URL")
    parser.add_argument("--token", default=os.getenv("AGESAPI_AGENT_TOKEN", ""), help="Device Agent Token")
    parser.add_argument("--interval", type=int, default=10, help="Reporting interval in seconds")
    parser.add_argument("--once", action="store_true", help="Send one metric payload and exit")
    parser.add_argument("--consent", action="store_true", help="Confirm transparent monitoring consent non-interactively")
    args = parser.parse_args()

    if not args.token:
        print("Error: --token or AGESAPI_AGENT_TOKEN is required.")
        sys.exit(1)

    if not args.consent:
        resp = input("AGESAPI Agent will transparently collect CPU, RAM, Disk, Network, and Process metrics. Continue? [y/N]: ")
        if resp.strip().lower() != "y":
            print("Monitoring cancelled by user.")
            sys.exit(0)

    endpoint = f"{args.api_url.rstrip('/')}/endpoints/metrics"
    headers = {"x-agent-token": args.token, "Content-Type": "application/json"}

    print(f"Starting AGESAPI Desktop Agent -> {endpoint}")
    while True:
        try:
            payload = collect_metrics()
            r = requests.post(endpoint, json=payload, headers=headers, timeout=10)
            print(f"[{time.strftime('%H:%M:%S')}] Status {r.status_code}: {r.text}")
        except Exception as exc:
            print(f"[{time.strftime('%H:%M:%S')}] Error sending metrics: {exc}")

        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
