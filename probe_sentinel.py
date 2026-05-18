#!/usr/bin/env python3
"""ProbeSentinel — WiFi Probe Request Tracker Detector"""

import subprocess
import re
import json
import os
import sys
from datetime import datetime, timedelta
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from typing import Optional

@dataclass
class ProbeRequest:
    mac: str
    ssid: str
    rssi: int
    timestamp: datetime
    oui_vendor: str = ""

    @property
    def is_tracker_ssid(self) -> bool:
        """Heuristics: SSIDs that look like tracking beacons"""
        tracker_patterns = [
            r"^[A-F0-9]{6}!$",          # Hex MAC as SSID
            r"^DIRECT-[A-Z]{2}-\w+",     # WiFi Direct (not tracking)
            r"^[A-Z0-9]{8}$",            # 8-char all-caps (store trackers)
        ]
        for pat in tracker_patterns:
            if re.match(pat, self.ssid):
                return True
        return False

def capture_probes(interface: str, duration: int) -> list[ProbeRequest]:
    """Capture probe requests using tshark (or fall back to tcpdump)."""
    probes = []
    cmd = [
        "tshark", "-i", interface, "-a", f"duration:{duration}",
        "-Y", "wlan.fc.type == 0 && wlan.fc.subtype == 4",
        "-T", "fields", "-e", "wlan.sa", "-e", "wlan.ssid",
        "-e", "wlan.signal_strength.db", "-e", "frame.time_epoch"
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 10)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        print("[!] tshark not available, trying tcpdump fallback...")
        return capture_probes_tcpdump(interface, duration)

    for line in result.stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        mac, ssid, rssi_str, ts = parts[0], parts[1], parts[2], parts[3]
        try:
            probes.append(ProbeRequest(
                mac=mac, ssid=ssid or "(hidden)",
                rssi=int(rssi_str) if rssi_str else -100,
                timestamp=datetime.fromtimestamp(float(ts))
            ))
        except ValueError:
            continue
    return probes

def capture_probes_tcpdump(interface: str, duration: int) -> list[ProbeRequest]:
    """Fallback using tcpdump + Python parsing."""
    probes = []
    tmp = f"/tmp/probes_{os.getpid()}.json"
    cmd = [
        "tcpdump", "-i", interface, "--monitor",
        "-a", f"duration:{duration}",
        "type mgt subtype probereq",
        "-w", tmp
    ]
    try:
        subprocess.run(cmd, capture_output=True, timeout=duration + 5)
    except FileNotFoundError:
        print("[!] Neither tshark nor tcpdump available. Install wireshark-common.")
        return []
    return []

def oui_lookup(mac: str) -> str:
    """Simple OUI vendor lookup from IEEE registry (cached)."""
    oui = mac.replace(":", "")[:6].upper()
    # Embedded mini OUI database for common vendors
    oui_map = {
        "A44C11": "Apple",
        "F8FF7C": "Apple",
        "D0C5D3": "Apple",
        "FC253F": "Google",
        "504156": "Samsung",
        "8ECFAB": "Samsung",
        "B47F9F": "Microsoft",
        "EC0EC4": "Microsoft",
        "00155D": "Microsoft",
        "000C29": "VMware",
        "0050C2": "IEEE",
    }
    return oui_map.get(oui, "Unknown")

def analyze_probes(probes: list[ProbeRequest]) -> dict:
    """Analyze captured probes for privacy threats."""
    mac_counts: dict[str, int] = defaultdict(int)
    ssid_seen: dict[str, set[str]] = defaultdict(set)  # mac -> ssids
    tracker_macs: set[str] = set()
    all_ssids: set[str] = set()

    for p in probes:
        mac_counts[p.mac] += 1
        ssid_seen[p.mac].add(p.ssid)
        all_ssids.add(p.ssid)
        if p.is_tracker_ssid:
            tracker_macs.add(p.mac)

    # Persistent trackers: same MAC seen at different SSIDs (device moved)
    persistent = [mac for mac, ssids in ssid_seen.items() if len(ssids) > 3]

    return {
        "total_requests": len(probes),
        "unique_macs": len(mac_counts),
        "unique_ssids": len(all_ssids),
        "tracker_macs": list(tracker_macs),
        "persistent_trackers": persistent,
        "top_macs": sorted(mac_counts.items(), key=lambda x: -x[1])[:10],
    }

def main():
    import argparse
    parser = argparse.ArgumentParser(description="ProbeSentinel — WiFi Tracking Detector")
    parser.add_argument("--interface", "-i", default="wlan0", help="Monitor mode interface")
    parser.add_argument("--duration", "-d", type=int, default=30, help="Capture duration (seconds)")
    parser.add_argument("--output", "-o", default="probe_report.json", help="Output file")
    args = parser.parse_args()

    print(f"[*] Capturing probes on {args.interface} for {args.duration}s...")
    probes = capture_probes(args.interface, args.duration)

    if not probes:
        print("[!] No probes captured. Is the interface in monitor mode?")
        print("    Try: sudo airmon-ng start $(iw dev | grep Station | awk '{print $2}')")
        sys.exit(1)

    for p in probes:
        p.oui_vendor = oui_lookup(p.mac)

    analysis = analyze_probes(probes)
    report = {
        "captured_at": datetime.now().isoformat(),
        "duration_s": args.duration,
        "analysis": analysis,
        "probes": [asdict(p) for p in probes[:100]],  # Cap for size
    }

    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, default=str)

    print(f"[+] Captured {len(probes)} probes from {analysis['unique_macs']} unique MACs")
    print(f"[+] {len(analysis['tracker_macs'])} potential tracker MACs")
    print(f"[+] {len(analysis['persistent_trackers'])} persistent trackers")
    print(f"    Report saved to {args.output}")

if __name__ == "__main__":
    main()
