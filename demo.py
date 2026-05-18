#!/usr/bin/env python3
"""Demo mode — generate report from sample data without network capture."""
import json
from datetime import datetime, timedelta
from collections import defaultdict

def run_demo():
    """Generate a demo report from synthetic probe data."""
    demo_probes = [
        {"mac": "A4:4C:11:12:34:56", "ssid": "MyHomeWiFi", "rssi": -45, "timestamp": datetime.now().isoformat()},
        {"mac": "A4:4C:11:12:34:56", "ssid": "CoffeeShop_Free", "rssi": -60, "timestamp": (datetime.now() - timedelta(hours=2)).isoformat()},
        {"mac": "D0:C5:D3:AB:CD:EF", "ssid": "ATT_FREE", "rssi": -55, "timestamp": datetime.now().isoformat()},
        {"mac": "D0:C5:D3:AB:CD:EF", "ssid": "Starbucks_WiFi", "rssi": -58, "timestamp": (datetime.now() - timedelta(hours=1)).isoformat()},
        {"mac": "D0:C5:D3:AB:CD:EF", "ssid": "Airport_Free", "rssi": -70, "timestamp": (datetime.now() - timedelta(days=1)).isoformat()},
        {"mac": "F8:FF:7C:11:22:33", "ssid": "DIRECT-HP-Print", "rssi": -65, "timestamp": datetime.now().isoformat()},
        {"mac": "00:0C:29:AA:BB:CC", "ssid": "XXXXXXXX!", "rssi": -62, "timestamp": datetime.now().isoformat()},
        {"mac": "00:0C:29:AA:BB:CC", "ssid": "YYYYYYYY!", "rssi": -63, "timestamp": (datetime.now() - timedelta(minutes=30)).isoformat()},
        {"mac": "8E:CF:AB:12:34:56", "ssid": "TARGET_TRACK", "rssi": -68, "timestamp": datetime.now().isoformat()},
        {"mac": "B4:7F:9F:AA:BB:CC", "ssid": "STORE_BESTBUY", "rssi": -55, "timestamp": datetime.now().isoformat()},
    ]

    from probe_sentinel import analyze_probes, ProbeRequest, oui_lookup
    probes = [ProbeRequest(**{k: v for k, v in p.items() if k != 'timestamp'},
                           timestamp=datetime.fromisoformat(p['timestamp']))
              for p in demo_probes]
    for p in probes:
        p.oui_vendor = oui_lookup(p.mac)

    analysis = analyze_probes(probes)
    report = {
        "captured_at": datetime.now().isoformat(),
        "duration_s": 60,
        "analysis": analysis,
        "probes": demo_probes,
        "demo": True,
    }

    report_path = "/tmp/probe_sentinel_demo_report.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    print(f"[+] Demo report generated: {report_path}")
    print(f"    {len(probes)} probes, {analysis['unique_macs']} unique MACs")
    print(f"    Trackers: {analysis['tracker_macs']}")
    print(f"    Persistent: {analysis['persistent_trackers']}")

if __name__ == "__main__":
    run_demo()
