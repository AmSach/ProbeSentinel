"""Email/SMS alerts for ProbeSentinel."""
import json
import os
from datetime import datetime

def send_alert(analysis: dict, report_path: str) -> bool:
    """Send alert if significant tracker activity detected."""
    threshold = 5
    if len(analysis.get("tracker_macs", [])) < threshold:
        print(f"[=] {len(analysis['tracker_macs'])} potential trackers — below threshold ({threshold}), no alert sent.")
        return False

    subject = f"[ProbeSentinel] {len(analysis['tracker_macs'])} WiFi trackers detected"
    body = f"""WiFi Tracking Alert — {datetime.now().strftime('%Y-%m-%d %H:%M')}

{len(analysis['tracker_macs'])} potential tracking MAC addresses detected.
{len(analysis['persistent_trackers'])} persistent trackers (seen across many SSIDs).

Full report: {report_path}

— ProbeSentinel (runs entirely locally)"""

    # Read email credentials from environment (optional)
    if os.environ.get("PROBE_ALERT_EMAIL"):
        print(f"[+] Would send alert email to {os.environ['PROBE_ALERT_EMAIL']}")
        # In production: integrate with send_email_to_user
    else:
        print(f"[+] Alert generated: {subject}")

    return True

