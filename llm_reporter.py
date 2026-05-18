"""Local LLM privacy report generator using Ollama."""
import json
import subprocess
import sys
from pathlib import Path

def generate_report(analysis: dict, model: str = "llama3.2") -> str:
    """Generate human-readable privacy report using local Ollama LLM."""
    prompt = f"""You are a WiFi privacy analyst. Based on this probe request capture data, write a plain-English privacy report.

Data summary:
- Total probe requests: {analysis['total_requests']}
- Unique MAC addresses: {analysis['unique_macs']}
- Unique SSIDs: {analysis['unique_ssids']}
- Potential tracker MACs: {analysis['tracker_macs']}
- Persistent trackers (seen across many SSIDs): {analysis['persistent_trackers']}

Top devices:
{chr(10).join(f"- {mac}: {count} probes" for mac, count in analysis['top_macs'])}

Write 3 paragraphs:
1. Summary of what was captured
2. Privacy risks identified (be specific about what could be inferred)
3. Actionable recommendations

Keep it non-technical and clear for a non-technical user. Under 300 words total."""

    try:
        result = subprocess.run(
            ["ollama", "run", model, prompt],
            capture_output=True, text=True, timeout=120
        )
        if result.returncode == 0:
            return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return f"[Offline] Captured {analysis['total_requests']} probes from {analysis['unique_macs']} devices. {len(analysis['tracker_macs'])} potential trackers detected."

    return "[Error] Could not generate LLM report. Ensure Ollama is running."

