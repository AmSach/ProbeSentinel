# ProbeSentinel — WiFi Tracking Detector

**Detect when companies, stores, or governments track your devices via WiFi probe requests — without joining any network.**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green)

## The Problem

Every time your phone's WiFi is on, it broadcasts "probe requests" looking for networks it remembers — your home SSID, work network, coffee shop WiFi. Companies place sensors in stores, airports, and public spaces to capture these requests and track devices without any authentication or association.

**Your phone talks to their sensor. You never connected to anything.**

## What ProbeSentinel Does

A lightweight Python tool that:
- Captures WiFi probe requests in monitor mode (via `tshark`/`tcpdump`)
- Identifies MAC addresses, SSIDs, and signal strength
- Detects persistent trackers (same MAC seen across multiple locations)
- Runs a local LLM (via Ollama) to generate natural-language privacy reports
- Alerts you via email/SMS when a known tracker network is detected

## Quick Start

```bash
pip install scapy requests
sudo python probe_sentinel.py --interface wlan0 --duration 60
```

## Architecture

- `probe_sentinel.py` — Main capture + analysis engine
- `mac_db.py` — MAC OUI vendor lookup + tracker signature matching
- `llm_reporter.py` — Local LLM privacy report generator
- `alerts.py` — Email/SMS alert dispatch
- `demo.py` — Offline demo with sample packet captures

## Privacy Note

This tool is for **defensive awareness only**. Capturing WiFi traffic may be regulated in your jurisdiction. ProbeSentinel only captures metadata (MAC, SSID, RSSI) — never payload data.
