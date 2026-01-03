# Netpack Analyzer

A minimal, educational packet sniffer that prints key details for captured packets.

## Features
- Captures live traffic on the default interface
- Shows timestamp, protocol (TCP/UDP), source/destination IPs, ports (if available), flags, and payload length
- Runs until you stop with Ctrl+C

## Requirements
- Python 3.8+
- scapy: `pip install scapy`
- Administrator/root privileges are typically required to sniff network interfaces

## Usage
```pwsh
cd "c:\Users\davix\Music\ATLAS\Internship project\netpack analyzer"
python netpack_analyzer.py
```
If you see a permission error, rerun in an elevated shell (Administrator on Windows, sudo on Linux).

If you get a libpcap/winpcap warning on Windows:
- Install Npcap and check "Install Npcap in WinPcap API-compatible Mode" during setup.
- Run the script from an Administrator PowerShell.
- Optionally specify an interface: `NETPACK_IFACE="Wi-Fi" python netpack_analyzer.py` (replace with an adapter name from `get_if_list`).

To log to a file (in addition to console):
- Default log file: `netpack_capture.log` in the working directory.
- To choose a path: `NETPACK_LOG="C:\\path\\to\\capture.log" python netpack_analyzer.py`

## Ethics & permissions
Use only on networks and systems where you have explicit authorization. Capturing traffic without consent may be illegal and unethical. This tool is provided for educational purposes.
