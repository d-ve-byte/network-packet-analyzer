"""Simple packet sniffer"""
from __future__ import annotations

import datetime
import os
import sys
from pathlib import Path
from typing import Optional

from scapy.all import sniff, IP, TCP, UDP, Raw, get_if_list  # type: ignore


def format_packet(pkt) -> Optional[str]:  # scapy Packet type
    if not pkt.haslayer(IP):
        return None
    ip = pkt[IP]
    proto = "TCP" if pkt.haslayer(TCP) else "UDP" if pkt.haslayer(UDP) else ip.proto
    src = ip.src
    dst = ip.dst
    payload_len = len(pkt[Raw].load) if pkt.haslayer(Raw) else 0
    ts = datetime.datetime.fromtimestamp(pkt.time).strftime("%H:%M:%S")
    info = f"[{ts}] {proto} {src} -> {dst} len={payload_len}"
    # Add ports if present
    if proto == "TCP" and pkt.haslayer(TCP):
        info += f" sport={pkt[TCP].sport} dport={pkt[TCP].dport} flags={pkt[TCP].flags}"
    elif proto == "UDP" and pkt.haslayer(UDP):
        info += f" sport={pkt[UDP].sport} dport={pkt[UDP].dport}"
    return info


def on_packet(pkt) -> None:
    line = format_packet(pkt)
    if line:
        print(line)
        log_to_file(line)


LOG_PATH = Path(os.environ.get("NETPACK_LOG" or "")) if os.environ.get("NETPACK_LOG") else Path("netpack_capture.log")


def log_to_file(line: str) -> None:
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception as exc:  # pragma: no cover - best-effort logging
        # Keep capture going even if file write fails
        print(f"[log error] {exc}", file=sys.stderr)


def main() -> None:
    print("Starting packet capture (Ctrl+C to stop)...")
    print("Note: Administrator/root privileges may be required to sniff interfaces.")
    iface = os.environ.get("NETPACK_IFACE") or None
    try:
        sniff(prn=on_packet, store=False, iface=iface)
    except PermissionError:
        print("Permission denied. Please run as Administrator/root.")
        sys.exit(1)
    except RuntimeError as exc:
        msg = str(exc).lower()
        if "winpcap is not installed" in msg or "no libpcap provider" in msg:
            print("libpcap/winpcap not available. On Windows, install Npcap with WinPcap API compatibility enabled.")
            print("Interfaces detected:")
            for name in get_if_list():
                print(f" - {name}")
            print("After installing Npcap, rerun in an elevated shell. Optionally set NETPACK_IFACE to a specific adapter name.")
            sys.exit(1)
        raise
    except KeyboardInterrupt:
        print("\nCapture stopped.")


if __name__ == "__main__":
    main()
