# ARP Spoofing Detector

A Python tool that passively monitors ARP traffic on a network, builds an IP-to-MAC address mapping table, and raises an alert when it detects a conflicting MAC address for an already-known IP — a classic sign of ARP cache poisoning / ARP spoofing attacks.

## Features
- Sniffs live ARP traffic using Scapy
- Maintains a running IP–MAC mapping table
- Detects and alerts on MAC address changes for known IPs (potential spoofing)
- Prints a final summary table on exit

## How it works
ARP spoofing attacks work by sending forged ARP replies that associate an attacker's MAC address with a legitimate IP (often the gateway), redirecting traffic through the attacker. This tool listens for ARP reply packets, tracks which MAC address each IP has claimed, and flags any IP that suddenly reports a different MAC — the core signature of an active spoofing attempt.

## Technologies
- Python 3
- Scapy (packet sniffing/crafting)
- Wireshark (used to validate detection against captured traffic)

## Tested On
Validated in a Kali Linux VM lab using a simulated ARP spoofing attack, with Wireshark packet captures used to confirm the tool's detections matched the actual spoofed ARP replies on the wire.

## Usage
```bash
sudo python3 arp_detector.py
```
Requires root/sudo since raw packet sniffing needs elevated privileges.

## Disclaimer
For educational use in isolated lab environments only. Only monitor networks you own or have explicit permission to test on.
