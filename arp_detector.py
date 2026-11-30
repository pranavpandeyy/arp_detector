from scapy.all import sniff, ARP
from datetime import datetime

ip_mac_table = {}

def process_packet(packet):
    if packet.haslayer(ARP) and packet[ARP].op == 2:  # op 2 = is-at (ARP reply)
        sender_ip = packet[ARP].psrc
        sender_mac = packet[ARP].hwsrc

        if sender_ip in ip_mac_table:
            known_mac = ip_mac_table[sender_ip]
            if known_mac != sender_mac:
                print(f"\n[ALERT] Possible ARP Spoofing detected!")
                print(f"  IP: {sender_ip}")
                print(f"  Known MAC: {known_mac}")
                print(f"  New MAC:   {sender_mac}")
                print(f"  Time: {datetime.now()}\n")
            else:
                print(f"[OK] {sender_ip} -> {sender_mac} (unchanged)")
        else:
            ip_mac_table[sender_ip] = sender_mac
            print(f"[NEW] {sender_ip} -> {sender_mac} (added to table)")

if __name__ == "__main__":
    print("="*50)
    print("ARP Spoofing Detector")
    print(f"Started: {datetime.now()}")
    print("Monitoring ARP traffic... (Ctrl+C to stop)")
    print("="*50)

    try:
        sniff(filter="arp", prn=process_packet, store=False)
    except KeyboardInterrupt:
        print("\n[*] Stopped monitoring.")
        print("\n[*] Final IP-MAC table:")
        for ip, mac in ip_mac_table.items():
            print(f"  {ip} -> {mac}")
