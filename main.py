from firewall import block_ip, is_blocked
from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
from ids_logic import detect_suspicious

def process_packet(packet):
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = ip_layer.src

        # Agar IP blocked hai to ignore karo
        if is_blocked(src_ip):
            print("⛔ BLOCKED IP:", src_ip)
            print("-" * 50)
            return

        print("Source IP:", src_ip)
        print("Destination IP:", ip_layer.dst)

        if detect_suspicious(src_ip):
            print("🚨 ALERT! Suspicious Activity from:", src_ip)
            block_ip(src_ip)
            print("⛔ IP has been blocked:", src_ip)

        print("-" * 50)
        
print("Starting Advanced Packet Capture...")
sniff(prn=process_packet, count=100)