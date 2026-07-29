import time
from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, Raw

def parse_packet(packet):
    """Parses a scapy packet into a standard dictionary format."""
    packet_info = {
        "id": id(packet),
        "time": time.time(),
        "length": len(packet),
        "source_mac": "",
        "dest_mac": "",
        "source_ip": "",
        "dest_ip": "",
        "protocol": "Unknown",
        "source_port": "",
        "dest_port": "",
        "info": "",
        "details": [] # List of strings for tree view details
    }
    
    # Data Link Layer
    if packet.haslayer(Ether):
        packet_info["source_mac"] = packet[Ether].src
        packet_info["dest_mac"] = packet[Ether].dst
        packet_info["details"].append(f"Ethernet II, Src: {packet[Ether].src}, Dst: {packet[Ether].dst}")
    
    # Network Layer
    if packet.haslayer(IP):
        packet_info["source_ip"] = packet[IP].src
        packet_info["dest_ip"] = packet[IP].dst
        packet_info["details"].append(f"Internet Protocol Version 4, Src: {packet[IP].src}, Dst: {packet[IP].dst}")
    elif packet.haslayer(IPv6):
        packet_info["source_ip"] = packet[IPv6].src
        packet_info["dest_ip"] = packet[IPv6].dst
        packet_info["details"].append(f"Internet Protocol Version 6, Src: {packet[IPv6].src}, Dst: {packet[IPv6].dst}")

    # Transport/Internet Layer
    if packet.haslayer(TCP):
        packet_info["protocol"] = "TCP"
        packet_info["source_port"] = packet[TCP].sport
        packet_info["dest_port"] = packet[TCP].dport
        flags = packet[TCP].flags
        packet_info["info"] = f"{packet[TCP].sport} -> {packet[TCP].dport} [Flags: {flags}] Seq={packet[TCP].seq} Ack={packet[TCP].ack}"
        packet_info["details"].append(f"Transmission Control Protocol, Src Port: {packet[TCP].sport}, Dst Port: {packet[TCP].dport}, Flags: {flags}")
    elif packet.haslayer(UDP):
        packet_info["protocol"] = "UDP"
        packet_info["source_port"] = packet[UDP].sport
        packet_info["dest_port"] = packet[UDP].dport
        packet_info["info"] = f"{packet[UDP].sport} -> {packet[UDP].dport} Len={packet[UDP].len}"
        packet_info["details"].append(f"User Datagram Protocol, Src Port: {packet[UDP].sport}, Dst Port: {packet[UDP].dport}")
    elif packet.haslayer(ICMP):
        packet_info["protocol"] = "ICMP"
        packet_info["info"] = f"Type={packet[ICMP].type} Code={packet[ICMP].code}"
        packet_info["details"].append(f"Internet Control Message Protocol, Type: {packet[ICMP].type}, Code: {packet[ICMP].code}")
    elif packet.haslayer(IP):
        packet_info["protocol"] = f"IP/{packet[IP].proto}"
        packet_info["info"] = f"Protocol {packet[IP].proto}"

    # Application Layer / Payload
    if packet.haslayer(Raw):
        raw_data = packet[Raw].load
        try:
            # Try to decode as ascii for text-based protocols (HTTP, etc)
            text_data = raw_data.decode('utf-8', errors='ignore')
            # Extract first line for info if it looks like HTTP
            if text_data.startswith(('GET ', 'POST ', 'HTTP/')):
                packet_info["protocol"] = "HTTP"
                packet_info["info"] = text_data.split('\\r\\n')[0][:100]
            packet_info["details"].append(f"Raw Data (Text): {text_data[:200]}...")
        except Exception:
            pass
        
        packet_info["details"].append(f"Raw Data (Hex): {raw_data.hex()[:100]}...")

    # Default info if still empty
    if not packet_info["info"]:
        packet_info["info"] = f"Length: {packet_info['length']}"

    return packet_info
