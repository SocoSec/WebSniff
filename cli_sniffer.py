import sys
import os
from scapy.all import sniff
from colorama import init, Fore, Style
from packet_parser import parse_packet

# Initialize colorama for cross-platform color support
init()

def get_color_for_protocol(protocol):
    """Assign colors to different protocols for better CLI readability."""
    protocol = protocol.upper()
    if protocol == 'TCP':
        return Fore.GREEN
    elif protocol == 'UDP':
        return Fore.BLUE
    elif protocol == 'ICMP':
        return Fore.RED
    elif protocol == 'HTTP':
        return Fore.MAGENTA
    else:
        return Fore.WHITE

def packet_callback(packet):
    """Callback function executed for each sniffed packet."""
    try:
        p_info = parse_packet(packet)
        
        # Formatting for CLI
        col = get_color_for_protocol(p_info['protocol'])
        
        src = f"{p_info['source_ip']}:{p_info['source_port']}" if p_info['source_port'] else p_info['source_ip']
        dst = f"{p_info['dest_ip']}:{p_info['dest_port']}" if p_info['dest_port'] else p_info['dest_ip']
        
        # Fallback to MAC addresses if IP is missing (e.g., ARP)
        if not src: src = p_info.get('source_mac', '')
        if not dst: dst = p_info.get('dest_mac', '')
        
        print(f"{col}{p_info['time']:.2f} | {p_info['protocol']:<6} | {src:<21} -> {dst:<21} | Len: {p_info['length']:<5} | {p_info['info']}{Style.RESET_ALL}")
    
    except Exception as e:
        print(f"{Fore.RED}Error parsing packet: {e}{Style.RESET_ALL}")

def start_sniffing(interface=None):
    """Start the packet sniffer."""
    print(f"{Fore.CYAN}Starting Packet Sniffer (CLI)... Press Ctrl+C to stop.{Style.RESET_ALL}")
    print(f"{'Time':<14} | {'Proto':<6} | {'Source':<21} -> {'Destination':<21} | {'Len':<5} | Info")
    print("-" * 100)
    
    try:
        # Sniff indefinitely. prn calls the callback. store=False saves memory.
        sniff(iface=interface, prn=packet_callback, store=False)
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}Stopping sniffer...{Style.RESET_ALL}")
    except PermissionError:
        print(f"{Fore.RED}Permission denied. On Windows, please run this terminal as Administrator.{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}Error starting sniffer: {e}{Style.RESET_ALL}")
        print(f"Make sure Npcap is installed on Windows (https://npcap.com/)")

if __name__ == "__main__":
    iface = sys.argv[1] if len(sys.argv) > 1 else None
    start_sniffing(iface)
