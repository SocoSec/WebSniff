# WebSniff: Protocol Analyzer

WebSniff is a modern, lightweight, and beautiful packet sniffer and protocol analyzer. It features a high-performance Python/Scapy backend to capture live network traffic, and a stunning glassmorphism-themed Web UI for real-time packet inspection.

## Features
- **Live Packet Capture:** Intercepts live network traffic using `scapy` and `Npcap`.
- **Protocol Dissection:** Parses Data Link, Network, Transport, and Application layers (Ethernet, IPv4/v6, TCP, UDP, ICMP).
- **Web UI:** A premium, real-time WebSocket-powered interface mimicking the core workflows of Wireshark.
- **Terminal CLI:** A secondary command-line interface for colorful terminal-based sniffing.
- **Payload Extraction:** Extracts and displays raw hex and attempts ASCII decoding for HTTP/text protocols.

## Prerequisites
- Python 3.8+
- **Windows Users:** You MUST have [Npcap](https://npcap.com/) installed to capture raw network sockets (this is the same driver Wireshark uses).

## Installation
1. Clone this repository or download the source code.
2. Open a terminal/command prompt in the project directory.
3. Install the required Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### The Web Interface (Recommended)
1. Open a terminal (Run as Administrator on Windows).
2. Start the backend server:
   ```bash
   python backend_app.py
   ```
3. Open your web browser and navigate to: [http://127.0.0.1:8000](http://127.0.0.1:8000)
4. Click **Start Capture** to begin sniffing!

### The Command-Line Interface (CLI)
1. Open an Administrator terminal.
2. Run the CLI sniffer:
   ```bash
   python cli_sniffer.py
   ```
3. Press `Ctrl+C` to stop.

## Technology Stack
- **Backend:** Python, Scapy, FastAPI, Uvicorn, WebSockets
- **Frontend:** Vanilla HTML, CSS, JavaScript (Zero frameworks, pure speed)

## License
MIT License
