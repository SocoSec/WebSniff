import asyncio
import json
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from scapy.all import AsyncSniffer
from packet_parser import parse_packet
import threading

app = FastAPI(title="Packet Sniffer API")

# Allow CORS for development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Active WebSocket connections
active_connections = []

sniffer_thread = None
is_sniffing = False

async def broadcast_packet(packet_data: dict):
    """Sends packet data to all connected WebSocket clients."""
    if not active_connections:
        return
        
    disconnected = []
    message = json.dumps(packet_data)
    for connection in active_connections:
        try:
            await connection.send_text(message)
        except Exception:
            disconnected.append(connection)
            
    for conn in disconnected:
        if conn in active_connections:
            active_connections.remove(conn)

def packet_handler(packet):
    """Callback from scapy sniffer. Parses and schedules broadcast."""
    global is_sniffing
    if not is_sniffing:
        return
    try:
        p_info = parse_packet(packet)
        # Use asyncio.run_coroutine_threadsafe to run the async broadcast from the sync scapy thread
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(broadcast_packet(p_info))
        except RuntimeError:
            # If no running loop, we create a new event loop just to broadcast (hacky but works for threading)
            asyncio.run(broadcast_packet(p_info))
            
    except Exception as e:
        print(f"Error handling packet: {e}")

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.append(websocket)
    try:
        while True:
            # We don't expect client messages, but we keep connection open
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        active_connections.remove(websocket)
        print("Client disconnected")

@app.get("/api/start")
async def start_capture():
    global sniffer_thread, is_sniffing
    if is_sniffing:
        return {"status": "already running"}
        
    try:
        # Using AsyncSniffer which is non-blocking (runs in its own thread)
        sniffer_thread = AsyncSniffer(prn=packet_handler, store=False)
        sniffer_thread.start()
        is_sniffing = True
        return {"status": "started"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.get("/api/stop")
async def stop_capture():
    global sniffer_thread, is_sniffing
    if not is_sniffing or sniffer_thread is None:
        return {"status": "not running"}
        
    try:
        sniffer_thread.stop()
        is_sniffing = False
        return {"status": "stopped"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

@app.get("/api/status")
async def get_status():
    return {"is_sniffing": is_sniffing}

# Mount static frontend
app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend_app:app", host="127.0.0.1", port=8000, reload=True)
