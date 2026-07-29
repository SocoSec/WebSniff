let ws = null;
let packetCount = 0;
let packets = {}; // Store packets by ID

const btnStart = document.getElementById('btn-start');
const btnStop = document.getElementById('btn-stop');
const btnClear = document.getElementById('btn-clear');
const statusIndicator = document.getElementById('status-indicator');
const tbody = document.getElementById('packet-list-body');
const detailsContent = document.getElementById('details-content');

// Helper to determine protocol class for coloring
function getProtocolClass(protocol) {
    if (!protocol) return '';
    const p = protocol.toUpperCase();
    if (p.includes('TCP')) return 'proto-tcp';
    if (p.includes('UDP')) return 'proto-udp';
    if (p.includes('ICMP')) return 'proto-icmp';
    if (p.includes('HTTP')) return 'proto-http';
    return 'proto-other';
}

// Connect WebSocket
function connectWebSocket() {
    if (ws) return;
    
    // Construct ws url based on current host
    const wsUrl = `ws://${window.location.host}/ws`;
    ws = new WebSocket(wsUrl);
    
    ws.onmessage = (event) => {
        try {
            const packet = JSON.parse(event.data);
            handleNewPacket(packet);
        } catch (e) {
            console.error('Error parsing packet data', e);
        }
    };
    
    ws.onclose = () => {
        console.log("WebSocket disconnected");
        ws = null;
        setTimeout(connectWebSocket, 2000); // Reconnect loop
    };
}

// Render a new packet row
function handleNewPacket(packet) {
    packetCount++;
    packets[packet.id] = packet; // Store full data

    const tr = document.createElement('tr');
    tr.dataset.id = packet.id;
    
    const timeFormatted = new Date(packet.time * 1000).toISOString().substr(11, 8);
    
    const src = (packet.source_port) ? `${packet.source_ip}:${packet.source_port}` : (packet.source_ip || packet.source_mac);
    const dst = (packet.dest_port) ? `${packet.dest_ip}:${packet.dest_port}` : (packet.dest_ip || packet.dest_mac);
    
    const protoClass = getProtocolClass(packet.protocol);

    tr.innerHTML = `
        <td>${packetCount}</td>
        <td>${timeFormatted}</td>
        <td>${src}</td>
        <td>${dst}</td>
        <td class="${protoClass}">${packet.protocol}</td>
        <td>${packet.length}</td>
        <td class="${protoClass}">${packet.info}</td>
    `;
    
    tr.addEventListener('click', () => {
        // Deselect all
        document.querySelectorAll('tbody tr').forEach(row => row.classList.remove('selected'));
        tr.classList.add('selected');
        showDetails(packet);
    });

    tbody.appendChild(tr);
    
    // Auto scroll if near bottom
    const container = tbody.parentElement.parentElement;
    if (container.scrollHeight - container.scrollTop - container.clientHeight < 150) {
        container.scrollTop = container.scrollHeight;
    }
    
    // Limit to 1000 rows to prevent DOM lag
    if (tbody.children.length > 1000) {
        const removedId = tbody.firstElementChild.dataset.id;
        delete packets[removedId];
        tbody.removeChild(tbody.firstElementChild);
    }
}

function showDetails(packet) {
    detailsContent.innerHTML = '';
    
    packet.details.forEach(detail => {
        const div = document.createElement('div');
        div.className = 'detail-item';
        div.textContent = detail;
        detailsContent.appendChild(div);
    });
}

// API Calls
async function startCapture() {
    try {
        const res = await fetch('/api/start');
        const data = await res.json();
        if (data.status === 'started' || data.status === 'already running') {
            btnStart.disabled = true;
            btnStop.disabled = false;
            statusIndicator.classList.remove('stopped');
            statusIndicator.classList.add('running');
        } else {
            alert('Error starting capture: ' + data.message);
        }
    } catch (e) {
        console.error(e);
    }
}

async function stopCapture() {
    try {
        const res = await fetch('/api/stop');
        const data = await res.json();
        if (data.status === 'stopped' || data.status === 'not running') {
            btnStart.disabled = false;
            btnStop.disabled = true;
            statusIndicator.classList.remove('running');
            statusIndicator.classList.add('stopped');
        }
    } catch (e) {
        console.error(e);
    }
}

// Event Listeners
btnStart.addEventListener('click', startCapture);
btnStop.addEventListener('click', stopCapture);
btnClear.addEventListener('click', () => {
    tbody.innerHTML = '';
    detailsContent.innerHTML = '<p class="placeholder">Select a packet to view details.</p>';
    packets = {};
    packetCount = 0;
});

// Check status on load
async function checkStatus() {
    try {
        const res = await fetch('/api/status');
        const data = await res.json();
        if (data.is_sniffing) {
            btnStart.disabled = true;
            btnStop.disabled = false;
            statusIndicator.classList.remove('stopped');
            statusIndicator.classList.add('running');
        }
    } catch (e) {
        console.error(e);
    }
}

// Init
connectWebSocket();
checkStatus();
