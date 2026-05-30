import './setup.js';
import Globe from 'globe.gl';

// --- App State ---
let soundEnabled = true;
let streamPaused = false;
let selectedRequestId = null;
let searchQuery = "";
let requestsQueue = [];
let requestsList = [];
let lastIncidentTime = null;
let timerInterval = null;

// New Zealand Honeypot Location
const HONEYPOT_LAT = -40.9006;
const HONEYPOT_LNG = 174.8860;

// --- Web Audio Geiger Counter ---
const audioCtx = new (window.AudioContext || window.webkitAudioContext)();

// Unlock audio context on first user interaction to satisfy browser autoplay policies
document.addEventListener('click', () => {
    if (audioCtx.state === 'suspended') {
        audioCtx.resume();
    }
}, { once: true });
function playGeigerClick() {
    if (!soundEnabled) return;
    if (audioCtx.state === 'suspended') {
        audioCtx.resume();
    }
    
    // Create short burst of white noise for a physical clicking sound
    const bufferSize = audioCtx.sampleRate * 0.006; // 6ms pulse
    const buffer = audioCtx.createBuffer(1, bufferSize, audioCtx.sampleRate);
    const data = buffer.getChannelData(0);
    
    for (let i = 0; i < bufferSize; i++) {
        data[i] = Math.random() * 2 - 1;
    }
    
    const noise = audioCtx.createBufferSource();
    noise.buffer = buffer;
    
    const filter = audioCtx.createBiquadFilter();
    filter.type = 'bandpass';
    filter.frequency.value = 1200;
    filter.Q.value = 6;
    
    const gainNode = audioCtx.createGain();
    gainNode.gain.setValueAtTime(0.6, audioCtx.currentTime);
    gainNode.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + 0.006);
    
    noise.connect(filter);
    filter.connect(gainNode);
    gainNode.connect(audioCtx.destination);
    
    noise.start();
}

// --- Initialize 3D Globe ---
const globe = Globe()
    (document.getElementById('globe-container'))
    .globeImageUrl('https://unpkg.com/three-globe/example/img/earth-dark.jpg')
    .bumpImageUrl('https://unpkg.com/three-globe/example/img/earth-topology.png')
    .backgroundImageUrl(null)
    .backgroundColor('rgba(0,0,0,0)')
    .showAtmosphere(true)
    .atmosphereColor('#00a3ff')
    .width(document.getElementById('globe-container').offsetWidth)
    .height(document.getElementById('globe-container').offsetHeight);

// Globe visual styling
globe.controls().enableDamping = true;
globe.controls().dampingFactor = 0.05;

// Data holders for the globe
let globeArcs = [];
let globeRings = [];
let globePoints = [];

globe
    .arcsData(globeArcs)
    .arcColor(() => '#ff3c69')
    .arcDashLength(0.4)
    .arcDashGap(4)
    .arcDashAnimateTime(1000)
    .arcStroke(1.2)
    .ringsData(globeRings)
    .ringColor(() => '#ff3c69')
    .ringMaxRadius(6)
    .ringPropagationSpeed(3)
    .pointsData(globePoints)
    .pointColor(d => d.color)
    .pointAltitude(d => d.altitude)
    .pointRadius(0.8)
    .pointsMerge(false);

// Trigger manual pause on user globe drag
let isDraggingGlobe = false;
document.getElementById('globe-container').addEventListener('mousedown', () => {
    isDraggingGlobe = false;
});
document.getElementById('globe-container').addEventListener('mousemove', () => {
    isDraggingGlobe = true;
});
document.getElementById('globe-container').addEventListener('mouseup', () => {
    if (isDraggingGlobe) {
        console.log("[UI] Globe rotated manually. Pausing stream.");
        setStreamPaused(true);
    }
});

// Resizing Globe
window.addEventListener('resize', () => {
    const container = document.getElementById('globe-container');
    globe.width(container.offsetWidth).height(container.offsetHeight);
});

// --- WebSocket connection ---
let ws;
function connectWebSocket() {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const host = window.location.host;
    ws = new WebSocket(`${proto}//${host}/ws`);
    
    ws.onmessage = (event) => {
        const req = JSON.parse(event.data);
        handleIncomingRequest(req);
    };
    
    ws.onclose = () => {
        console.log("[WebSocket] Connection closed. Retrying in 3 seconds...");
        setTimeout(connectWebSocket, 3000);
    };
    
    ws.onerror = (err) => {
        console.error("[WebSocket] Error: ", err);
    };
}

// Handle single incoming request from WebSocket
function handleIncomingRequest(req) {
    // 1. Sound click
    playGeigerClick();
    
    // 2. Add visual effects to the Globe
    triggerGlobeEffects(req);

    // Update last incident timestamp
    lastIncidentTime = new Date();
    
    if (streamPaused) {
        // Queue the request for later
        requestsQueue.push(req);
    } else {
        // Add to active requests list (maintain limit of 50)
        requestsList.unshift(req);
        if (requestsList.length > 50) {
            requestsList.pop();
        }
        
        // Render UI updates
        renderLogTable();
        refreshStats(); // Reload aggregated stats
    }
}

// Add visual arc, ripple ring, and center view on the source IP's country
function triggerGlobeEffects(req) {
    const lat = req.latitude;
    const lng = req.longitude;
    
    if (lat === 0 && lng === 0) return; // Skip if unresolved
    
    // 1. Add Arc to New Zealand
    const arcId = Math.random();
    const newArc = {
        id: arcId,
        startLat: lat,
        startLng: lng,
        endLat: HONEYPOT_LAT,
        endLng: HONEYPOT_LNG,
    };
    
    globeArcs.push(newArc);
    globe.arcsData([...globeArcs]);
    
    // Remove arc after 3 seconds
    setTimeout(() => {
        globeArcs = globeArcs.filter(a => a.id !== arcId);
        globe.arcsData([...globeArcs]);
    }, 3000);
    
    // 2. Add Pulse Ring at source
    const ringId = Math.random();
    const newRing = {
        id: ringId,
        lat: lat,
        lng: lng,
    };
    globeRings.push(newRing);
    globe.ringsData([...globeRings]);
    
    // Remove ring after 2 seconds
    setTimeout(() => {
        globeRings = globeRings.filter(r => r.id !== ringId);
        globe.ringsData([...globeRings]);
    }, 2000);
    
    // 3. Rotate globe to attacker's location if not paused
    if (!streamPaused) {
        globe.pointOfView({ lat: lat, lng: lng, altitude: 2.0 }, 1000);
    }
}

// --- API Calls ---

// Load Initial Data
async function loadInitialData() {
    try {
        // Fetch last 50 requests
        const resLogs = await fetch('/api/requests');
        if (resLogs.ok) {
            requestsList = await resLogs.json();
            renderLogTable();
            
            // Set initial timer if requests exist
            if (requestsList.length > 0) {
                const latest = requestsList[0];
                lastIncidentTime = new Date(latest.timestamp);
            }
        }
        
        // Fetch stats
        refreshStats();
    } catch (e) {
        console.error("Failed to load initial stats", e);
    }
}

// Refresh aggregates and updates the 3D globe heatmap points
async function refreshStats() {
    if (searchQuery !== "") return; // Skip refreshing stats when looking at custom search results
    
    try {
        const resStats = await fetch('/api/stats');
        if (resStats.ok) {
            const stats = await resStats.json();
            renderStatsPanel(stats);
            updateGlobalMetrics(stats.global);
            updateGlobeHeatmap(stats.top_countries);
        }
    } catch (e) {
        console.error("Failed to refresh stats", e);
    }
}

// Update globe point cylinders representing the heatmap of country counts
function updateGlobeHeatmap(countries) {
    if (countries.length === 0) return;
    
    const maxCount = Math.max(...countries.map(c => c.count));
    
    // Clear and build points
    globePoints = countries.map(c => {
        // Resolve coords (approx centers already sent from backend, but let's parse them or get them from stats)
        // If extra has country code, fetch center
        const code = c.extra || "XX";
        const coords = getCountryCoords(code);
        const ratio = c.count / maxCount;
        
        // Heat color: Green (0) to Red (Max)
        // We will interpolate colors in HSL: Green (120) to Red (0)
        const hue = (1.0 - ratio) * 120;
        const color = `hsl(${hue}, 100%, 50%)`;
        const altitude = 0.05 + ratio * 0.4; // Max height 0.4
        
        return {
            lat: coords[0],
            lng: coords[1],
            color: color,
            altitude: altitude,
            count: c.count,
            country: c.name,
        };
    }).filter(p => p.lat !== 0 || p.lng !== 0);
    
    globe.pointsData(globePoints);
}

// --- Render Helpers ---

// Render Live Log Table
function renderLogTable() {
    const tbody = document.getElementById('log-body');
    tbody.innerHTML = '';
    
    const cols = window.kkGetActiveColumns();

    requestsList.forEach(req => {
        const tr = document.createElement('tr');
        if (selectedRequestId === req.id) {
            tr.classList.add('selected');
        }
        tr.onclick = () => selectRequest(req);
        tr.innerHTML = cols.map(c => `<td>${c.render(req)}</td>`).join('');
        tbody.appendChild(tr);
    });
}

// Render Inspector Detail Panel
function selectRequest(req) {
    selectedRequestId = req.id;
    
    // Highlight table row
    document.querySelectorAll('#log-body tr').forEach((tr, idx) => {
        if (requestsList[idx] && requestsList[idx].id === req.id) {
            tr.classList.add('selected');
        } else {
            tr.classList.remove('selected');
        }
    });

    const drawer   = document.getElementById('inspector-drawer');
    const backdrop = document.getElementById('inspector-backdrop');
    const content  = document.getElementById('inspector-content');
    drawer.classList.remove('hidden');
    backdrop.classList.remove('hidden');
    
    // Format JSON or print payload
    let payloadSection = "";
    if (req.payload) {
        payloadSection = `
            <div class="inspector-section">
                <span class="inspector-section-label">PAYLOAD (${req.payload_size} Bytes)</span>
                <pre class="inspector-section-value payload-content">${escapeHtml(req.payload)}</pre>
            </div>
        `;
    } else {
        payloadSection = `
            <div class="inspector-section">
                <span class="inspector-section-label">PAYLOAD SIZE</span>
                <div class="inspector-section-value">${req.payload_size} Bytes</div>
            </div>
        `;
    }
    
    let exploitSection = "";
    if (req.exploit_name) {
        exploitSection = `
            <div class="inspector-section">
                <span class="inspector-section-label">DETECTED EXPLOIT / SIGNATURE</span>
                <div class="inspector-section-value tag-red">${req.exploit_name} ${req.cve ? `(${req.cve})` : ''}</div>
            </div>
        `;
    }
    
    let credSection = "";
    if (req.username || req.password) {
        credSection = `
            <div class="inspector-section">
                <span class="inspector-section-label">EXTRACTED CREDENTIALS</span>
                <div class="inspector-section-value" style="color: var(--orange); font-weight: bold;">
                    Username: ${req.username || '<span style="font-weight:normal; opacity:0.5;">[None]</span>'}<br>
                    Password: ${req.password || '<span style="font-weight:normal; opacity:0.5;">[None]</span>'}
                </div>
            </div>
        `;
    }

    content.innerHTML = `
        <div class="inspector-section">
            <span class="inspector-section-label">HOST / TARGET DOMAIN</span>
            <div class="inspector-section-value">${escapeHtml(req.hostname)}</div>
        </div>
        <div class="inspector-section">
            <span class="inspector-section-label">CLIENT SOURCE</span>
            <div class="inspector-section-value">
                IP: ${req.source_ip}<br>
                Country: ${req.country} (${req.country_code})<br>
                ISP: ${req.isp}<br>
                Location: ${req.latitude}, ${req.longitude}
            </div>
        </div>
        <div class="inspector-section">
            <span class="inspector-section-label">HTTP REQUEST</span>
            <div class="inspector-section-value">${req.method} ${escapeHtml(req.path)}</div>
        </div>
        <div class="inspector-section">
            <span class="inspector-section-label">USER AGENT</span>
            <div class="inspector-section-value">${escapeHtml(req.user_agent)}</div>
        </div>
        ${exploitSection}
        ${credSection}
        ${payloadSection}
        <div class="inspector-section">
            <span class="inspector-section-label">PAYLOAD SHA-256 HASH</span>
            <div class="inspector-section-value" style="font-size: 11px;">${req.payload_hash}</div>
        </div>
    `;
}

function closeInspector() {
    document.getElementById('inspector-drawer').classList.add('hidden');
    document.getElementById('inspector-backdrop').classList.add('hidden');
    selectedRequestId = null;
    document.querySelectorAll('#log-body tr').forEach(tr => tr.classList.remove('selected'));
}

function escapeHtml(str) {
    return str
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// Render Stats tab lists
function renderStatsPanel(stats) {
    renderStatsList('exploits-list', stats.top_exploits, 'cve');
    renderStatsList('ips-list', stats.top_ips);
    renderStatsList('creds-list', stats.top_usernames.map((u, idx) => {
        const pass = stats.top_passwords[idx] ? stats.top_passwords[idx].name : "";
        return { name: `${u.name}:${pass}`, count: u.count };
    }));
    renderStatsList('geo-list', stats.top_countries, 'extra');
    renderStatsList('ua-list', stats.top_user_agents);
    renderStatsList('methods-list', stats.top_methods);
    renderStatsList('payload-size-list', stats.payload_size_buckets);
    renderStatsList('payload-hash-list', stats.top_payload_hashes);
}

function renderStatsList(containerId, data, extraKey = null) {
    const list = document.getElementById(containerId);
    list.innerHTML = '';
    
    if (data.length === 0) {
        list.innerHTML = `<div style="text-align:center; color:var(--text-secondary); font-size:12px; margin-top:20px;">No data recorded yet</div>`;
        return;
    }
    
    const maxVal = data[0].count;
    
    data.forEach(item => {
        const percent = maxVal > 0 ? (item.count / maxVal) * 100 : 0;
        const div = document.createElement('div');
        div.classList.add('stats-item');
        
        let label = item.name;
        if (extraKey === 'cve' && item.extra) {
            label = `${item.name} <span style="font-size:9px; color:var(--accent-red); opacity:0.8;">(${item.extra})</span>`;
        } else if (extraKey === 'extra' && item.extra) {
            label = `<span class="flag-icon" style="background-image: url('https://flagcdn.com/16x12/${item.extra.toLowerCase()}.png')"></span> ${item.name}`;
        }
        
        div.innerHTML = `
            <div class="stats-meta">
                <span class="stats-name">${label}</span>
                <span class="stats-count">${item.count}</span>
            </div>
            <div class="stats-bar-bg">
                <div class="stats-bar-fill" style="width: ${percent}%"></div>
            </div>
        `;
        list.appendChild(div);
    });
}

function updateGlobalMetrics(global) {
    document.getElementById('total-requests').innerText = global.total_requests;
    document.getElementById('rpm').innerText = global.requests_per_minute.toFixed(1);
    
    if (global.seconds_since_last_request !== null && lastIncidentTime === null) {
        // Calibrate timer from server
        lastIncidentTime = new Date(Date.now() - global.seconds_since_last_request * 1000);
    }
}

// --- Ticking Incidents Timer ---
function startTickingTimer() {
    if (timerInterval) clearInterval(timerInterval);
    
    timerInterval = setInterval(() => {
        const timerEl = document.getElementById('last-incident-timer');
        if (streamPaused || !lastIncidentTime) {
            return;
        }
        
        const diffMs = Date.now() - lastIncidentTime.getTime();
        const diffSec = (diffMs / 1000).toFixed(1);
        timerEl.innerText = `${diffSec}s`;
    }, 100);
}

// --- Toggle Controls ---

function toggleSound() {
    soundEnabled = !soundEnabled;
    const btn = document.getElementById('geiger-btn');
    if (soundEnabled) {
        if (audioCtx.state === 'suspended') {
            audioCtx.resume();
        }
        btn.classList.add('active');
        btn.innerHTML = `<i class="fa-solid fa-volume-high"></i> <span class="control-text">GEIGER AUDIO</span>`;
    } else {
        btn.classList.remove('active');
        btn.innerHTML = `<i class="fa-solid fa-volume-xmark"></i> <span class="control-text">GEIGER OFF</span>`;
    }
}

function setStreamPaused(paused) {
    streamPaused = paused;
    const btn = document.getElementById('pause-btn');
    const indicator = document.querySelector('.status-indicator');
    
    if (streamPaused) {
        btn.classList.add('active-red');
        btn.innerHTML = `<i class="fa-solid fa-play"></i> <span class="control-text">RESUME FEED</span>`;
        indicator.classList.add('paused');
        indicator.innerHTML = `<span class="pulse-dot"></span> PAUSED`;
    } else {
        btn.classList.remove('active-red');
        btn.innerHTML = `<i class="fa-solid fa-pause"></i> <span class="control-text">PAUSE FEED</span>`;
        indicator.classList.remove('paused');
        indicator.innerHTML = `<span class="pulse-dot"></span> LIVE`;
        
        // Sync any queued items
        if (requestsQueue.length > 0) {
            console.log(`[Sync] Merging ${requestsQueue.length} queued requests.`);
            // Sort queued requests in ascending order of time so they list correctly
            requestsQueue.forEach(req => {
                requestsList.unshift(req);
                if (requestsList.length > 50) {
                    requestsList.pop();
                }
            });
            requestsQueue = [];
            
            lastIncidentTime = new Date();
            renderLogTable();
            refreshStats();
        }
    }
}

// --- Search functionality ---
let searchDebounce;
document.getElementById('search-input').addEventListener('input', (e) => {
    const val = e.target.value.trim();
    searchQuery = val;
    
    const clearBtn = document.getElementById('clear-search-btn');
    if (val !== "") {
        clearBtn.classList.remove('hidden');
    } else {
        clearBtn.classList.add('hidden');
    }

    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(performSearch, 300);
});

document.getElementById('clear-search-btn').addEventListener('click', () => {
    document.getElementById('search-input').value = "";
    searchQuery = "";
    document.getElementById('clear-search-btn').classList.add('hidden');
    performSearch();
});

async function performSearch() {
    if (searchQuery === "") {
        document.getElementById('feed-title').textContent = 'LIVE FEED (LAST 50)';
        loadInitialData();
        return;
    }

    try {
        const res = await fetch(`/api/search?q=${encodeURIComponent(searchQuery)}`);
        if (res.ok) {
            requestsList = await res.json();
            document.getElementById('feed-title').textContent =
                `SEARCH RESULTS (${requestsList.length} of up to 500)`;
            renderLogTable();
        }
    } catch (e) {
        console.error("Search failed", e);
    }
}

// Bind Button Clicks
document.getElementById('geiger-btn').addEventListener('click', toggleSound);
document.getElementById('pause-btn').addEventListener('click', () => setStreamPaused(!streamPaused));
document.getElementById('close-inspector-btn').addEventListener('click', closeInspector);
document.getElementById('inspector-backdrop').addEventListener('click', closeInspector);

// Stats tab switcher
document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
        
        btn.classList.add('active');
        const tabId = btn.getAttribute('data-tab');
        document.getElementById(tabId).classList.add('active');
    });
});

// Static Country Code Mapping (approx centers)
function getCountryCoords(code) {
    const coords = {
        "US": [37.0902, -95.7129],
        "CA": [56.1304, -106.3468],
        "NZ": [-40.9006, 174.8860],
        "AU": [-25.2744, 133.7751],
        "CN": [35.8617, 104.1954],
        "JP": [36.2048, 138.2529],
        "GB": [55.3781, -3.4360],
        "FR": [46.2276, 2.2137],
        "DE": [51.1657, 10.4515],
        "BR": [-14.2350, -51.9253],
        "ZA": [-30.5595, 22.9375],
        "NL": [52.1326, 5.2913],
        "RU": [61.5240, 105.3188],
        "IN": [20.5937, 78.9629],
        "IT": [41.8719, 12.5674],
        "ES": [40.4637, -3.7492],
        "MX": [23.6345, -102.5528],
        "KR": [35.9078, 127.7669],
        "SG": [1.3521, 103.8198],
    };
    return coords[code] || [0, 0];
}

// Initial Boot
loadInitialData();
connectWebSocket();
startTickingTimer();

// Expose renderLogTable globally so the column-picker inline script can trigger
// a re-render after checkbox changes without needing to be part of the bundle.
window.renderLogTable = renderLogTable;
