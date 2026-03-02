#!/usr/bin/env node
'use strict';

/**
 * SP1 Mesh Viewer — real-time visualization of the mesh network
 * 
 * Connects to the gateway ESP32 via serial and displays:
 *   - All nodes and their positions
 *   - Certainty scores
 *   - RSSI measurements and distance estimates  
 *   - Consistency checks
 * 
 * Usage:
 *   node mesh-viewer.cjs                    # default serial port
 *   node mesh-viewer.cjs /dev/cu.usbserial  # specify port
 *   node mesh-viewer.cjs --web              # also start web viewer on :3008
 */

const fs = require('fs');
const path = require('path');
const http = require('http');

const SERIAL_PORT = process.argv[2] && !process.argv[2].startsWith('--') 
  ? process.argv[2] 
  : '/dev/cu.usbserial-2120';
const WEB_MODE = process.argv.includes('--web');
const WEB_PORT = 3008;

// --- Mesh state ---
const nodes = new Map();  // nodeId → { pos, certainty, peers, anchor, lastUpdate, ... }

function updateNode(data) {
  const existing = nodes.get(data.node) || {};
  nodes.set(data.node, {
    ...existing,
    id: data.node,
    pos: data.pos,
    certainty: data.cert,
    peerCount: data.peers,
    seq: data.seq,
    anchor: data.anchor,
    lastUpdate: Date.now(),
    peerDetails: existing.peerDetails || []
  });
}

function updatePeerDetail(hostNodeId, peerData) {
  const node = nodes.get(hostNodeId);
  if (!node) return;
  
  // Update or add peer detail
  const idx = node.peerDetails.findIndex(p => p.peer === peerData.peer);
  if (idx >= 0) {
    node.peerDetails[idx] = { ...peerData, lastUpdate: Date.now() };
  } else {
    node.peerDetails.push({ ...peerData, lastUpdate: Date.now() });
  }
}

// --- Terminal display ---
function clearScreen() {
  process.stdout.write('\x1b[2J\x1b[H');
}

function printMesh() {
  clearScreen();
  
  const now = Date.now();
  console.log('╔══════════════════════════════════════════════════════════════╗');
  console.log('║                SP1 MESH — SPATIAL LOCALIZATION              ║');
  console.log('╠══════════════════════════════════════════════════════════════╣');
  
  if (nodes.size === 0) {
    console.log('║  Waiting for beacons...                                      ║');
    console.log('╚══════════════════════════════════════════════════════════════╝');
    return;
  }
  
  // Sort: anchors first, then by ID
  const sorted = [...nodes.values()].sort((a, b) => {
    if (a.anchor && !b.anchor) return -1;
    if (!a.anchor && b.anchor) return 1;
    return a.id - b.id;
  });
  
  for (const node of sorted) {
    const age = ((now - node.lastUpdate) / 1000).toFixed(0);
    const role = node.anchor ? '⚓ ANCHOR' : '📡 PEER  ';
    const certBar = '█'.repeat(Math.round(node.certainty * 20)).padEnd(20, '░');
    
    console.log(`║                                                              ║`);
    console.log(`║  ${role} Node #${String(node.id).padEnd(3)} [${certBar}] ${(node.certainty * 100).toFixed(1).padStart(5)}%  ║`);
    console.log(`║  Position: (${node.pos[0]}, ${node.pos[1]}, ${node.pos[2]}) cm${' '.repeat(Math.max(0, 32 - `(${node.pos[0]}, ${node.pos[1]}, ${node.pos[2]}) cm`.length))}Peers: ${node.peerCount}   ║`);
    
    // Show peer details
    if (node.peerDetails && node.peerDetails.length > 0) {
      for (const p of node.peerDetails) {
        const peerAge = ((now - (p.lastUpdate || 0)) / 1000).toFixed(0);
        if (parseInt(peerAge) > 30) continue;  // Skip stale
        
        const consistStr = p.consist !== undefined ? `consist=${(p.consist * 100).toFixed(0)}%` : '';
        console.log(`║    → Peer #${String(p.peer).padEnd(3)} dist=${String(Math.round(p.dist)).padStart(5)}cm  rssi=${String(p.rssi.toFixed(1)).padStart(6)}  ${consistStr.padEnd(14)}  ║`);
      }
    }
  }
  
  console.log(`║                                                              ║`);
  console.log(`╠══════════════════════════════════════════════════════════════╣`);
  console.log(`║  Nodes: ${String(nodes.size).padEnd(4)} │ Updated: ${new Date().toLocaleTimeString().padEnd(12)} │ Port: serial ║`);
  console.log(`╚══════════════════════════════════════════════════════════════╝`);
}

// --- Web viewer ---
function startWebServer() {
  const html = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SP1 Mesh Viewer</title>
<style>
  body { background: #0a0a0a; color: #e0e0e0; font-family: 'SF Mono', monospace; margin: 20px; }
  h1 { color: #00ff88; font-size: 18px; }
  .node { background: #1a1a1a; border: 1px solid #333; border-radius: 8px; padding: 12px; margin: 8px 0; }
  .anchor { border-color: #00ff88; }
  .cert-bar { display: inline-block; height: 12px; background: #00ff88; border-radius: 3px; transition: width 0.5s; }
  .cert-bg { display: inline-block; width: 200px; height: 12px; background: #222; border-radius: 3px; }
  .label { color: #888; font-size: 12px; }
  .value { color: #fff; font-weight: bold; }
  .peer-row { color: #aaa; font-size: 12px; margin-left: 20px; }
  canvas { border: 1px solid #333; border-radius: 8px; margin-top: 16px; }
</style></head><body>
<h1>🛰 SP1 MESH — SPATIAL LOCALIZATION</h1>
<div id="nodes"></div>
<canvas id="map" width="600" height="600"></canvas>
<script>
async function refresh() {
  const res = await fetch('/api/state');
  const data = await res.json();
  
  let html = '';
  const sorted = data.sort((a,b) => (b.anchor?1:0) - (a.anchor?1:0) || a.id - b.id);
  
  for (const n of sorted) {
    const cls = n.anchor ? 'node anchor' : 'node';
    const role = n.anchor ? '⚓ ANCHOR' : '📡 PEER';
    const certPct = (n.certainty * 100).toFixed(1);
    html += '<div class="' + cls + '">';
    html += '<b>' + role + ' Node #' + n.id + '</b> ';
    html += '<span class="cert-bg"><span class="cert-bar" style="width:' + (n.certainty*200) + 'px"></span></span> ' + certPct + '%<br>';
    html += '<span class="label">Position:</span> <span class="value">(' + n.pos.join(', ') + ') cm</span> ';
    html += '<span class="label">Peers:</span> <span class="value">' + n.peerCount + '</span>';
    if (n.peerDetails) {
      for (const p of n.peerDetails) {
        html += '<div class="peer-row">→ Peer #' + p.peer + ' dist=' + Math.round(p.dist) + 'cm rssi=' + p.rssi.toFixed(1);
        if (p.consist !== undefined) html += ' consist=' + (p.consist*100).toFixed(0) + '%';
        html += '</div>';
      }
    }
    html += '</div>';
  }
  document.getElementById('nodes').innerHTML = html;
  
  // Draw 2D map
  const canvas = document.getElementById('map');
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#0a0a0a';
  ctx.fillRect(0, 0, 600, 600);
  
  // Find bounds
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const n of data) {
    minX = Math.min(minX, n.pos[0]); maxX = Math.max(maxX, n.pos[0]);
    minY = Math.min(minY, n.pos[1]); maxY = Math.max(maxY, n.pos[1]);
  }
  const pad = 100;
  minX -= pad; maxX += pad; minY -= pad; maxY += pad;
  const scale = (v, min, max) => 50 + (v - min) / (max - min || 1) * 500;
  
  // Draw connections
  ctx.strokeStyle = '#333';
  ctx.lineWidth = 1;
  for (const n of data) {
    if (!n.peerDetails) continue;
    for (const p of n.peerDetails) {
      const peer = data.find(d => d.id === p.peer);
      if (!peer) continue;
      ctx.beginPath();
      ctx.moveTo(scale(n.pos[0], minX, maxX), scale(n.pos[1], minY, maxY));
      ctx.lineTo(scale(peer.pos[0], minX, maxX), scale(peer.pos[1], minY, maxY));
      ctx.stroke();
    }
  }
  
  // Draw nodes
  for (const n of data) {
    const x = scale(n.pos[0], minX, maxX);
    const y = scale(n.pos[1], minY, maxY);
    const r = 8 + n.certainty * 12;
    
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fillStyle = n.anchor ? '#00ff88' : ('rgba(0,150,255,' + (0.3 + n.certainty * 0.7) + ')');
    ctx.fill();
    ctx.strokeStyle = '#fff';
    ctx.lineWidth = 1;
    ctx.stroke();
    
    ctx.fillStyle = '#fff';
    ctx.font = '12px monospace';
    ctx.textAlign = 'center';
    ctx.fillText('#' + n.id, x, y - r - 4);
    ctx.fillStyle = '#888';
    ctx.font = '10px monospace';
    ctx.fillText((n.certainty*100).toFixed(0) + '%', x, y + r + 12);
  }
}
setInterval(refresh, 1000);
refresh();
</script></body></html>`;

  const server = http.createServer((req, res) => {
    if (req.url === '/api/state') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify([...nodes.values()]));
    } else {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(html);
    }
  });
  
  server.listen(WEB_PORT, () => {
    console.log(`Web viewer: http://localhost:${WEB_PORT}`);
  });
}

// --- Main ---
async function run() {
  const { SerialPort } = require('serialport');
  const { ReadlineParser } = require('@serialport/parser-readline');
  
  console.log(`Connecting to ${SERIAL_PORT}...`);
  
  const port = new SerialPort({ path: SERIAL_PORT, baudRate: 115200 });
  const parser = port.pipe(new ReadlineParser({ delimiter: '\n' }));
  
  let currentNodeId = null;
  
  port.on('open', () => {
    console.log(`Connected. Listening for beacons...\n`);
    if (WEB_MODE) startWebServer();
  });
  
  parser.on('data', (line) => {
    line = line.trim();
    if (!line.startsWith('{') && !line.startsWith(' ')) return;
    
    try {
      const data = JSON.parse(line.trim());
      
      if (data.node !== undefined) {
        // Node status line
        updateNode(data);
        currentNodeId = data.node;
      } else if (data.peer !== undefined && currentNodeId !== null) {
        // Peer detail line
        updatePeerDetail(currentNodeId, data);
      }
    } catch {
      // Not JSON, skip
    }
  });
  
  // Refresh terminal display every 2 seconds
  setInterval(printMesh, 2000);
}

run().catch(console.error);
