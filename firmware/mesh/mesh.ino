/**
 * SP1 Mesh Node — Spatial Localization by Peer Attestation
 * 
 * Every node runs identical firmware. The only difference is configuration:
 * genesis anchors have a known position and start with certainty=1.0.
 * All other nodes start with certainty=0.0 and get located by the mesh.
 * 
 * Every transmission is simultaneously:
 *   1. A self-locating beacon (observers measure RSSI → refine sender's position)
 *   2. A neighbor-verifying probe (sender measures observers' RSSI → cross-check)
 *   3. An environment mapper (asymmetric RSSI reveals obstacles)
 * 
 * The mesh doesn't just carry data. Every packet IS a spatial measurement.
 * Talking IS sensing. Sensing IS talking.
 * 
 * Hardware: ESP32-WROOM (Freenove kit)
 * Radio: ESP-NOW (2.4 GHz, ~100-200m outdoor range)
 */

#include <esp_now.h>
#include <WiFi.h>
#include <EEPROM.h>

// =====================================================
//  CONFIGURATION — edit per device before flashing
// =====================================================

// Set to true for genesis anchors (known position)
#define IS_ANCHOR false

// Anchor position in centimeters (relative to arbitrary origin)
// Only used if IS_ANCHOR is true
#define ANCHOR_X 0
#define ANCHOR_Y 0
#define ANCHOR_Z 0

// Node ID — unique per device (0-255)
// Anchors: 1, 2, 3. Others: 10+
#define NODE_ID 10

// =====================================================
//  Protocol constants
// =====================================================

#define LED_PIN 2
#define SERIAL_BAUD 115200

#define MAX_PEERS 20           // Max tracked neighbors
#define BEACON_INTERVAL 1000   // ms between beacons
#define RSSI_HISTORY 64        // RSSI samples to keep per peer
#define CERTAINTY_DECAY 0.9999 // Per-beacon decay (slow drift toward recalibration)
#define MIN_PEERS_FOR_LOC 3    // Need at least 3 observers to trilaterate
#define POSITION_ALPHA 0.05    // EMA smoothing for position updates (lower = smoother)

// ESP-NOW broadcast address
uint8_t broadcastMAC[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// =====================================================
//  Data structures
// =====================================================

// 3D position in centimeters
struct Vec3 {
  float x, y, z;
};

// RSSI ring buffer for one peer
struct RSSIBuffer {
  int8_t samples[RSSI_HISTORY];
  uint8_t head;
  uint8_t count;
  
  void push(int8_t rssi) {
    samples[head] = rssi;
    head = (head + 1) % RSSI_HISTORY;
    if (count < RSSI_HISTORY) count++;
  }
  
  // Trimmed mean — discard top/bottom 10% then average
  float trimmedMean() const {
    if (count == 0) return -100.0;
    if (count < 5) {
      // Too few for trimming, just average
      float sum = 0;
      for (int i = 0; i < count; i++) sum += samples[i];
      return sum / count;
    }
    
    // Copy and sort
    int8_t sorted[RSSI_HISTORY];
    memcpy(sorted, samples, count);
    for (int i = 0; i < count - 1; i++)
      for (int j = i + 1; j < count; j++)
        if (sorted[j] > sorted[i]) { int8_t t = sorted[i]; sorted[i] = sorted[j]; sorted[j] = t; }
    
    int trim = count / 10;  // 10% each end
    if (trim < 1) trim = 1;
    float sum = 0;
    int n = 0;
    for (int i = trim; i < count - trim; i++) {
      sum += sorted[i];
      n++;
    }
    return n > 0 ? sum / n : -100.0;
  }
};

// A known peer in the mesh
struct Peer {
  uint8_t mac[6];
  uint8_t nodeId;
  bool active;
  
  Vec3 position;           // Peer's claimed/computed position
  float certainty;         // 0.0 = unknown, 1.0 = genesis anchor
  
  RSSIBuffer rssiFrom;     // RSSI we measured from this peer's transmissions
  RSSIBuffer rssiTo;       // RSSI this peer measured from our transmissions (reported back)
  
  uint32_t lastSeen;       // millis() of last beacon received
  uint32_t firstSeen;      // millis() of first beacon
  uint32_t beaconCount;    // Total beacons received from this peer
};

// Beacon packet — broadcast every BEACON_INTERVAL ms
// This is the only packet type. Every beacon is a measurement.
struct __attribute__((packed)) BeaconPacket {
  uint8_t magic[3];        // "SP1"
  uint8_t nodeId;
  
  // Sender's current position estimate (cm, int16)
  int16_t posX;
  int16_t posY;
  int16_t posZ;
  
  // Sender's certainty (0-255 mapped to 0.0-1.0)
  uint8_t certainty;
  
  // Sender's peer count (how many nodes it sees)
  uint8_t peerCount;
  
  // Sender's beacon sequence number
  uint16_t seq;
  
  // RSSI reports: "here's what I measured from you"
  // Up to 8 neighbor RSSI reports piggy-backed on each beacon
  uint8_t rssiReportCount;
  struct __attribute__((packed)) {
    uint8_t nodeId;        // Which neighbor
    int8_t  rssi;          // What we measured from them
  } rssiReports[8];
};

// =====================================================
//  Global state
// =====================================================

Peer peers[MAX_PEERS];
int peerCount = 0;

Vec3 myPosition;
float myCertainty;
uint8_t myMAC[6];
uint16_t beaconSeq = 0;

unsigned long lastBeaconTime = 0;
unsigned long lastPrintTime = 0;

// =====================================================
//  Peer management
// =====================================================

Peer* findPeer(uint8_t nodeId) {
  for (int i = 0; i < peerCount; i++) {
    if (peers[i].active && peers[i].nodeId == nodeId) return &peers[i];
  }
  return nullptr;
}

Peer* findPeerByMAC(const uint8_t *mac) {
  for (int i = 0; i < peerCount; i++) {
    if (peers[i].active && memcmp(peers[i].mac, mac, 6) == 0) return &peers[i];
  }
  return nullptr;
}

Peer* addPeer(const uint8_t *mac, uint8_t nodeId) {
  // Check if exists
  Peer *existing = findPeer(nodeId);
  if (existing) return existing;
  
  // Find empty slot
  if (peerCount >= MAX_PEERS) {
    // Evict oldest inactive peer
    uint32_t oldest = UINT32_MAX;
    int oldestIdx = -1;
    for (int i = 0; i < peerCount; i++) {
      if (peers[i].lastSeen < oldest) {
        oldest = peers[i].lastSeen;
        oldestIdx = i;
      }
    }
    if (oldestIdx >= 0) {
      peers[oldestIdx].active = false;
      // Reuse slot
      Peer *p = &peers[oldestIdx];
      memset(p, 0, sizeof(Peer));
      memcpy(p->mac, mac, 6);
      p->nodeId = nodeId;
      p->active = true;
      p->firstSeen = millis();
      p->lastSeen = millis();
      return p;
    }
    return nullptr;
  }
  
  Peer *p = &peers[peerCount++];
  memset(p, 0, sizeof(Peer));
  memcpy(p->mac, mac, 6);
  p->nodeId = nodeId;
  p->active = true;
  p->firstSeen = millis();
  p->lastSeen = millis();
  return p;
}

// =====================================================
//  RSSI → Distance estimation
// =====================================================

// Log-distance path loss model
// d = 10^((RSSI_ref - RSSI) / (10 * n))
// Parameters calibrated per environment (start with defaults)
float rssiRefAt1m = -40.0;  // RSSI at 1 meter (calibrate!)
float pathLossExp = 2.5;     // Path loss exponent (2.0=free space, 2.5-3.5=indoor)

float rssiToDistance(float rssi) {
  float d = pow(10.0, (rssiRefAt1m - rssi) / (10.0 * pathLossExp));
  if (d < 0.01) d = 0.01;
  if (d > 100.0) d = 100.0;  // Cap at 100m
  return d * 100.0;  // Return cm
}

// =====================================================
//  Trilateration — weighted least-squares
// =====================================================

// Given N observers with known positions and estimated distances,
// compute the most likely position of the target.
// 
// Uses iterative gradient descent with certainty weighting.
// More certain observers pull harder.

Vec3 trilaterate(Vec3 *obsPositions, float *distances, float *weights, int n) {
  if (n < 3) return myPosition;  // Can't trilaterate with < 3
  
  // Initial guess: weighted centroid of observers
  Vec3 pos = {0, 0, 0};
  float wSum = 0;
  for (int i = 0; i < n; i++) {
    pos.x += obsPositions[i].x * weights[i];
    pos.y += obsPositions[i].y * weights[i];
    pos.z += obsPositions[i].z * weights[i];
    wSum += weights[i];
  }
  if (wSum > 0) {
    pos.x /= wSum; pos.y /= wSum; pos.z /= wSum;
  }
  
  // Gradient descent — 50 iterations
  float lr = 0.1;
  for (int iter = 0; iter < 50; iter++) {
    float gx = 0, gy = 0, gz = 0;
    
    for (int i = 0; i < n; i++) {
      float dx = pos.x - obsPositions[i].x;
      float dy = pos.y - obsPositions[i].y;
      float dz = pos.z - obsPositions[i].z;
      float dist = sqrt(dx*dx + dy*dy + dz*dz);
      if (dist < 0.01) dist = 0.01;
      
      float err = dist - distances[i];
      float w = weights[i];
      
      // Gradient of weighted squared error
      gx += w * err * (dx / dist);
      gy += w * err * (dy / dist);
      gz += w * err * (dz / dist);
    }
    
    pos.x -= lr * gx;
    pos.y -= lr * gy;
    pos.z -= lr * gz;
    
    // Reduce learning rate
    lr *= 0.95;
  }
  
  return pos;
}

// =====================================================
//  Position update — called after receiving a beacon
// =====================================================

void updateMyPosition() {
  if (IS_ANCHOR) return;  // Anchors don't move
  
  // Collect observers with sufficient certainty
  Vec3 obsPos[MAX_PEERS];
  float obsDist[MAX_PEERS];
  float obsWeight[MAX_PEERS];
  int obsCount = 0;
  
  for (int i = 0; i < peerCount && obsCount < MAX_PEERS; i++) {
    Peer &p = peers[i];
    if (!p.active) continue;
    if (p.certainty < 0.01) continue;         // Unknown position, skip
    if (p.rssiFrom.count < 3) continue;        // Need at least 3 samples
    if (millis() - p.lastSeen > 10000) continue; // Stale
    
    float avgRSSI = p.rssiFrom.trimmedMean();
    float dist = rssiToDistance(avgRSSI);
    
    obsPos[obsCount] = p.position;
    obsDist[obsCount] = dist;
    // Weight = peer certainty × sqrt(sample count) — more samples + more certain = more influence
    obsWeight[obsCount] = p.certainty * sqrt((float)p.rssiFrom.count);
    obsCount++;
  }
  
  if (obsCount < MIN_PEERS_FOR_LOC) return;  // Not enough observers
  
  Vec3 newPos = trilaterate(obsPos, obsDist, obsWeight, obsCount);
  
  // EMA smooth the position update
  if (myCertainty < 0.01) {
    // First localization — jump directly
    myPosition = newPos;
    myCertainty = 0.1;  // Initial certainty is low
  } else {
    myPosition.x += POSITION_ALPHA * (newPos.x - myPosition.x);
    myPosition.y += POSITION_ALPHA * (newPos.y - myPosition.y);
    myPosition.z += POSITION_ALPHA * (newPos.z - myPosition.z);
  }
  
  // Update certainty based on observation quality
  // More observers with higher certainty → our certainty grows
  float avgObsCertainty = 0;
  for (int i = 0; i < obsCount; i++) avgObsCertainty += obsWeight[i];
  avgObsCertainty /= obsCount;
  
  // Certainty grows toward the average observer certainty, but slowly
  float targetCertainty = min(0.95f, avgObsCertainty * 0.9f);
  myCertainty += 0.01 * (targetCertainty - myCertainty);
  if (myCertainty > 0.99 && !IS_ANCHOR) myCertainty = 0.99;  // Never reach 1.0 unless anchor
  
  // Apply slow decay — position must be continuously confirmed
  myCertainty *= CERTAINTY_DECAY;
}

// =====================================================
//  Consistency checking
// =====================================================

// Check if a peer's claimed position is consistent with our RSSI measurements
// Returns 0.0 (inconsistent) to 1.0 (perfectly consistent)
float checkConsistency(Peer &p) {
  if (p.rssiFrom.count < 5) return 0.5;  // Not enough data
  if (myCertainty < 0.1) return 0.5;      // We don't know where we are
  
  float avgRSSI = p.rssiFrom.trimmedMean();
  float measuredDist = rssiToDistance(avgRSSI);
  
  // Compute expected distance from positions
  float dx = myPosition.x - p.position.x;
  float dy = myPosition.y - p.position.y;
  float dz = myPosition.z - p.position.z;
  float expectedDist = sqrt(dx*dx + dy*dy + dz*dz);
  
  // How close is measured to expected?
  float maxDist = max(measuredDist, expectedDist);
  if (maxDist < 10.0) return 1.0;  // Both very close, fine
  
  float ratio = min(measuredDist, expectedDist) / maxDist;
  return ratio;  // 1.0 = perfect match, 0.0 = totally off
}

// =====================================================
//  ESP-NOW callbacks
// =====================================================

void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  if (len < sizeof(BeaconPacket)) return;
  
  const BeaconPacket *beacon = (const BeaconPacket *)data;
  if (beacon->magic[0] != 'S' || beacon->magic[1] != 'P' || beacon->magic[2] != '1') return;
  if (beacon->nodeId == NODE_ID) return;  // Ignore our own (shouldn't happen with ESP-NOW)
  
  int8_t rssi = info->rx_ctrl->rssi;
  
  // Find or create peer
  Peer *p = addPeer(info->src_addr, beacon->nodeId);
  if (!p) return;
  
  // Update peer info
  p->lastSeen = millis();
  p->beaconCount++;
  p->position.x = beacon->posX;
  p->position.y = beacon->posY;
  p->position.z = beacon->posZ;
  p->certainty = beacon->certainty / 255.0;
  
  // Record RSSI from this peer
  p->rssiFrom.push(rssi);
  
  // Check if this beacon includes an RSSI report about us
  for (int i = 0; i < beacon->rssiReportCount && i < 8; i++) {
    if (beacon->rssiReports[i].nodeId == NODE_ID) {
      // This peer is telling us what RSSI they measured from our transmissions
      p->rssiTo.push(beacon->rssiReports[i].rssi);
      break;
    }
  }
  
  // Recalculate our position
  updateMyPosition();
}

void onDataSent(const esp_now_send_info_t *info, esp_now_send_status_t status) {
  // silent
}

// =====================================================
//  Beacon transmission
// =====================================================

void sendBeacon() {
  BeaconPacket beacon;
  memcpy(beacon.magic, "SP1", 3);
  beacon.nodeId = NODE_ID;
  beacon.posX = (int16_t)myPosition.x;
  beacon.posY = (int16_t)myPosition.y;
  beacon.posZ = (int16_t)myPosition.z;
  beacon.certainty = (uint8_t)(myCertainty * 255.0);
  
  // Count active peers
  uint8_t activePeers = 0;
  for (int i = 0; i < peerCount; i++) {
    if (peers[i].active && millis() - peers[i].lastSeen < 10000) activePeers++;
  }
  beacon.peerCount = activePeers;
  beacon.seq = beaconSeq++;
  
  // Piggyback RSSI reports — tell neighbors what we measured from them
  beacon.rssiReportCount = 0;
  for (int i = 0; i < peerCount && beacon.rssiReportCount < 8; i++) {
    Peer &p = peers[i];
    if (!p.active || p.rssiFrom.count == 0) continue;
    if (millis() - p.lastSeen > 10000) continue;
    
    beacon.rssiReports[beacon.rssiReportCount].nodeId = p.nodeId;
    beacon.rssiReports[beacon.rssiReportCount].rssi = p.rssiFrom.samples[(p.rssiFrom.head - 1 + RSSI_HISTORY) % RSSI_HISTORY];  // Most recent
    beacon.rssiReportCount++;
  }
  
  // Broadcast to all
  esp_now_send(broadcastMAC, (uint8_t*)&beacon, sizeof(BeaconPacket));
}

// =====================================================
//  Serial output — status for the gateway agent
// =====================================================

void printStatus() {
  // Self
  Serial.printf("{\"node\":%d,\"pos\":[%.0f,%.0f,%.0f],\"cert\":%.3f,\"peers\":%d,\"seq\":%u,\"anchor\":%s}\n",
    NODE_ID, myPosition.x, myPosition.y, myPosition.z,
    myCertainty, peerCount, beaconSeq,
    IS_ANCHOR ? "true" : "false");
  
  // Peers
  for (int i = 0; i < peerCount; i++) {
    Peer &p = peers[i];
    if (!p.active) continue;
    
    float avgRSSI = p.rssiFrom.trimmedMean();
    float dist = rssiToDistance(avgRSSI);
    float consistency = checkConsistency(p);
    uint32_t age = (millis() - p.lastSeen) / 1000;
    
    Serial.printf("  {\"peer\":%d,\"pos\":[%.0f,%.0f,%.0f],\"cert\":%.3f,"
      "\"rssi\":%.1f,\"dist\":%.0f,\"consist\":%.2f,"
      "\"samples\":%d,\"beacons\":%lu,\"age\":%lus}\n",
      p.nodeId, p.position.x, p.position.y, p.position.z,
      p.certainty, avgRSSI, dist, consistency,
      p.rssiFrom.count, p.beaconCount, age);
  }
}

// =====================================================
//  Setup
// =====================================================

void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(1000);
  
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);
  
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  
  // Get our MAC
  String mac = WiFi.macAddress();
  sscanf(mac.c_str(), "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
    &myMAC[0], &myMAC[1], &myMAC[2], &myMAC[3], &myMAC[4], &myMAC[5]);
  
  // Initialize position
  if (IS_ANCHOR) {
    myPosition = { ANCHOR_X, ANCHOR_Y, ANCHOR_Z };
    myCertainty = 1.0;
  } else {
    myPosition = { 0, 0, 0 };
    myCertainty = 0.0;
  }
  
  Serial.println("========================================");
  Serial.printf("  SP1 Mesh Node #%d\n", NODE_ID);
  Serial.println("========================================");
  Serial.printf("  MAC:       %s\n", mac.c_str());
  Serial.printf("  Role:      %s\n", IS_ANCHOR ? "GENESIS ANCHOR" : "PEER");
  if (IS_ANCHOR) {
    Serial.printf("  Position:  (%d, %d, %d) cm\n", ANCHOR_X, ANCHOR_Y, ANCHOR_Z);
  }
  Serial.printf("  Certainty: %.1f\n", myCertainty);
  Serial.println("========================================");
  
  // Blink pattern: anchors = solid, peers = fast blink
  if (IS_ANCHOR) {
    digitalWrite(LED_PIN, HIGH);
    delay(1000);
    digitalWrite(LED_PIN, LOW);
  } else {
    for (int i = 0; i < 10; i++) {
      digitalWrite(LED_PIN, HIGH); delay(50);
      digitalWrite(LED_PIN, LOW); delay(50);
    }
  }
  
  // Init ESP-NOW
  if (esp_now_init() != ESP_OK) {
    Serial.println("[ERR] ESP-NOW init failed!");
    return;
  }
  
  esp_now_register_recv_cb(onDataRecv);
  esp_now_register_send_cb(onDataSent);
  
  // Add broadcast peer (for sending beacons to all)
  esp_now_peer_info_t bcastPeer;
  memset(&bcastPeer, 0, sizeof(bcastPeer));
  memcpy(bcastPeer.peer_addr, broadcastMAC, 6);
  bcastPeer.channel = 0;
  bcastPeer.encrypt = false;
  esp_now_add_peer(&bcastPeer);
  
  Serial.printf("[OK] Node #%d ready — beaconing every %dms\n", NODE_ID, BEACON_INTERVAL);
}

// =====================================================
//  Main loop
// =====================================================

void loop() {
  unsigned long now = millis();
  
  // Send beacon
  if (now - lastBeaconTime >= BEACON_INTERVAL) {
    lastBeaconTime = now;
    sendBeacon();
    
    // Quick LED blink on beacon
    digitalWrite(LED_PIN, HIGH);
    delay(10);
    digitalWrite(LED_PIN, LOW);
  }
  
  // Print status every 5 seconds
  if (now - lastPrintTime >= 5000) {
    lastPrintTime = now;
    printStatus();
  }
  
  delay(1);
}
