/**
 * SP1 Sensor Node (Node B)
 * 
 * ESP32 with sensors. Periodically takes readings, requests peer
 * attestations over ESP-NOW, then forwards the complete claim +
 * attestations to the gateway for BSV broadcast.
 * 
 * M1 sensors:
 *   - Touch (capacitive, GPIO4)
 *   - Temperature (internal, approximate — or external DHT22 if wired)
 * 
 * Hardware: Freenove ESP32-WROOM
 * MAC: 00:70:07:0E:6D:14
 */

#include <esp_now.h>
#include <WiFi.h>
#include "../sp1.h"

#define LED_PIN 2
#define TOUCH_PIN T0          // GPIO4
#define TOUCH_THRESHOLD 70    // Below = touched
#define SENSE_INTERVAL 30000  // Periodic reading every 30s
#define ATTEST_TIMEOUT 3000   // Wait 3s for peer attestations

// Gateway (Node A) MAC
uint8_t gatewayMAC[] = {0x00, 0x70, 0x07, 0x0D, 0x73, 0x18};

// This node's position (hardcoded for M1)
GridCell myGrid;
uint8_t myMAC[6];

// Attestation collection state
#define MAX_ATTESTATIONS 4
SP1Attestation attestations[MAX_ATTESTATIONS];
int attestCount = 0;
bool waitingForAttestations = false;
unsigned long attestStartTime = 0;

// Current claim being attested
SP1Claim currentClaim;

// Timing
unsigned long lastSenseTime = 0;
unsigned long lastTouchTime = 0;

esp_now_peer_info_t peerInfo;

void blinkLED(int times, int ms) {
  for (int i = 0; i < times; i++) {
    digitalWrite(LED_PIN, HIGH); delay(ms);
    digitalWrite(LED_PIN, LOW);  delay(ms);
  }
}

char* macStr(const uint8_t *mac) {
  static char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return buf;
}

char* hexStr(const uint8_t *data, int len) {
  static char buf[64];
  int pos = 0;
  for (int i = 0; i < len && pos < 62; i++) {
    pos += snprintf(buf + pos, sizeof(buf) - pos, "%02x", data[i]);
  }
  buf[pos] = '\0';
  return buf;
}

// --- Read internal temperature sensor (ESP32 has one, very rough) ---
float readInternalTemp() {
  // ESP32 internal temp sensor — gives die temperature, not ambient
  // Good enough for M1 proof of concept
  return temperatureRead();
}

// --- Build and broadcast a spatial claim ---
void makeClaim(uint8_t sensorType, const uint8_t *sensorData, uint8_t dataLen) {
  // Build claim
  currentClaim.version = SP1_VERSION;
  currentClaim.type = SP1_TYPE_SENSE;
  memset(currentClaim.claimerPKH, 0, 20);  // Gateway fills this
  currentClaim.gridCell = myGrid;
  currentClaim.timestamp = millis() / 1000;  // No RTC — gateway uses real time
  currentClaim.sensorType = sensorType;
  memcpy(currentClaim.sensorData, sensorData, dataLen);
  currentClaim.sensorDataLen = dataLen;

  // Broadcast attestation request to all peers
  AttestReq req;
  req.msgType = MSG_ATTEST_REQ;
  memcpy(req.claimerMAC, myMAC, 6);
  req.gridCell = myGrid;
  req.timestamp = currentClaim.timestamp;
  req.sensorType = sensorType;
  memcpy(req.sensorData, sensorData, dataLen);
  req.sensorDataLen = dataLen;

  uint8_t buf[64];
  int bufLen = serializeAttestReq(req, buf, sizeof(buf));
  if (bufLen <= 0) {
    Serial.println("[ERR] Failed to serialize attest request");
    return;
  }

  // Send to gateway (which is also a peer)
  esp_now_send(gatewayMAC, buf, bufLen);

  // Start collecting attestations
  attestCount = 0;
  waitingForAttestations = true;
  attestStartTime = millis();

  Serial.printf("[CLAIM] type=%d sensor=%d data=%s\n",
    SP1_TYPE_SENSE, sensorType, hexStr(sensorData, dataLen));
}

// --- Called when attestation collection is done ---
void finalizeClaim() {
  waitingForAttestations = false;

  Serial.printf("[FINALIZE] Got %d attestation(s)\n", attestCount);

  // Send the complete claim + attestations to gateway via ESP-NOW
  // Gateway will read these from its serial log (it logged them as they arrived)
  // Send a "finalize" marker so the gateway agent knows to build the TX

  // Build a summary JSON for the gateway agent (arrives via gateway's serial)
  char summary[250];
  int pos = snprintf(summary, sizeof(summary),
    "{\"type\":\"sp1_ready\",\"from\":\"%s\","
    "\"sensorType\":%d,\"sensorData\":\"%s\","
    "\"gridCell\":\"%s\",\"peers\":%d",
    macStr(myMAC),
    currentClaim.sensorType,
    hexStr(currentClaim.sensorData, currentClaim.sensorDataLen),
    hexStr(currentClaim.gridCell.bytes, 6),
    attestCount);

  // Add first attestation summary if we have one
  if (attestCount > 0) {
    pos += snprintf(summary + pos, sizeof(summary) - pos,
      ",\"att0_dist\":%u,\"att0_conf\":%u,\"att0_rssi\":%d",
      attestations[0].distance_cm,
      attestations[0].confidence,
      attestations[0].rssi);
  }

  pos += snprintf(summary + pos, sizeof(summary) - pos, "}");

  // Send to gateway via ESP-NOW
  esp_now_send(gatewayMAC, (uint8_t*)summary, strlen(summary));

  blinkLED(attestCount > 0 ? 3 : 1, 100);
}

// --- ESP-NOW receive ---
void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  if (len < 1) return;

  int8_t rssi = info->rx_ctrl->rssi;
  uint8_t msgType = data[0];

  switch (msgType) {
    case MSG_ATTEST_RES: {
      // Peer is attesting our claim
      AttestRes res;
      if (!deserializeAttestRes(data, len, res)) return;

      if (waitingForAttestations && attestCount < MAX_ATTESTATIONS) {
        SP1Attestation &att = attestations[attestCount];
        memcpy(att.peerMAC, res.peerMAC, 6);
        memset(att.peerPKH, 0, 20);  // Gateway fills
        att.distance_cm = res.distance_cm;
        att.confidence = res.confidence;
        att.method = res.method;
        att.rssi = res.rssi;
        attestCount++;

        Serial.printf("[ATTEST] Peer %s: dist=%ucm conf=%u rssi=%d\n",
          macStr(res.peerMAC), res.distance_cm, res.confidence, res.rssi);
      }
      break;
    }

    case MSG_ATTEST_REQ: {
      // Another node wants attestation from us
      // In M1 with 2 nodes, gateway handles this, but support it anyway
      AttestReq req;
      if (!deserializeAttestReq(data, len, req)) return;

      AttestRes res;
      res.msgType = MSG_ATTEST_RES;
      memcpy(res.peerMAC, myMAC, 6);
      res.distance_cm = rssiToDistanceCm(rssi);
      res.confidence = rssiToConfidence(rssi);
      res.method = SP1_RANGE_RSSI;
      res.rssi = rssi;

      uint8_t buf[32];
      int bufLen = serializeAttestRes(res, buf, sizeof(buf));
      if (bufLen > 0) {
        esp_now_send(info->src_addr, buf, bufLen);
      }
      break;
    }

    case MSG_PING: {
      // Respond with pong
      PongMsg pong;
      pong.msgType = MSG_PONG;
      memcpy(pong.senderMAC, myMAC, 6);
      pong.pingTime = *(uint32_t*)(data + 7);
      pong.pongTime = millis();
      pong.rssi = rssi;

      uint8_t buf[32];
      int bufLen = serializePong(pong, buf, sizeof(buf));
      if (bufLen > 0) {
        esp_now_send(info->src_addr, buf, bufLen);
      }
      break;
    }

    default:
      break;
  }
}

void onDataSent(const esp_now_send_info_t *info, esp_now_send_status_t status) {
  // silent
}

void setup() {
  Serial.begin(115200);
  delay(1000);

  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  String mac = WiFi.macAddress();
  sscanf(mac.c_str(), "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
    &myMAC[0], &myMAC[1], &myMAC[2], &myMAC[3], &myMAC[4], &myMAC[5]);

  // M1: same grid cell as gateway (they're on the same desk)
  myGrid = encodeGrid(35.6812, 139.7671);

  Serial.println("========================================");
  Serial.println("  SP1 Sensor Node");
  Serial.println("========================================");
  Serial.printf("  MAC:     %s\n", mac.c_str());
  Serial.printf("  Grid:    %s\n", hexStr(myGrid.bytes, 6));
  Serial.println("  Sensors: touch (GPIO4), temp (internal)");
  Serial.println("========================================");

  blinkLED(5, 100);

  if (esp_now_init() != ESP_OK) {
    Serial.println("[ERR] ESP-NOW init failed!");
    return;
  }

  esp_now_register_recv_cb(onDataRecv);
  esp_now_register_send_cb(onDataSent);

  // Add gateway as peer
  memcpy(peerInfo.peer_addr, gatewayMAC, 6);
  peerInfo.channel = 0;
  peerInfo.encrypt = false;
  if (esp_now_add_peer(&peerInfo) != ESP_OK) {
    Serial.println("[ERR] Failed to add gateway as peer");
    return;
  }

  Serial.println("[OK] Sensor node ready");
  lastSenseTime = millis();
}

void loop() {
  unsigned long now = millis();

  // Check if attestation collection timed out
  if (waitingForAttestations && (now - attestStartTime > ATTEST_TIMEOUT)) {
    finalizeClaim();
  }

  // --- Touch sensor (event-driven) ---
  if (!waitingForAttestations) {
    int touchVal = touchRead(TOUCH_PIN);
    if (touchVal < TOUCH_THRESHOLD && (now - lastTouchTime > 3000)) {
      lastTouchTime = now;
      Serial.printf("[TOUCH] value=%d\n", touchVal);

      uint8_t data[1] = { 1 };  // 1 = touched
      makeClaim(SP1_SENSOR_TOUCH, data, 1);
    }
  }

  // --- Periodic temperature reading ---
  if (!waitingForAttestations && (now - lastSenseTime > SENSE_INTERVAL)) {
    lastSenseTime = now;

    float temp = readInternalTemp();
    int16_t tempEncoded = (int16_t)(temp * 100);  // °C × 100
    Serial.printf("[TEMP] %.1f°C (encoded: %d)\n", temp, tempEncoded);

    uint8_t data[2];
    memcpy(data, &tempEncoded, 2);
    makeClaim(SP1_SENSOR_TEMP, data, 2);
  }

  delay(10);
}
