/**
 * SP1 Gateway Node (Node A)
 * 
 * ESP32 connected to Mac via USB serial.
 * - Collects sensor claims + peer attestations from the mesh
 * - Forwards them over serial as JSON to the gateway agent
 * - The agent builds + broadcasts BSV transactions
 * 
 * Also participates as a peer (provides RSSI-based attestations).
 * 
 * Hardware: Freenove ESP32-WROOM
 * MAC: 00:70:07:0D:73:18
 */

#include <esp_now.h>
#include <WiFi.h>
#include "../sp1.h"

#define LED_PIN 2
#define SERIAL_BAUD 115200

// Node B (sensor node) MAC
uint8_t sensorMAC[] = {0x00, 0x70, 0x07, 0x0E, 0x6D, 0x14};

// This gateway's position (hardcoded for M1 — later from config)
// Using approximate coords; doesn't matter for M1, just needs to be set
GridCell myGrid;
uint8_t myMAC[6];

// Pending attestation requests (we respond as a peer too)
AttestReq pendingReq;
bool hasPendingReq = false;
int8_t pendingReqRSSI = 0;

esp_now_peer_info_t peerInfo;

void blinkLED(int times, int ms) {
  for (int i = 0; i < times; i++) {
    digitalWrite(LED_PIN, HIGH); delay(ms);
    digitalWrite(LED_PIN, LOW);  delay(ms);
  }
}

// Format MAC as string
char* macStr(const uint8_t *mac) {
  static char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return buf;
}

// Format bytes as hex string
char* hexStr(const uint8_t *data, int len) {
  static char buf[64];
  int pos = 0;
  for (int i = 0; i < len && pos < 62; i++) {
    pos += snprintf(buf + pos, sizeof(buf) - pos, "%02x", data[i]);
  }
  buf[pos] = '\0';
  return buf;
}

// ESP-NOW receive callback
void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  if (len < 1) return;
  
  int8_t rssi = info->rx_ctrl->rssi;
  uint8_t msgType = data[0];

  switch (msgType) {
    case MSG_ATTEST_REQ: {
      // Sensor node is requesting attestation
      AttestReq req;
      if (!deserializeAttestReq(data, len, req)) {
        Serial.println("{\"error\":\"bad_attest_req\"}");
        return;
      }

      blinkLED(2, 50);

      // Log the claim to serial (gateway agent will see this)
      Serial.printf("{\"type\":\"claim\",\"from\":\"%s\",\"rssi\":%d,"
        "\"gridCell\":\"%s\",\"timestamp\":%u,"
        "\"sensorType\":%d,\"sensorData\":\"%s\",\"sensorDataLen\":%d}\n",
        macStr(req.claimerMAC), rssi,
        hexStr(req.gridCell.bytes, 6), req.timestamp,
        req.sensorType, hexStr(req.sensorData, req.sensorDataLen), req.sensorDataLen);

      // Respond with our attestation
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

      // Also log our own attestation for the gateway agent
      Serial.printf("{\"type\":\"attestation\",\"peer\":\"%s\","
        "\"distance_cm\":%u,\"confidence\":%u,\"method\":%d,\"rssi\":%d}\n",
        macStr(myMAC), res.distance_cm, res.confidence, res.method, rssi);

      break;
    }

    case MSG_ATTEST_RES: {
      // Another peer sent their attestation (shouldn't happen in 2-node M1, but future-proof)
      AttestRes res;
      if (!deserializeAttestRes(data, len, res)) return;

      blinkLED(1, 30);

      Serial.printf("{\"type\":\"attestation\",\"peer\":\"%s\","
        "\"distance_cm\":%u,\"confidence\":%u,\"method\":%d,\"rssi\":%d}\n",
        macStr(res.peerMAC), res.distance_cm, res.confidence, res.method, res.rssi);
      break;
    }

    case MSG_PING: {
      // Respond with pong for ranging
      PongMsg pong;
      pong.msgType = MSG_PONG;
      memcpy(pong.senderMAC, myMAC, 6);
      pong.pingTime = *(uint32_t*)(data + 7);  // echo back
      pong.pongTime = millis();
      pong.rssi = rssi;

      uint8_t buf[32];
      int bufLen = serializePong(pong, buf, sizeof(buf));
      if (bufLen > 0) {
        esp_now_send(info->src_addr, buf, bufLen);
      }
      break;
    }

    default: {
      // Unknown — forward raw to serial for debugging
      Serial.printf("{\"type\":\"unknown\",\"msgType\":%d,\"len\":%d,\"rssi\":%d}\n",
        msgType, len, rssi);
      break;
    }
  }
}

void onDataSent(const esp_now_send_info_t *info, esp_now_send_status_t status) {
  // silent
}

void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(1000);

  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  // Grab our MAC
  String mac = WiFi.macAddress();
  sscanf(mac.c_str(), "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
    &myMAC[0], &myMAC[1], &myMAC[2], &myMAC[3], &myMAC[4], &myMAC[5]);

  // Hardcoded grid cell for M1 (approximate Tokyo location, not real)
  myGrid = encodeGrid(35.6812, 139.7671);

  Serial.println("========================================");
  Serial.println("  SP1 Gateway Node");
  Serial.println("========================================");
  Serial.printf("  MAC:     %s\n", mac.c_str());
  Serial.printf("  Grid:    %s\n", hexStr(myGrid.bytes, 6));
  Serial.printf("  Channel: %d\n", WiFi.channel());
  Serial.println("========================================");

  blinkLED(3, 100);

  if (esp_now_init() != ESP_OK) {
    Serial.println("{\"error\":\"espnow_init_failed\"}");
    return;
  }

  esp_now_register_recv_cb(onDataRecv);
  esp_now_register_send_cb(onDataSent);

  // Add sensor node as peer
  memcpy(peerInfo.peer_addr, sensorMAC, 6);
  peerInfo.channel = 0;
  peerInfo.encrypt = false;
  if (esp_now_add_peer(&peerInfo) != ESP_OK) {
    Serial.println("{\"error\":\"add_peer_failed\"}");
    return;
  }

  Serial.println("{\"type\":\"ready\",\"node\":\"gateway\"}");
}

void loop() {
  // Gateway can also receive serial commands from the agent
  // For M1: just relay. Future: bounty notifications, config updates.
  
  static char serialBuf[250];
  static int serialIdx = 0;

  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      if (serialIdx > 0) {
        serialBuf[serialIdx] = '\0';
        // Forward serial command to sensor node via ESP-NOW
        esp_now_send(sensorMAC, (uint8_t*)serialBuf, serialIdx);
        serialIdx = 0;
      }
    } else if (serialIdx < 249) {
      serialBuf[serialIdx++] = c;
    }
  }

  delay(1);
}
