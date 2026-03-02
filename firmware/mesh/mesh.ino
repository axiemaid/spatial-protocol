/**
 * SP1 Mesh Node — Pure Measurement
 * 
 * The firmware does ONE job: broadcast beacons, record RSSI from every
 * neighbor, and forward raw observations to the gateway via serial.
 * 
 * No trilateration. No certainty. No position estimation. No interpretation.
 * The node doesn't know or care where it is. It measures and reports.
 * 
 * The gateway collects raw observations and computes everything:
 * positions, certainty, anomaly detection, environment mapping.
 * Different algorithms, same data, no reflash needed.
 * 
 * Hardware: ESP32-WROOM (Freenove kit)
 * Radio: ESP-NOW broadcast
 */

#include <esp_now.h>
#include <WiFi.h>

#define LED_PIN 2
#define SERIAL_BAUD 115200
#define BEACON_INTERVAL 1000  // ms between beacons

// ESP-NOW broadcast address
uint8_t broadcastMAC[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// =====================================================
//  Configuration — set per device before flashing
// =====================================================

// Unique node ID (1-255). That's it. That's the only config.
#define NODE_ID 1

// =====================================================
//  Beacon packet — minimal
// =====================================================

struct __attribute__((packed)) BeaconPacket {
  uint8_t magic[3];       // "SP1"
  uint8_t nodeId;         // sender
  uint16_t seq;           // sequence number
  uint32_t uptime;        // millis() — for RTT and sync
};

// =====================================================
//  State
// =====================================================

uint8_t myMAC[6];
uint16_t beaconSeq = 0;
unsigned long lastBeaconTime = 0;

// =====================================================
//  ESP-NOW receive — log raw observation to serial
// =====================================================

void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  if (len < sizeof(BeaconPacket)) return;

  const BeaconPacket *b = (const BeaconPacket *)data;
  if (b->magic[0] != 'S' || b->magic[1] != 'P' || b->magic[2] != '1') return;
  if (b->nodeId == NODE_ID) return;

  int8_t rssi = info->rx_ctrl->rssi;

  // Raw observation: who we heard, signal strength, their sequence, their uptime
  // Gateway does everything else.
  Serial.printf("{\"o\":%d,\"f\":%d,\"r\":%d,\"s\":%u,\"u\":%lu,\"t\":%lu}\n",
    NODE_ID,        // observer (us)
    b->nodeId,      // from (them)
    rssi,           // raw RSSI
    b->seq,         // their beacon sequence
    b->uptime,      // their uptime (ms)
    millis()        // our local time (ms)
  );

  // Quick LED blink
  digitalWrite(LED_PIN, HIGH);
  delayMicroseconds(500);
  digitalWrite(LED_PIN, LOW);
}

void onDataSent(const esp_now_send_info_t *info, esp_now_send_status_t status) {}

// =====================================================
//  Setup
// =====================================================

void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(500);

  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  String mac = WiFi.macAddress();
  sscanf(mac.c_str(), "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
    &myMAC[0], &myMAC[1], &myMAC[2], &myMAC[3], &myMAC[4], &myMAC[5]);

  Serial.println("========================================");
  Serial.printf("  SP1 Node #%d\n", NODE_ID);
  Serial.printf("  MAC: %s\n", mac.c_str());
  Serial.println("========================================");

  if (esp_now_init() != ESP_OK) {
    Serial.println("{\"err\":\"espnow_init\"}");
    return;
  }

  esp_now_register_recv_cb(onDataRecv);
  esp_now_register_send_cb(onDataSent);

  // Broadcast peer
  esp_now_peer_info_t bcast;
  memset(&bcast, 0, sizeof(bcast));
  memcpy(bcast.peer_addr, broadcastMAC, 6);
  bcast.channel = 0;
  bcast.encrypt = false;
  esp_now_add_peer(&bcast);

  Serial.printf("{\"ready\":%d}\n", NODE_ID);
}

// =====================================================
//  Loop — beacon and nothing else
// =====================================================

void loop() {
  unsigned long now = millis();

  if (now - lastBeaconTime >= BEACON_INTERVAL) {
    lastBeaconTime = now;

    BeaconPacket b;
    b.magic[0] = 'S'; b.magic[1] = 'P'; b.magic[2] = '1';
    b.nodeId = NODE_ID;
    b.seq = beaconSeq++;
    b.uptime = now;

    esp_now_send(broadcastMAC, (uint8_t*)&b, sizeof(b));
  }

  delay(1);
}
