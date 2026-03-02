/**
 * SP1 Mesh Node — Pure Measurement
 * 
 * Broadcasts beacons, records RSSI from neighbors, and relays all
 * observations to the gateway node over ESP-NOW.
 * 
 * The gateway node (IS_GATEWAY=true) prints everything to serial
 * for the engine. All other nodes are headless — they forward
 * their observations over radio.
 * 
 * No trilateration. No certainty. No interpretation.
 * 
 * Hardware: ESP32-WROOM (Freenove kit)
 */

#include <esp_now.h>
#include <WiFi.h>

#define LED_PIN 2
#define SERIAL_BAUD 115200
#define BEACON_INTERVAL 1000

// =====================================================
//  Configuration — set per device before flashing
// =====================================================

#define NODE_ID 1
#define IS_GATEWAY false  // true for the one node plugged into the engine

// Gateway MAC — all nodes forward observations here
// Set this to the MAC of whichever board you plug into USB
#define GW_MAC {0x00, 0x70, 0x07, 0x0D, 0x73, 0x18}

// =====================================================
//  Packets
// =====================================================

// Beacon — broadcast every BEACON_INTERVAL
struct __attribute__((packed)) BeaconPacket {
  uint8_t magic;          // 'B'
  uint8_t nodeId;
  uint16_t seq;
  uint32_t uptime;
};

// Observation report — forwarded to gateway over ESP-NOW
struct __attribute__((packed)) ObsPacket {
  uint8_t magic;          // 'O'
  uint8_t observer;       // who heard it
  uint8_t from;           // who sent the beacon
  int8_t rssi;
  uint16_t seq;           // beacon's sequence number
  uint32_t senderUptime;
  uint32_t observerTime;
};

// =====================================================
//  State
// =====================================================

uint8_t myMAC[6];
uint8_t gwMAC[] = GW_MAC;
uint8_t broadcastMAC[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
uint16_t beaconSeq = 0;
unsigned long lastBeaconTime = 0;

esp_now_peer_info_t bcastPeer;
esp_now_peer_info_t gwPeer;

// =====================================================
//  ESP-NOW receive
// =====================================================

void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  if (len < 1) return;

  if (data[0] == 'B' && len >= sizeof(BeaconPacket)) {
    // Beacon received — build observation
    const BeaconPacket *b = (const BeaconPacket *)data;
    if (b->nodeId == NODE_ID) return;

    int8_t rssi = info->rx_ctrl->rssi;

    ObsPacket obs;
    obs.magic = 'O';
    obs.observer = NODE_ID;
    obs.from = b->nodeId;
    obs.rssi = rssi;
    obs.seq = b->seq;
    obs.senderUptime = b->uptime;
    obs.observerTime = millis();

    if (IS_GATEWAY) {
      // Print directly to serial for the engine
      Serial.printf("{\"o\":%d,\"f\":%d,\"r\":%d,\"s\":%u,\"u\":%lu,\"t\":%lu}\n",
        obs.observer, obs.from, obs.rssi, obs.seq, obs.senderUptime, obs.observerTime);
    } else {
      // Forward to gateway over ESP-NOW
      esp_now_send(gwMAC, (uint8_t*)&obs, sizeof(obs));
    }

    // LED tick
    digitalWrite(LED_PIN, HIGH);
    delayMicroseconds(500);
    digitalWrite(LED_PIN, LOW);
  }
  else if (data[0] == 'O' && len >= sizeof(ObsPacket) && IS_GATEWAY) {
    // Observation forwarded from another node — print to serial
    const ObsPacket *obs = (const ObsPacket *)data;
    Serial.printf("{\"o\":%d,\"f\":%d,\"r\":%d,\"s\":%u,\"u\":%lu,\"t\":%lu}\n",
      obs->observer, obs->from, obs->rssi, obs->seq, obs->senderUptime, obs->observerTime);
  }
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

  if (IS_GATEWAY) {
    Serial.println("========================================");
    Serial.printf("  SP1 Gateway #%d\n", NODE_ID);
    Serial.printf("  MAC: %s\n", mac.c_str());
    Serial.println("========================================");
  }

  if (esp_now_init() != ESP_OK) {
    if (IS_GATEWAY) Serial.println("{\"err\":\"espnow_init\"}");
    return;
  }

  esp_now_register_recv_cb(onDataRecv);
  esp_now_register_send_cb(onDataSent);

  // Broadcast peer (for beacons)
  memset(&bcastPeer, 0, sizeof(bcastPeer));
  memcpy(bcastPeer.peer_addr, broadcastMAC, 6);
  bcastPeer.encrypt = false;
  esp_now_add_peer(&bcastPeer);

  // Gateway peer (for forwarding observations)
  if (!IS_GATEWAY) {
    memset(&gwPeer, 0, sizeof(gwPeer));
    memcpy(gwPeer.peer_addr, gwMAC, 6);
    gwPeer.encrypt = false;
    esp_now_add_peer(&gwPeer);
  }

  if (IS_GATEWAY) Serial.printf("{\"ready\":%d}\n", NODE_ID);
}

// =====================================================
//  Loop
// =====================================================

void loop() {
  unsigned long now = millis();

  if (now - lastBeaconTime >= BEACON_INTERVAL) {
    lastBeaconTime = now;

    BeaconPacket b;
    b.magic = 'B';
    b.nodeId = NODE_ID;
    b.seq = beaconSeq++;
    b.uptime = now;

    esp_now_send(broadcastMAC, (uint8_t*)&b, sizeof(b));
  }

  delay(1);
}
