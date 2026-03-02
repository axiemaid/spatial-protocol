/**
 * SP1 Mesh Node — Measurement + Attestation Signing
 * 
 * Broadcasts beacons, records RSSI from neighbors, signs RSSI
 * attestations with a secp256k1 key, and relays everything to
 * the gateway node over ESP-NOW.
 * 
 * Each node has a unique secp256k1 keypair stored in NVS (flash).
 * Generated on first boot, persists across power cycles.
 * 
 * Anchor nodes sign attestations that include:
 *   SHA256(devicePubKey || rssi || blockHeight)
 * These signed attestations are used by SpatialBounty covenants.
 * 
 * Hardware: ESP32-WROOM (Freenove kit)
 */

#include <esp_now.h>
#include <WiFi.h>
#include <Preferences.h>
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/sha256.h"

#define LED_PIN 2
#define SERIAL_BAUD 115200
#define BEACON_INTERVAL 1000

// =====================================================
//  Configuration — set per device before flashing
// =====================================================

#define NODE_ID 2
#define IS_GATEWAY false

// Gateway MAC
#define GW_MAC {0x00, 0x70, 0x07, 0x0D, 0x73, 0x18}

// =====================================================
//  Packets
// =====================================================

struct __attribute__((packed)) BeaconPacket {
  uint8_t magic;          // 'B'
  uint8_t nodeId;
  uint16_t seq;
  uint32_t uptime;
  uint8_t pubKeyCompressed[33]; // sender's compressed public key
};

struct __attribute__((packed)) ObsPacket {
  uint8_t magic;          // 'O'
  uint8_t observer;
  uint8_t from;
  int8_t rssi;
  uint16_t seq;
  uint32_t senderUptime;
  uint32_t observerTime;
};

// Signed attestation — observer signs RSSI reading
struct __attribute__((packed)) AttestPacket {
  uint8_t magic;          // 'A'
  uint8_t observer;       // anchor node ID
  uint8_t from;           // observed device node ID
  int8_t rssi;            // measured RSSI
  uint32_t timestamp;     // observer's millis()
  uint8_t devicePubKey[33]; // observed device's compressed pubkey
  uint8_t signature[64];  // DER-decoded r,s (32 bytes each)
  uint8_t observerPubKey[33]; // observer's compressed pubkey
};

// =====================================================
//  Crypto state
// =====================================================

Preferences prefs;
mbedtls_ecdsa_context ecKey;
mbedtls_ctr_drbg_context ctrDrbg;
mbedtls_entropy_context entropy;
uint8_t myPubKeyCompressed[33];
bool cryptoReady = false;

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

// Cache of peer public keys (by node ID)
#define MAX_NODES 16
uint8_t peerPubKeys[MAX_NODES][33];
bool peerPubKeyKnown[MAX_NODES];

// =====================================================
//  Crypto functions
// =====================================================

bool initCrypto() {
  mbedtls_ecdsa_init(&ecKey);
  mbedtls_ctr_drbg_init(&ctrDrbg);
  mbedtls_entropy_init(&entropy);

  const char *pers = "sp1_node";
  if (mbedtls_ctr_drbg_seed(&ctrDrbg, mbedtls_entropy_func, &entropy,
      (const uint8_t*)pers, strlen(pers)) != 0) {
    return false;
  }

  // Try to load existing key from NVS
  prefs.begin("sp1", false);
  size_t keyLen = prefs.getBytesLength("privkey");

  if (keyLen == 32) {
    // Load existing private key
    uint8_t privKeyBytes[32];
    prefs.getBytes("privkey", privKeyBytes, 32);

    if (mbedtls_ecp_group_load(&ecKey.MBEDTLS_PRIVATE(grp), MBEDTLS_ECP_DP_SECP256K1) != 0) return false;
    if (mbedtls_mpi_read_binary(&ecKey.MBEDTLS_PRIVATE(d), privKeyBytes, 32) != 0) return false;
    if (mbedtls_ecp_mul(&ecKey.MBEDTLS_PRIVATE(grp), &ecKey.MBEDTLS_PRIVATE(Q),
        &ecKey.MBEDTLS_PRIVATE(d), &ecKey.MBEDTLS_PRIVATE(grp).G,
        mbedtls_ctr_drbg_random, &ctrDrbg) != 0) return false;

    if (IS_GATEWAY) Serial.println("  Key loaded from NVS");
  } else {
    // Generate new keypair
    if (mbedtls_ecdsa_genkey(&ecKey, MBEDTLS_ECP_DP_SECP256K1,
        mbedtls_ctr_drbg_random, &ctrDrbg) != 0) return false;

    // Save private key to NVS
    uint8_t privKeyBytes[32];
    mbedtls_mpi_write_binary(&ecKey.MBEDTLS_PRIVATE(d), privKeyBytes, 32);
    prefs.putBytes("privkey", privKeyBytes, 32);

    if (IS_GATEWAY) Serial.println("  New key generated and saved");
  }
  prefs.end();

  // Extract compressed public key (02/03 prefix + 32 byte X)
  size_t olen;
  uint8_t pubBuf[65];
  if (mbedtls_ecp_point_write_binary(&ecKey.MBEDTLS_PRIVATE(grp), &ecKey.MBEDTLS_PRIVATE(Q),
      MBEDTLS_ECP_PF_COMPRESSED, &olen, pubBuf, sizeof(pubBuf)) != 0) return false;
  memcpy(myPubKeyCompressed, pubBuf, 33);

  memset(peerPubKeyKnown, 0, sizeof(peerPubKeyKnown));

  return true;
}

// Sign a message hash, output 64 bytes (r || s, 32 bytes each)
bool signHash(const uint8_t hash[32], uint8_t sigOut[64]) {
  mbedtls_mpi r, s;
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);

  int ret = mbedtls_ecdsa_sign(&ecKey.MBEDTLS_PRIVATE(grp), &r, &s,
      &ecKey.MBEDTLS_PRIVATE(d), hash, 32,
      mbedtls_ctr_drbg_random, &ctrDrbg);

  if (ret == 0) {
    mbedtls_mpi_write_binary(&r, sigOut, 32);
    mbedtls_mpi_write_binary(&s, sigOut + 32, 32);
  }

  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  return ret == 0;
}

// Build attestation hash: SHA256(devicePubKey || rssi || timestamp)
void buildAttestHash(const uint8_t devicePubKey[33], int8_t rssi, uint32_t timestamp, uint8_t hashOut[32]) {
  mbedtls_sha256_context sha;
  mbedtls_sha256_init(&sha);
  mbedtls_sha256_starts(&sha, 0); // 0 = SHA-256
  mbedtls_sha256_update(&sha, devicePubKey, 33);
  mbedtls_sha256_update(&sha, (uint8_t*)&rssi, 1);
  mbedtls_sha256_update(&sha, (uint8_t*)&timestamp, 4);
  mbedtls_sha256_finish(&sha, hashOut);
  mbedtls_sha256_free(&sha);
}

// =====================================================
//  Hex helper
// =====================================================

void printHex(const uint8_t *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    Serial.printf("%02x", data[i]);
  }
}

// =====================================================
//  ESP-NOW receive
// =====================================================

void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  if (len < 1) return;

  if (data[0] == 'B' && len >= sizeof(BeaconPacket)) {
    const BeaconPacket *b = (const BeaconPacket *)data;
    if (b->nodeId == NODE_ID) return;

    int8_t rssi = info->rx_ctrl->rssi;
    uint32_t now = millis();

    // Cache the sender's public key
    if (b->nodeId < MAX_NODES) {
      memcpy(peerPubKeys[b->nodeId], b->pubKeyCompressed, 33);
      peerPubKeyKnown[b->nodeId] = true;
    }

    // Build and send observation (backward compatible)
    ObsPacket obs;
    obs.magic = 'O';
    obs.observer = NODE_ID;
    obs.from = b->nodeId;
    obs.rssi = rssi;
    obs.seq = b->seq;
    obs.senderUptime = b->uptime;
    obs.observerTime = now;

    if (IS_GATEWAY) {
      Serial.printf("{\"o\":%d,\"f\":%d,\"r\":%d,\"s\":%u,\"u\":%lu,\"t\":%lu}\n",
        obs.observer, obs.from, obs.rssi, obs.seq, obs.senderUptime, obs.observerTime);
    } else {
      esp_now_send(gwMAC, (uint8_t*)&obs, sizeof(obs));
    }

    // Build signed attestation
    if (cryptoReady && peerPubKeyKnown[b->nodeId]) {
      uint8_t hash[32];
      buildAttestHash(b->pubKeyCompressed, rssi, now, hash);

      uint8_t sig[64];
      if (signHash(hash, sig)) {
        AttestPacket att;
        att.magic = 'A';
        att.observer = NODE_ID;
        att.from = b->nodeId;
        att.rssi = rssi;
        att.timestamp = now;
        memcpy(att.devicePubKey, b->pubKeyCompressed, 33);
        memcpy(att.signature, sig, 64);
        memcpy(att.observerPubKey, myPubKeyCompressed, 33);

        if (IS_GATEWAY) {
          // Print attestation as JSON
          Serial.printf("{\"att\":{\"observer\":%d,\"from\":%d,\"rssi\":%d,\"ts\":%lu,\"devPub\":\"",
            att.observer, att.from, att.rssi, att.timestamp);
          printHex(att.devicePubKey, 33);
          Serial.print("\",\"sig\":\"");
          printHex(att.signature, 64);
          Serial.print("\",\"obsPub\":\"");
          printHex(att.observerPubKey, 33);
          Serial.println("\"}}");
        } else {
          esp_now_send(gwMAC, (uint8_t*)&att, sizeof(att));
        }
      }
    }

    digitalWrite(LED_PIN, HIGH);
    delayMicroseconds(500);
    digitalWrite(LED_PIN, LOW);
  }
  else if (data[0] == 'O' && len >= sizeof(ObsPacket) && IS_GATEWAY) {
    const ObsPacket *obs = (const ObsPacket *)data;
    Serial.printf("{\"o\":%d,\"f\":%d,\"r\":%d,\"s\":%u,\"u\":%lu,\"t\":%lu}\n",
      obs->observer, obs->from, obs->rssi, obs->seq, obs->senderUptime, obs->observerTime);
  }
  else if (data[0] == 'A' && len >= sizeof(AttestPacket) && IS_GATEWAY) {
    // Attestation forwarded from another anchor — print to serial
    const AttestPacket *att = (const AttestPacket *)data;
    Serial.printf("{\"att\":{\"observer\":%d,\"from\":%d,\"rssi\":%d,\"ts\":%lu,\"devPub\":\"",
      att->observer, att->from, att->rssi, att->timestamp);
    printHex(att->devicePubKey, 33);
    Serial.print("\",\"sig\":\"");
    printHex(att->signature, 64);
    Serial.print("\",\"obsPub\":\"");
    printHex(att->observerPubKey, 33);
    Serial.println("\"}}");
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
  }

  // Init crypto
  cryptoReady = initCrypto();
  if (IS_GATEWAY) {
    if (cryptoReady) {
      Serial.print("  PubKey: ");
      printHex(myPubKeyCompressed, 33);
      Serial.println();
    } else {
      Serial.println("  CRYPTO FAILED — running without signing");
    }
    Serial.println("========================================");
  }

  if (esp_now_init() != ESP_OK) {
    if (IS_GATEWAY) Serial.println("{\"err\":\"espnow_init\"}");
    return;
  }

  esp_now_register_recv_cb(onDataRecv);
  esp_now_register_send_cb(onDataSent);

  memset(&bcastPeer, 0, sizeof(bcastPeer));
  memcpy(bcastPeer.peer_addr, broadcastMAC, 6);
  bcastPeer.encrypt = false;
  esp_now_add_peer(&bcastPeer);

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
    memcpy(b.pubKeyCompressed, myPubKeyCompressed, 33);

    esp_now_send(broadcastMAC, (uint8_t*)&b, sizeof(b));
  }

  delay(1);
}
