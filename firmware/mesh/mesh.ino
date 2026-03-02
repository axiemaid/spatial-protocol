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

#define NODE_ID 1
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

// TX signing request — engine asks anchors to sign a sighash
struct __attribute__((packed)) SignReqPacket {
  uint8_t magic;          // 'S'
  uint8_t requestId;      // unique ID to match request/response
  uint8_t targetNodeId;   // which device must be in zone
  int8_t rssiThreshold;   // minimum RSSI to agree to sign
  uint8_t sighash[32];    // TX sighash to sign
};

// TX signing response — anchor responds with signature or rejection
struct __attribute__((packed)) SignRespPacket {
  uint8_t magic;          // 'R'
  uint8_t requestId;      // matches the request
  uint8_t nodeId;         // which anchor is responding
  uint8_t accepted;       // 1 = signed, 0 = rejected (RSSI too low)
  int8_t measuredRssi;    // actual RSSI at time of decision
  uint8_t signature[64];  // r,s (only valid if accepted=1)
  uint8_t pubKey[33];     // anchor's public key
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

// Serial output mutex — prevents garbled JSON from concurrent prints
portMUX_TYPE serialMux = portMUX_INITIALIZER_UNLOCKED;

esp_now_peer_info_t bcastPeer;
esp_now_peer_info_t gwPeer;

// Cache of peer public keys and latest RSSI (by node ID)
#define MAX_NODES 16
uint8_t peerPubKeys[MAX_NODES][33];
bool peerPubKeyKnown[MAX_NODES];
int8_t peerLastRssi[MAX_NODES];       // latest RSSI reading
uint32_t peerLastSeen[MAX_NODES];     // millis() of last beacon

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
//  Hex + serial helpers
// =====================================================

void printHex(const uint8_t *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    Serial.printf("%02x", data[i]);
  }
}

// Build a hex string into a buffer
void hexToStr(char *out, const uint8_t *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    sprintf(out + i * 2, "%02x", data[i]);
  }
}

// Single-call serial print (no mutex — ESP-NOW callbacks can't use spinlocks)
void serialPrintAtomic(const char *str) {
  Serial.println(str);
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

    // Cache the sender's public key and RSSI
    if (b->nodeId < MAX_NODES) {
      bool isNew = !peerPubKeyKnown[b->nodeId];
      memcpy(peerPubKeys[b->nodeId], b->pubKeyCompressed, 33);
      peerPubKeyKnown[b->nodeId] = true;
      peerLastRssi[b->nodeId] = rssi;
      peerLastSeen[b->nodeId] = now;

      // Print pubkey once when first discovered
      if (IS_GATEWAY && isNew) {
        char buf[128];
        char pubHex[67];
        hexToStr(pubHex, b->pubKeyCompressed, 33);
        snprintf(buf, sizeof(buf), "{\"pubkey\":{\"node\":%d,\"pub\":\"%s\"}}", b->nodeId, pubHex);
        serialPrintAtomic(buf);
      }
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
      char buf[256];
      snprintf(buf, sizeof(buf), "{\"o\":%d,\"f\":%d,\"r\":%d,\"s\":%u,\"u\":%lu,\"t\":%lu}",
        obs.observer, obs.from, obs.rssi, obs.seq, obs.senderUptime, obs.observerTime);
      serialPrintAtomic(buf);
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
          // Attestations not printed to serial (too noisy, causes collisions)
          // Engine learns pubkeys from beacon observations instead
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
    char buf[256];
    snprintf(buf, sizeof(buf), "{\"o\":%d,\"f\":%d,\"r\":%d,\"s\":%u,\"u\":%lu,\"t\":%lu}",
      obs->observer, obs->from, obs->rssi, obs->seq, obs->senderUptime, obs->observerTime);
    serialPrintAtomic(buf);
  }
  else if (data[0] == 'A' && len >= sizeof(AttestPacket) && IS_GATEWAY) {
    // Attestations not printed — too noisy. Pubkeys learned from beacons.
  }
  else if (data[0] == 'S' && len >= sizeof(SignReqPacket)) {
    // Sign request — check RSSI and sign if above threshold
    const SignReqPacket *req = (const SignReqPacket *)data;

    if (!cryptoReady) return;

    SignRespPacket resp;
    resp.magic = 'R';
    resp.requestId = req->requestId;
    resp.nodeId = NODE_ID;
    memcpy(resp.pubKey, myPubKeyCompressed, 33);

    // Check if we've seen the target device recently (within 10s)
    bool seen = (req->targetNodeId < MAX_NODES &&
                 peerPubKeyKnown[req->targetNodeId] &&
                 (millis() - peerLastSeen[req->targetNodeId]) < 10000);

    if (seen && peerLastRssi[req->targetNodeId] >= req->rssiThreshold) {
      // RSSI is good — sign the sighash
      resp.accepted = 1;
      resp.measuredRssi = peerLastRssi[req->targetNodeId];
      signHash(req->sighash, resp.signature);
    } else {
      // Reject — device not seen or RSSI too low
      resp.accepted = 0;
      resp.measuredRssi = seen ? peerLastRssi[req->targetNodeId] : 0;
      memset(resp.signature, 0, 64);
    }

    if (IS_GATEWAY) {
      char buf[384];
      char sigHex[129], pubHex[67];
      hexToStr(sigHex, resp.signature, 64);
      hexToStr(pubHex, resp.pubKey, 33);
      snprintf(buf, sizeof(buf),
        "{\"signResp\":{\"reqId\":%d,\"node\":%d,\"accepted\":%d,\"rssi\":%d,\"sig\":\"%s\",\"pub\":\"%s\"}}",
        resp.requestId, resp.nodeId, resp.accepted, resp.measuredRssi, sigHex, pubHex);
      serialPrintAtomic(buf);
    } else {
      esp_now_send(gwMAC, (uint8_t*)&resp, sizeof(resp));
    }
  }
  else if (data[0] == 'R' && len >= sizeof(SignRespPacket) && IS_GATEWAY) {
    const SignRespPacket *resp = (const SignRespPacket *)data;
    char buf[384];
    char sigHex[129], pubHex[67];
    hexToStr(sigHex, resp->signature, 64);
    hexToStr(pubHex, resp->pubKey, 33);
    snprintf(buf, sizeof(buf),
      "{\"signResp\":{\"reqId\":%d,\"node\":%d,\"accepted\":%d,\"rssi\":%d,\"sig\":\"%s\",\"pub\":\"%s\"}}",
      resp->requestId, resp->nodeId, resp->accepted, resp->measuredRssi, sigHex, pubHex);
    serialPrintAtomic(buf);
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
//  Serial input buffer (gateway only — receives sign requests)
// =====================================================

#define SERIAL_BUF_SIZE 256
char serialBuf[SERIAL_BUF_SIZE];
int serialBufPos = 0;

// Parse hex string to bytes, returns number of bytes parsed
int parseHex(const char *hex, uint8_t *out, int maxLen) {
  int len = 0;
  while (*hex && *(hex+1) && len < maxLen) {
    char hi = *hex, lo = *(hex+1);
    uint8_t b = 0;
    if (hi >= '0' && hi <= '9') b = (hi - '0') << 4;
    else if (hi >= 'a' && hi <= 'f') b = (hi - 'a' + 10) << 4;
    else if (hi >= 'A' && hi <= 'F') b = (hi - 'A' + 10) << 4;
    else break;
    if (lo >= '0' && lo <= '9') b |= (lo - '0');
    else if (lo >= 'a' && lo <= 'f') b |= (lo - 'a' + 10);
    else if (lo >= 'A' && lo <= 'F') b |= (lo - 'A' + 10);
    else break;
    out[len++] = b;
    hex += 2;
  }
  return len;
}

// Process a serial line from the engine
// Format: SIGN <requestId> <targetNodeId> <rssiThreshold> <sighash_hex>
void processSerialLine(const char *line) {
  if (strncmp(line, "SIGN ", 5) != 0) return;

  int reqId, targetId, threshold;
  char sighashHex[65];

  if (sscanf(line + 5, "%d %d %d %64s", &reqId, &targetId, &threshold, sighashHex) != 4) {
    Serial.println("{\"err\":\"bad SIGN command\"}");
    return;
  }

  SignReqPacket req;
  req.magic = 'S';
  req.requestId = (uint8_t)reqId;
  req.targetNodeId = (uint8_t)targetId;
  req.rssiThreshold = (int8_t)threshold;

  if (parseHex(sighashHex, req.sighash, 32) != 32) {
    Serial.println("{\"err\":\"bad sighash hex\"}");
    return;
  }

  // Broadcast sign request to all anchors
  esp_now_send(broadcastMAC, (uint8_t*)&req, sizeof(req));

  // Gateway processes its own sign request locally
  if (cryptoReady) {
    SignRespPacket resp;
    resp.magic = 'R';
    resp.requestId = req.requestId;
    resp.nodeId = NODE_ID;
    memcpy(resp.pubKey, myPubKeyCompressed, 33);

    bool seen = (req.targetNodeId < MAX_NODES &&
                 peerPubKeyKnown[req.targetNodeId] &&
                 (millis() - peerLastSeen[req.targetNodeId]) < 10000);

    if (seen && peerLastRssi[req.targetNodeId] >= req.rssiThreshold) {
      resp.accepted = 1;
      resp.measuredRssi = peerLastRssi[req.targetNodeId];
      signHash(req.sighash, resp.signature);
    } else {
      resp.accepted = 0;
      resp.measuredRssi = seen ? peerLastRssi[req.targetNodeId] : 0;
      memset(resp.signature, 0, 64);
    }

    char buf[384];
    char sigHex[129], pubHex[67];
    hexToStr(sigHex, resp.signature, 64);
    hexToStr(pubHex, resp.pubKey, 33);
    snprintf(buf, sizeof(buf),
      "{\"signResp\":{\"reqId\":%d,\"node\":%d,\"accepted\":%d,\"rssi\":%d,\"sig\":\"%s\",\"pub\":\"%s\"}}",
      resp.requestId, resp.nodeId, resp.accepted, resp.measuredRssi, sigHex, pubHex);
    serialPrintAtomic(buf);
  }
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

  // Read serial input (gateway only — sign requests from engine)
  if (IS_GATEWAY) {
    while (Serial.available()) {
      char c = Serial.read();
      if (c == '\n' || c == '\r') {
        if (serialBufPos > 0) {
          serialBuf[serialBufPos] = '\0';
          processSerialLine(serialBuf);
          serialBufPos = 0;
        }
      } else if (serialBufPos < SERIAL_BUF_SIZE - 1) {
        serialBuf[serialBufPos++] = c;
      }
    }
  }

  delay(1);
}
