/**
 * SP1 Protocol — Shared header for ESP32 nodes
 * 
 * Handles:
 *   - SP1 message encoding/decoding for ESP-NOW transport
 *   - Claim hash computation
 *   - Peer attestation block building
 * 
 * NOTE: This encodes SP1 data for node-to-node and node-to-gateway
 * communication over ESP-NOW. The gateway builds the actual BSV
 * OP_RETURN from these structures.
 */

#ifndef SP1_H
#define SP1_H

#include <Arduino.h>
#include <string.h>
#include "mbedtls/sha256.h"

// --- Protocol constants ---
#define SP1_VERSION       0x01
#define SP1_MAX_PEERS     6
#define SP1_CLAIM_HASH_LEN 32

// Message types
#define SP1_TYPE_SENSE    0x01
#define SP1_TYPE_PING     0x02
#define SP1_TYPE_VERIFY   0x03

// Sensor types
#define SP1_SENSOR_NONE   0x00
#define SP1_SENSOR_TEMP   0x01
#define SP1_SENSOR_HUMID  0x02
#define SP1_SENSOR_MOTION 0x03
#define SP1_SENSOR_LIGHT  0x04
#define SP1_SENSOR_TOUCH  0x06

// Ranging methods
#define SP1_RANGE_RSSI    0x01
#define SP1_RANGE_UWB     0x03

// ESP-NOW message types (internal transport, not on-chain)
#define MSG_ATTEST_REQ    0x10   // "I have a claim, please attest"
#define MSG_ATTEST_RES    0x11   // "Here's my attestation"
#define MSG_PING          0x12   // Periodic presence ping
#define MSG_PONG          0x13   // Ping response (for RTT / RSSI capture)

// --- Grid cell encoding (6 bytes, ~11m resolution) ---
struct GridCell {
  uint8_t bytes[6];  // lat(3B BE) + lon(3B BE)
};

// Encode lat/lon to 6-byte grid cell
inline GridCell encodeGrid(double lat, double lon) {
  GridCell g;
  uint32_t latCell = (uint32_t)((lat + 90.0) * 10000.0);
  uint32_t lonCell = (uint32_t)((lon + 180.0) * 10000.0);
  g.bytes[0] = (latCell >> 16) & 0xFF;
  g.bytes[1] = (latCell >> 8) & 0xFF;
  g.bytes[2] = latCell & 0xFF;
  g.bytes[3] = (lonCell >> 16) & 0xFF;
  g.bytes[4] = (lonCell >> 8) & 0xFF;
  g.bytes[5] = lonCell & 0xFF;
  return g;
}

inline void decodeGrid(const GridCell &g, double &lat, double &lon) {
  uint32_t latCell = ((uint32_t)g.bytes[0] << 16) | ((uint32_t)g.bytes[1] << 8) | g.bytes[2];
  uint32_t lonCell = ((uint32_t)g.bytes[3] << 16) | ((uint32_t)g.bytes[4] << 8) | g.bytes[5];
  lat = (latCell / 10000.0) - 90.0;
  lon = (lonCell / 10000.0) - 180.0;
}

// --- SP1 Claim (what the sensing node builds) ---
struct SP1Claim {
  uint8_t  version;          // SP1_VERSION
  uint8_t  type;             // SP1_TYPE_*
  uint8_t  claimerPKH[20];   // hash160 of claimer pubkey (filled by gateway)
  GridCell gridCell;          // 6 bytes
  uint32_t timestamp;         // unix seconds
  uint8_t  sensorType;       // SP1_SENSOR_*
  uint8_t  sensorData[8];    // sensor reading (type-dependent, max 8 bytes on ESP)
  uint8_t  sensorDataLen;    // actual length of sensorData
};

// --- Peer Attestation (what attesting nodes produce) ---
struct SP1Attestation {
  uint8_t  peerMAC[6];       // ESP-NOW MAC of attesting peer
  uint8_t  peerPKH[20];      // hash160 of peer pubkey (filled by gateway)
  uint16_t distance_cm;      // estimated distance in cm
  uint8_t  confidence;       // 0-255
  uint8_t  method;           // SP1_RANGE_*
  int8_t   rssi;             // raw RSSI value (for gateway logging)
  // Signature is computed by the gateway (ESP32 doesn't have secp256k1)
};

// --- Attestation Request (sent over ESP-NOW) ---
// Claimer → Peers: "I have a reading, please attest my location"
struct AttestReq {
  uint8_t  msgType;          // MSG_ATTEST_REQ
  uint8_t  claimerMAC[6];
  GridCell  gridCell;
  uint32_t timestamp;
  uint8_t  sensorType;
  uint8_t  sensorData[8];
  uint8_t  sensorDataLen;
};

// --- Attestation Response (sent over ESP-NOW) ---
// Peer → Claimer: "I confirm you're at approximately this distance"
struct AttestRes {
  uint8_t  msgType;          // MSG_ATTEST_RES
  uint8_t  peerMAC[6];
  uint16_t distance_cm;
  uint8_t  confidence;
  uint8_t  method;
  int8_t   rssi;
  // References the most recent AttestReq from claimerMAC
};

// --- Ping/Pong (for ranging + presence) ---
struct PingMsg {
  uint8_t  msgType;          // MSG_PING
  uint8_t  senderMAC[6];
  uint32_t sendTime;         // millis() for RTT calc
  GridCell  gridCell;
};

struct PongMsg {
  uint8_t  msgType;          // MSG_PONG
  uint8_t  senderMAC[6];
  uint32_t pingTime;         // echo back the ping's sendTime
  uint32_t pongTime;         // responder's millis()
  int8_t   rssi;             // RSSI of received ping
};

// --- Compute claim hash (SHA256 of canonical claim data) ---
// This is what peers conceptually sign (actual signing done by gateway)
inline void computeClaimHash(const SP1Claim &claim, uint8_t hash[32]) {
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0); // 0 = SHA-256 (not 224)

  // "SP1" prefix
  mbedtls_sha256_update(&ctx, (const uint8_t *)"SP1", 3);
  mbedtls_sha256_update(&ctx, &claim.version, 1);
  mbedtls_sha256_update(&ctx, &claim.type, 1);
  mbedtls_sha256_update(&ctx, claim.claimerPKH, 20);
  mbedtls_sha256_update(&ctx, claim.gridCell.bytes, 6);
  mbedtls_sha256_update(&ctx, (const uint8_t *)&claim.timestamp, 4);
  mbedtls_sha256_update(&ctx, &claim.sensorType, 1);
  mbedtls_sha256_update(&ctx, claim.sensorData, claim.sensorDataLen);

  mbedtls_sha256_finish(&ctx, hash);
  mbedtls_sha256_free(&ctx);
}

// --- RSSI to distance estimate (very rough, for zone-level only) ---
// Uses log-distance path loss model: d = 10^((RSSI_ref - RSSI) / (10 * n))
// RSSI_ref = RSSI at 1 meter (~-40 dBm for ESP-NOW)
// n = path loss exponent (~2.5 indoors)
inline uint16_t rssiToDistanceCm(int8_t rssi) {
  const float rssiRef = -40.0;
  const float n = 2.5;
  float distMeters = pow(10.0, (rssiRef - (float)rssi) / (10.0 * n));
  if (distMeters < 0.01) distMeters = 0.01;
  if (distMeters > 655.0) distMeters = 655.0;
  return (uint16_t)(distMeters * 100.0);
}

// RSSI to confidence (closer = more confident)
inline uint8_t rssiToConfidence(int8_t rssi) {
  // -30 to -40 = very close, high confidence
  // -40 to -60 = medium
  // -60 to -80 = far, low confidence
  // < -80 = barely reachable
  if (rssi > -40) return 240;
  if (rssi > -50) return 200;
  if (rssi > -60) return 150;
  if (rssi > -70) return 100;
  if (rssi > -80) return 50;
  return 20;
}

// --- Serialize AttestReq for ESP-NOW transmission ---
inline int serializeAttestReq(const AttestReq &req, uint8_t *buf, int maxLen) {
  int pos = 0;
  if (maxLen < 1 + 6 + 6 + 4 + 1 + 1 + 8) return -1;
  buf[pos++] = req.msgType;
  memcpy(buf + pos, req.claimerMAC, 6); pos += 6;
  memcpy(buf + pos, req.gridCell.bytes, 6); pos += 6;
  memcpy(buf + pos, &req.timestamp, 4); pos += 4;
  buf[pos++] = req.sensorType;
  buf[pos++] = req.sensorDataLen;
  memcpy(buf + pos, req.sensorData, req.sensorDataLen); pos += req.sensorDataLen;
  return pos;
}

inline bool deserializeAttestReq(const uint8_t *buf, int len, AttestReq &req) {
  if (len < 19) return false;
  int pos = 0;
  req.msgType = buf[pos++];
  if (req.msgType != MSG_ATTEST_REQ) return false;
  memcpy(req.claimerMAC, buf + pos, 6); pos += 6;
  memcpy(req.gridCell.bytes, buf + pos, 6); pos += 6;
  memcpy(&req.timestamp, buf + pos, 4); pos += 4;
  req.sensorType = buf[pos++];
  req.sensorDataLen = buf[pos++];
  if (pos + req.sensorDataLen > len) return false;
  memcpy(req.sensorData, buf + pos, req.sensorDataLen); pos += req.sensorDataLen;
  return true;
}

// --- Serialize AttestRes for ESP-NOW ---
inline int serializeAttestRes(const AttestRes &res, uint8_t *buf, int maxLen) {
  if (maxLen < 12) return -1;
  int pos = 0;
  buf[pos++] = res.msgType;
  memcpy(buf + pos, res.peerMAC, 6); pos += 6;
  memcpy(buf + pos, &res.distance_cm, 2); pos += 2;
  buf[pos++] = res.confidence;
  buf[pos++] = res.method;
  buf[pos++] = (uint8_t)res.rssi;
  return pos;
}

inline bool deserializeAttestRes(const uint8_t *buf, int len, AttestRes &res) {
  if (len < 12) return false;
  int pos = 0;
  res.msgType = buf[pos++];
  if (res.msgType != MSG_ATTEST_RES) return false;
  memcpy(res.peerMAC, buf + pos, 6); pos += 6;
  memcpy(&res.distance_cm, buf + pos, 2); pos += 2;
  res.confidence = buf[pos++];
  res.method = buf[pos++];
  res.rssi = (int8_t)buf[pos++];
  return true;
}

// --- Serialize Ping/Pong ---
inline int serializePing(const PingMsg &p, uint8_t *buf, int maxLen) {
  if (maxLen < 17) return -1;
  int pos = 0;
  buf[pos++] = p.msgType;
  memcpy(buf + pos, p.senderMAC, 6); pos += 6;
  memcpy(buf + pos, &p.sendTime, 4); pos += 4;
  memcpy(buf + pos, p.gridCell.bytes, 6); pos += 6;
  return pos;
}

inline int serializePong(const PongMsg &p, uint8_t *buf, int maxLen) {
  if (maxLen < 16) return -1;
  int pos = 0;
  buf[pos++] = p.msgType;
  memcpy(buf + pos, p.senderMAC, 6); pos += 6;
  memcpy(buf + pos, &p.pingTime, 4); pos += 4;
  memcpy(buf + pos, &p.pongTime, 4); pos += 4;
  buf[pos++] = (uint8_t)p.rssi;
  return pos;
}

#endif // SP1_H
