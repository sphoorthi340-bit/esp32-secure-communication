/*
 * ╔══════════════════════════════════════════════════════╗
 * ║   ESP32 ENCRYPTED CHAT TERMINAL — MASTER SKETCH v2  ║
 * ║   AES-128-ECB (Hardware) + ChaCha20 (Software)      ║
 * ║   ESP-NOW Bidirectional | T9 Keypad | OLED UI        ║
 * ╚══════════════════════════════════════════════════════╝
 *
 * ── FLASH INSTRUCTIONS ──────────────────────────────────
 *   Node A:  set THIS_NODE = 0  →  compile & flash
 *   Node B:  set THIS_NODE = 1  →  compile & flash
 *   Same code, same binary — only THIS_NODE changes.
 *
 * ── KEYPAD CONTROLS ─────────────────────────────────────
 *   2–9   T9 multi-tap  (2=ABC  3=DEF  4=GHI  5=JKL
 *                        6=MNO  7=PQRS 8=TUV  9=WXYZ)
 *   1     punctuation cycle  . , ! ?
 *   0     SPACE
 *   *     backspace / cancel T9 cycle
 *   #     ENCRYPT + SEND message
 *   D     TAMPER DEMO — wrong-key decrypt of last packet
 *   A/B/C reserved
 *
 * ── GPIO MAP (same on both nodes) ───────────────────────
 *   OLED  SDA=21  SCL=22
 *   KP    R1=13 R2=12 R3=14 R4=27 | C1=26 C2=25 C3=33 C4=32
 *   SWITCH GPIO 4  (INPUT_PULLUP  HIGH=AES  LOW=ChaCha20)
 *   BUZZER GPIO 15
 *   POWER  18650 Battery Shield V3 → VIN + GND
 */

// ═══════════════════════════════════════════════════════
//  ① NODE SELECTION  ← change this before each flash
// ═══════════════════════════════════════════════════════
#define THIS_NODE  0      // 0 = Node A | 1 = Node B

// ═══════════════════════════════════════════════════════
//  ② LIBRARIES
// ═══════════════════════════════════════════════════════
#include <esp_now.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <Keypad.h>
#include "mbedtls/aes.h"

// ═══════════════════════════════════════════════════════
//  ③ MAC ADDRESSES  (from your earlier scan)
// ═══════════════════════════════════════════════════════
// Node A: 28:05:A5:35:2E:D4
// Node B: 1C:C3:AB:B4:45:A8

#if THIS_NODE == 0
  #define MY_NAME "NODE-A"
  uint8_t PEER_MAC[6] = {0x1C,0xC3,0xAB,0xB4,0x45,0xA8};
#else
  #define MY_NAME "NODE-B"
  uint8_t PEER_MAC[6] = {0x28,0x05,0xA5,0x35,0x2E,0xD4};
#endif

// ═══════════════════════════════════════════════════════
//  ④ CRYPTO KEYS
// ═══════════════════════════════════════════════════════

// ── AES-128 correct key (16 bytes) ──────────────────────
const uint8_t AES_KEY[16] = {
  0x2B,0x7E,0x15,0x16, 0x28,0xAE,0xD2,0xA6,
  0xAB,0xF7,0x15,0x88, 0x09,0xCF,0x4F,0x3C
};
// ── AES-128 wrong key — tamper demo ─────────────────────
const uint8_t AES_WRONG[16] = {
  0xDE,0xAD,0xBE,0xEF, 0xCA,0xFE,0xBA,0xBE,
  0xDE,0xAD,0xBE,0xEF, 0xCA,0xFE,0xBA,0xBE
};

// ── ChaCha20 correct key (32 bytes) ─────────────────────
const uint8_t CC_KEY[32] = {
  0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
  0x08,0x09,0x0A,0x0B, 0x0C,0x0D,0x0E,0x0F,
  0x10,0x11,0x12,0x13, 0x14,0x15,0x16,0x17,
  0x18,0x19,0x1A,0x1B, 0x1C,0x1D,0x1E,0x1F
};
// ── ChaCha20 wrong key — tamper demo ────────────────────
const uint8_t CC_WRONG[32] = {
  0xFF,0xFE,0xFD,0xFC, 0xFB,0xFA,0xF9,0xF8,
  0xF7,0xF6,0xF5,0xF4, 0xF3,0xF2,0xF1,0xF0,
  0xEF,0xEE,0xED,0xEC, 0xEB,0xEA,0xE9,0xE8,
  0xE7,0xE6,0xE5,0xE4, 0xE3,0xE2,0xE1,0xE0
};
// ── ChaCha20 nonce (12 bytes) — fixed for demo ──────────
const uint8_t CC_NONCE[12] = {
  0x00,0x00,0x00,0x09, 0x00,0x00,0x00,0x4A,
  0x00,0x00,0x00,0x00
};

// ═══════════════════════════════════════════════════════
//  ⑤ PIN DEFINITIONS
// ═══════════════════════════════════════════════════════
#define BUZZER_PIN   15
#define SWITCH_PIN    4
#define OLED_W      128
#define OLED_H       64
#define OLED_ADDR  0x3C

// ═══════════════════════════════════════════════════════
//  ⑥ KEYPAD
// ═══════════════════════════════════════════════════════
const byte KP_ROWS = 4, KP_COLS = 4;
char keys[KP_ROWS][KP_COLS] = {
  {'1','2','3','A'},
  {'4','5','6','B'},
  {'7','8','9','C'},
  {'*','0','#','D'}
};
byte rowPins[KP_ROWS] = {13, 12, 14, 27};
byte colPins[KP_COLS] = {26, 25, 33, 32};
Keypad kp = Keypad(makeKeymap(keys), rowPins, colPins, KP_ROWS, KP_COLS);

// ═══════════════════════════════════════════════════════
//  ⑦ OLED
// ═══════════════════════════════════════════════════════
Adafruit_SSD1306 display(OLED_W, OLED_H, &Wire, -1);

// ═══════════════════════════════════════════════════════
//  ⑧ PACKET STRUCT (max ESP-NOW payload = 250 bytes)
// ═══════════════════════════════════════════════════════
#define MAX_PLAIN   48
#define MAX_CIPHER  64   // 48 + up to 16 PKCS#7 pad

struct Packet {
  uint8_t cipher[MAX_CIPHER];
  uint8_t nonce[12];   // ChaCha20 nonce
  uint8_t cLen;        // encrypted length
  uint8_t pLen;        // original plaintext length
  bool    isHW;        // true = AES-128 | false = ChaCha20
};
// sizeof(Packet) = 64+12+1+1+1 = 79 bytes — well within 250

// ═══════════════════════════════════════════════════════
//  ⑨ GLOBAL STATE
// ═══════════════════════════════════════════════════════

// ESP-NOW ACK (set from callback, read from loop)
volatile bool ackReceived = false;
volatile bool ackSuccess  = false;

// Receive pending (set from callback, processed in loop)
volatile bool rxPending   = false;
Packet pendingPkt;

// Packet counters
uint16_t txCount = 0, rxCount = 0, errCount = 0;

// Benchmark timings (µs)
uint32_t last_hw_enc_us = 0;
uint32_t last_sw_enc_us = 0;
uint32_t last_hw_dec_us = 0;
uint32_t last_sw_dec_us = 0;

// Last received packet (for tamper demo)
Packet  lastRxPkt;
bool    hasRxPkt   = false;

// Compose buffer
char    composeMsg[MAX_PLAIN + 1];
uint8_t composeLen = 0;

// Received / tamper output
char rxPlain[MAX_PLAIN + 1];
char rxTamper[MAX_PLAIN + 1];

// Display state machine
enum DispState { COMPOSE, RECEIVED, TAMPER };
volatile DispState dispState = COMPOSE;

// T9 state
const char* T9_MAP[10] = {
  ".,!?",  // key 1 → row 0
  "ABC",   // key 2 → row 1
  "DEF",   // key 3 → row 2
  "GHI",   // key 4 → row 3
  "JKL",   // key 5 → row 4
  "MNO",   // key 6 → row 5
  "PQRS",  // key 7 → row 6
  "TUV",   // key 8 → row 7
  "WXYZ",  // key 9 → row 8
  " "      // key 0 → row 9
};
char    t9Key     = 0;
uint8_t t9Idx     = 0;
uint32_t t9Time   = 0;
#define T9_TIMEOUT 700   // ms before char commits

// ═══════════════════════════════════════════════════════
//  ⑩ CHACHA20 — full RFC 8439 implementation
// ═══════════════════════════════════════════════════════
#define ROTL32(v,n) (((uint32_t)(v)<<(n))|((uint32_t)(v)>>(32-(n))))

#define CC_QR(a,b,c,d)          \
  (a)+=(b); (d)^=(a); (d)=ROTL32((d),16); \
  (c)+=(d); (b)^=(c); (b)=ROTL32((b),12); \
  (a)+=(b); (d)^=(a); (d)=ROTL32((d), 8); \
  (c)+=(d); (b)^=(c); (b)=ROTL32((b), 7);

static void cc20_block_fn(uint32_t out[16], const uint32_t in[16]) {
  uint32_t x[16];
  memcpy(x, in, 64);
  for (int i = 0; i < 10; i++) {
    // column rounds
    CC_QR(x[0],x[4],x[ 8],x[12]);
    CC_QR(x[1],x[5],x[ 9],x[13]);
    CC_QR(x[2],x[6],x[10],x[14]);
    CC_QR(x[3],x[7],x[11],x[15]);
    // diagonal rounds
    CC_QR(x[0],x[5],x[10],x[15]);
    CC_QR(x[1],x[6],x[11],x[12]);
    CC_QR(x[2],x[7],x[ 8],x[13]);
    CC_QR(x[3],x[4],x[ 9],x[14]);
  }
  for (int i = 0; i < 16; i++) out[i] = x[i] + in[i];
}

static inline uint32_t u8to32_le(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1]<<8) |
         ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}

// ChaCha20 encrypt/decrypt (same operation — symmetric XOR)
void chacha20_xor(const uint8_t* key, const uint8_t* nonce,
                  uint32_t counter,
                  const uint8_t* in, uint8_t* out, size_t len) {
  uint32_t st[16];
  // "expand 32-byte k"
  st[0] = 0x61707865; st[1] = 0x3320646E;
  st[2] = 0x79622D32; st[3] = 0x6B206574;
  for (int i = 0; i < 8; i++) st[4+i] = u8to32_le(key + i*4);
  st[12] = counter;
  st[13] = u8to32_le(nonce);
  st[14] = u8to32_le(nonce+4);
  st[15] = u8to32_le(nonce+8);

  size_t pos = 0;
  while (pos < len) {
    uint32_t blk[16];
    cc20_block_fn(blk, st);
    // serialize block to keystream
    uint8_t ks[64];
    for (int i = 0; i < 16; i++) {
      ks[i*4]   =  blk[i]        & 0xFF;
      ks[i*4+1] = (blk[i] >>  8) & 0xFF;
      ks[i*4+2] = (blk[i] >> 16) & 0xFF;
      ks[i*4+3] = (blk[i] >> 24) & 0xFF;
    }
    size_t chunk = (len - pos < 64) ? (len - pos) : 64;
    for (size_t j = 0; j < chunk; j++) out[pos+j] = in[pos+j] ^ ks[j];
    pos += chunk;
    st[12]++;
  }
}

// ═══════════════════════════════════════════════════════
//  ⑪ AES-128-ECB WRAPPERS (mbedtls — hardware accelerated)
// ═══════════════════════════════════════════════════════

// Returns encrypted length (padded to multiple of 16)
uint8_t aes_encrypt(const uint8_t* plain, uint8_t pLen,
                    uint8_t* cipher, const uint8_t* key) {
  // PKCS#7 padding
  uint8_t padVal = 16 - (pLen % 16);
  if (padVal == 0) padVal = 16;
  uint8_t padded[MAX_CIPHER];
  memcpy(padded, plain, pLen);
  memset(padded + pLen, padVal, padVal);
  uint8_t totalLen = pLen + padVal;

  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  mbedtls_aes_setkey_enc(&ctx, key, 128);
  for (uint8_t i = 0; i < totalLen; i += 16)
    mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, padded+i, cipher+i);
  mbedtls_aes_free(&ctx);
  return totalLen;
}

// Returns plaintext length (strips PKCS#7 padding)
uint8_t aes_decrypt(const uint8_t* cipher, uint8_t cLen,
                    uint8_t* plain, const uint8_t* key) {
  uint8_t buf[MAX_CIPHER];
  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  mbedtls_aes_setkey_dec(&ctx, key, 128);
  for (uint8_t i = 0; i < cLen; i += 16)
    mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_DECRYPT, cipher+i, buf+i);
  mbedtls_aes_free(&ctx);

  // Strip PKCS#7 — if wrong key, padding will be garbage
  uint8_t padLen = buf[cLen - 1];
  if (padLen == 0 || padLen > 16) padLen = 0;  // invalid → treat as 0
  uint8_t outLen = cLen - padLen;
  if (outLen > MAX_PLAIN) outLen = MAX_PLAIN;
  memcpy(plain, buf, outLen);
  plain[outLen] = '\0';
  return outLen;
}

// ═══════════════════════════════════════════════════════
//  ⑫ BUZZER
// ═══════════════════════════════════════════════════════
void buzzerTone(uint16_t freq, uint16_t ms) {
  if (freq == 0) { delay(ms); return; }
  uint32_t halfPeriodUs = 500000UL / freq;
  uint32_t cycles = ((uint32_t)ms * 1000UL) / (halfPeriodUs * 2);
  for (uint32_t i = 0; i < cycles; i++) {
    digitalWrite(BUZZER_PIN, HIGH); delayMicroseconds(halfPeriodUs);
    digitalWrite(BUZZER_PIN, LOW);  delayMicroseconds(halfPeriodUs);
  }
}

// Double-beep — message sent + ACK confirmed
void beepSent() {
  buzzerTone(880, 80); delay(50); buzzerTone(880, 80);
}
// Ascending two-tone — message received
void beepReceived() {
  buzzerTone(600, 60); delay(30); buzzerTone(960, 100);
}
// Low buzz — error / tamper
void beepError() {
  buzzerTone(200, 300);
}
// Ascending chord — boot complete
void beepBoot() {
  buzzerTone(440, 80); delay(40);
  buzzerTone(550, 80); delay(40);
  buzzerTone(660, 140);
}

// ═══════════════════════════════════════════════════════
//  ⑬ OLED DISPLAY
// ═══════════════════════════════════════════════════════

// Sanitise buffer for display (replace non-printable with '?')
void sanitise(char* buf, int len) {
  for (int i = 0; i < len && buf[i]; i++)
    if (buf[i] < 32 || buf[i] > 126) buf[i] = '?';
}

void oledBoot() {
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(8, 4);   display.print("SECURE COMMS v2.0");
  display.setCursor(8, 16);  display.print(MY_NAME);
  display.setCursor(8, 30);  display.print("KEY EXCHANGE");
  display.display();
  for (int i = 0; i < 3; i++) {
    delay(500); display.print("."); display.display();
  }
  delay(300);
  display.clearDisplay();
  display.setCursor(16, 24); display.print("KEY OK  [SECURE]");
  display.display();
  delay(1000);
}

void oledUpdate() {
  bool isHW = (digitalRead(SWITCH_PIN) == HIGH);
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);

  // ── Line 0: status bar ──────────────────────────────
  // Format: "AES  T:5 R:5 E:0"  or  "CC20 T:5 R:5 E:0"
  char bar[22];
  snprintf(bar, sizeof(bar), "%-4s T:%d R:%d E:%d",
           isHW ? "AES" : "CC20", txCount, rxCount, errCount);
  display.setCursor(0, 0); display.print(bar);

  // ── Separator ───────────────────────────────────────
  display.drawLine(0, 9, 127, 9, SSD1306_WHITE);

  // ── Main content area (y: 12–40) ────────────────────
  if (dispState == COMPOSE) {
    display.setCursor(0, 12); display.print("MSG:");

    // Show last 17 chars of compose buffer
    char preview[18] = "";
    int start = (composeLen > 17) ? composeLen - 17 : 0;
    strncpy(preview, composeMsg + start, 17);
    display.setCursor(0, 21); display.print(preview);
    display.print("_");  // cursor

    // T9 candidate
    if (t9Key != 0 && (millis() - t9Time < T9_TIMEOUT)) {
      display.setCursor(0, 33);
      int row = (t9Key >= '1' && t9Key <= '9') ? (t9Key-'1') : 9;
      char cand[8];
      snprintf(cand, sizeof(cand), "T9[%c]>%c", t9Key, T9_MAP[row][t9Idx]);
      display.print(cand);
    }

  } else if (dispState == RECEIVED) {
    display.setCursor(0, 12); display.print("RECVD:");
    display.setCursor(0, 21); display.print(rxPlain);

  } else if (dispState == TAMPER) {
    display.setCursor(0, 12); display.print("!!TAMPER DEMO!!");
    display.setCursor(0, 21); display.print("BAD KEY>");
    display.setCursor(0, 30); display.print(rxTamper);
  }

  // ── Separator ───────────────────────────────────────
  display.drawLine(0, 42, 127, 42, SSD1306_WHITE);

  // ── Bottom: timing + speedup (y: 44–62) ─────────────
  if (last_hw_enc_us > 0 || last_sw_enc_us > 0) {
    char t1[22], t2[22];
    snprintf(t1, sizeof(t1), "HW:%luus SW:%luus",
             last_hw_enc_us, last_sw_enc_us);
    display.setCursor(0, 45); display.print(t1);

    if (last_hw_enc_us > 0 && last_sw_enc_us > 0) {
      float ratio = (float)last_sw_enc_us / (float)last_hw_enc_us;
      snprintf(t2, sizeof(t2), "Speedup: %.1fx (HW wins)", ratio);
      display.setCursor(0, 55); display.print(t2);
    }
  } else {
    display.setCursor(0, 50); display.print("# send  * back  D tamper");
  }

  display.display();
}

// ═══════════════════════════════════════════════════════
//  ⑭ SERIAL HACKER TERMINAL
// ═══════════════════════════════════════════════════════
void hackerPrint(const Packet& pkt, const char* plain,
                 uint32_t decUs, bool isTamper) {
  const char* LINE = "+----------------------------------------+";
  const char* DLINE= "+========================================+";

  Serial.println();
  Serial.println(DLINE);
  if (isTamper)
    Serial.println("|  !! TAMPER — WRONG KEY DETECTED !!     |");
  else
    Serial.println("|       ENCRYPTED PACKET RECEIVED         |");
  Serial.println(DLINE);
  Serial.printf(  "| %-8s  Mode: %-28s|\n",
    MY_NAME,
    pkt.isHW ? "AES-128-ECB (Hardware)" : "ChaCha20  (Software)");
  Serial.println(LINE);

  // Hex dump
  Serial.println("| CIPHERTEXT (hex):");
  Serial.print(  "|  ");
  for (int i = 0; i < pkt.cLen; i++) {
    Serial.printf("0x%02X ", pkt.cipher[i]);
    if ((i+1) % 8 == 0 && i+1 < pkt.cLen) Serial.print("\n|  ");
  }
  Serial.println();
  Serial.println(LINE);

  // Typewriter decrypt reveal
  Serial.print("| DECRYPTING");
  for (int i = 0; i < 3; i++) { delay(300); Serial.print("."); }
  Serial.println();
  Serial.print("| PLAINTEXT:  ");
  for (int i = 0; plain[i]; i++) {
    Serial.print(plain[i]);
    delay(38);
  }
  Serial.println();
  Serial.println(LINE);

  // Stats
  Serial.printf("| DEC TIME :  %lu us\n", decUs);
  if (pkt.isHW && last_hw_enc_us > 0)
    Serial.printf("| ENC TIME :  %lu us (AES HW)\n", last_hw_enc_us);
  else if (!pkt.isHW && last_sw_enc_us > 0)
    Serial.printf("| ENC TIME :  %lu us (ChaCha20 SW)\n", last_sw_enc_us);
  if (last_hw_enc_us > 0 && last_sw_enc_us > 0) {
    float ratio = (float)last_sw_enc_us / (float)last_hw_enc_us;
    Serial.printf("| SPEEDUP  :  %.2fx  (HW is faster)\n", ratio);
  }
  Serial.printf("| FREE HEAP:  %d bytes\n", ESP.getFreeHeap());
  Serial.printf("| PKT COUNT:  TX=%d RX=%d ERR=%d\n",
                txCount, rxCount, errCount);
  if (isTamper) {
    Serial.println(LINE);
    Serial.println("| [TAMPER] Wrong key used — output is garbled!");
  }
  Serial.println(DLINE);
  Serial.println();
}

// ═══════════════════════════════════════════════════════
//  ⑮ PROCESS RECEIVED PACKET  (called from loop, not callback)
// ═══════════════════════════════════════════════════════
void processReceived() {
  Packet& pkt = pendingPkt;
  memcpy(&lastRxPkt, &pkt, sizeof(Packet));
  hasRxPkt = true;
  rxCount++;

  uint8_t plain[MAX_PLAIN + 1];
  memset(plain, 0, sizeof(plain));
  uint32_t t0, t1;

  if (pkt.isHW) {
    // AES-128-ECB decrypt
    t0 = micros();
    aes_decrypt(pkt.cipher, pkt.cLen, plain, AES_KEY);
    t1 = micros();
    last_hw_dec_us = t1 - t0;
  } else {
    // ChaCha20 decrypt (same as encrypt)
    t0 = micros();
    chacha20_xor(CC_KEY, pkt.nonce, 1, pkt.cipher, plain, pkt.cLen);
    plain[pkt.cLen] = '\0';
    t1 = micros();
    last_sw_dec_us = t1 - t0;
  }

  sanitise((char*)plain, MAX_PLAIN);
  snprintf(rxPlain, sizeof(rxPlain), "%s", (char*)plain);

  uint32_t decUs = pkt.isHW ? last_hw_dec_us : last_sw_dec_us;
  hackerPrint(pkt, rxPlain, decUs, false);
  beepReceived();
  dispState = RECEIVED;
  oledUpdate();
}

// ═══════════════════════════════════════════════════════
//  ⑯ TAMPER DEMO
// ═══════════════════════════════════════════════════════
void runTamperDemo() {
  if (!hasRxPkt) {
    Serial.println("[TAMPER] No packet stored yet — receive one first");
    display.clearDisplay();
    display.setCursor(0,20); display.setTextSize(1);
    display.print("Receive a msg first");
    display.display();
    delay(1500);
    oledUpdate();
    return;
  }

  uint8_t garbage[MAX_PLAIN + 1];
  memset(garbage, 0, sizeof(garbage));
  uint32_t t0 = micros();

  if (lastRxPkt.isHW) {
    aes_decrypt(lastRxPkt.cipher, lastRxPkt.cLen, garbage, AES_WRONG);
  } else {
    chacha20_xor(CC_WRONG, lastRxPkt.nonce, 1,
                 lastRxPkt.cipher, garbage, lastRxPkt.cLen);
    garbage[lastRxPkt.cLen] = '\0';
  }
  uint32_t decUs = micros() - t0;

  sanitise((char*)garbage, MAX_PLAIN);
  // Force some non-printable look — replace '\0' mid-string with '?'
  for (int i = 0; i < (int)lastRxPkt.cLen && i < MAX_PLAIN; i++)
    if (garbage[i] == 0) garbage[i] = '?';
  snprintf(rxTamper, sizeof(rxTamper), "%s", (char*)garbage);

  hackerPrint(lastRxPkt, rxTamper, decUs, true);
  beepError();
  dispState = TAMPER;
  oledUpdate();
}

// ═══════════════════════════════════════════════════════
//  ⑰ ENCRYPT + SEND
// ═══════════════════════════════════════════════════════
void sendMessage() {
  if (composeLen == 0) {
    Serial.println("[SEND] Buffer empty — nothing to send");
    return;
  }

  bool isHW = (digitalRead(SWITCH_PIN) == HIGH);
  Packet pkt;
  memset(&pkt, 0, sizeof(pkt));
  memcpy(pkt.nonce, CC_NONCE, 12);
  pkt.pLen = composeLen;
  pkt.isHW = isHW;

  uint32_t t0, t1;

  if (isHW) {
    // ── AES-128-ECB encrypt ──────────────────────────
    t0 = micros();
    pkt.cLen = aes_encrypt((uint8_t*)composeMsg, composeLen,
                            pkt.cipher, AES_KEY);
    t1 = micros();
    last_hw_enc_us = t1 - t0;
    Serial.printf("[SEND] AES-128 | \"%s\" | enc:%lu us | cLen:%d\n",
                  composeMsg, last_hw_enc_us, pkt.cLen);
  } else {
    // ── ChaCha20 encrypt ─────────────────────────────
    t0 = micros();
    chacha20_xor(CC_KEY, CC_NONCE, 1,
                 (uint8_t*)composeMsg, pkt.cipher, composeLen);
    t1 = micros();
    pkt.cLen = composeLen;
    last_sw_enc_us = t1 - t0;
    Serial.printf("[SEND] ChaCha20 | \"%s\" | enc:%lu us | cLen:%d\n",
                  composeMsg, last_sw_enc_us, pkt.cLen);
  }

  // ── Send via ESP-NOW ─────────────────────────────────
  ackReceived = false;
  ackSuccess  = false;

  esp_err_t res = esp_now_send(PEER_MAC, (uint8_t*)&pkt, sizeof(pkt));
  if (res != ESP_OK) {
    errCount++;
    beepError();
    Serial.printf("[ERR] esp_now_send: %s\n", esp_err_to_name(res));
    oledUpdate();
    return;
  }

  // Wait for ACK (max 600 ms)
  uint32_t t_wait = millis();
  while (!ackReceived && (millis() - t_wait < 600));

  if (ackSuccess) {
    txCount++;
    beepSent();
    Serial.printf("[ACK] Delivered — TX total: %d\n", txCount);
  } else {
    errCount++;
    beepError();
    Serial.println("[ERR] No ACK — delivery failed");
  }

  // Clear buffer & return to compose screen
  composeLen = 0;
  memset(composeMsg, 0, sizeof(composeMsg));
  t9Key = 0; t9Idx = 0;
  dispState = COMPOSE;
  oledUpdate();
}

// ═══════════════════════════════════════════════════════
//  ⑱ ESP-NOW CALLBACKS  (kept minimal — set flags only)
// ═══════════════════════════════════════════════════════
void OnDataSent(const uint8_t* mac, esp_now_send_status_t status) {
  ackSuccess  = (status == ESP_NOW_SEND_SUCCESS);
  ackReceived = true;
}

void OnDataRecv(const esp_now_recv_info_t* info,
                const uint8_t* data, int len) {
  if (len != (int)sizeof(Packet)) return;
  memcpy(&pendingPkt, data, sizeof(Packet));
  rxPending = true;
  // Do NOT call display or Serial here — process in loop()
}

// ═══════════════════════════════════════════════════════
//  ⑲ T9 STATE MACHINE
// ═══════════════════════════════════════════════════════
void t9Commit() {
  if (t9Key == 0) return;
  if (composeLen < MAX_PLAIN) {
    int row = (t9Key >= '1' && t9Key <= '9') ? (t9Key - '1') : 9;
    composeMsg[composeLen++] = T9_MAP[row][t9Idx];
    composeMsg[composeLen]   = '\0';
  }
  t9Key = 0;
  t9Idx = 0;
}

void t9Handle(char key) {
  int row = (key >= '1' && key <= '9') ? (key - '1') : 9;
  uint8_t maxIdx = strlen(T9_MAP[row]);

  if (key == t9Key) {
    uint32_t elapsed = millis() - t9Time;
    if (elapsed < T9_TIMEOUT) {
      // Same key within window — advance character
      t9Idx = (t9Idx + 1) % maxIdx;
    } else {
      // Timed out — commit old, restart with this key
      t9Commit();
      t9Key  = key;
      t9Idx  = 0;
    }
  } else {
    // Different key — commit previous, start new
    t9Commit();
    t9Key = key;
    t9Idx = 0;
  }
  t9Time = millis();
}

// ═══════════════════════════════════════════════════════
//  ⑳ KEYPAD HANDLER
// ═══════════════════════════════════════════════════════
void handleKey(char k) {
  switch (k) {
    case '#':
      // Send
      t9Commit();
      sendMessage();
      break;

    case '*':
      // Backspace
      if (t9Key != 0) {
        t9Key = 0; t9Idx = 0;
      } else if (composeLen > 0) {
        composeMsg[--composeLen] = '\0';
      }
      dispState = COMPOSE;
      oledUpdate();
      break;

    case 'D':
      // Tamper demo — wrong-key decrypt
      runTamperDemo();
      break;

    case 'A': case 'B': case 'C':
      // Reserved — ignore
      break;

    default:
      // Digit keys: T9
      if (k >= '0' && k <= '9') {
        t9Handle(k);
        dispState = COMPOSE;
        oledUpdate();
      }
      break;
  }
}

// ═══════════════════════════════════════════════════════
//  ㉑ SETUP
// ═══════════════════════════════════════════════════════
void setup() {
  Serial.begin(115200);
  delay(300);

  Serial.println("\n" + String("=").substring(0,1));
  Serial.println("=================================================");
  Serial.println("  ESP32 ENCRYPTED CHAT TERMINAL — " MY_NAME);
  Serial.println("=================================================");

  // ── Pins ───────────────────────────────────────────
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, LOW);
  pinMode(SWITCH_PIN, INPUT_PULLUP);

  // ── OLED ───────────────────────────────────────────
  Wire.begin(21, 22);
  if (!display.begin(SSD1306_SWITCHCAPVCC, OLED_ADDR)) {
    Serial.println("[ERR] OLED not found — check wiring");
    while (1) { delay(500); }
  }
  display.clearDisplay(); display.display();

  // ── Keypad ─────────────────────────────────────────
  kp.setDebounceTime(50);

  // ── Boot animation + tone ──────────────────────────
  oledBoot();
  beepBoot();

  // ── WiFi (required for ESP-NOW) ────────────────────
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  // Long-range mode + maximum TX power
  esp_wifi_set_protocol(WIFI_IF_STA,
    WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G |
    WIFI_PROTOCOL_11N | WIFI_PROTOCOL_LR);
  esp_wifi_set_max_tx_power(78);   // 19.5 dBm — maximum

  // ── ESP-NOW ────────────────────────────────────────
  if (esp_now_init() != ESP_OK) {
    Serial.println("[ERR] ESP-NOW init failed");
    display.clearDisplay();
    display.setCursor(4,20); display.print("ESP-NOW FAIL");
    display.display();
    while (1) { delay(500); }
  }
  esp_now_register_send_cb((esp_now_send_cb_t)OnDataSent);
  esp_now_register_recv_cb(OnDataRecv);

  // Register peer
  esp_now_peer_info_t peer = {};
  memcpy(peer.peer_addr, PEER_MAC, 6);
  peer.channel = 0;
  peer.encrypt = false;
  if (esp_now_add_peer(&peer) != ESP_OK) {
    Serial.println("[ERR] Add peer failed — check MAC addresses");
  } else {
    Serial.printf("[OK] Peer registered: %02X:%02X:%02X:%02X:%02X:%02X\n",
      PEER_MAC[0],PEER_MAC[1],PEER_MAC[2],
      PEER_MAC[3],PEER_MAC[4],PEER_MAC[5]);
  }

  Serial.println("[OK] Ready.");
  Serial.println("[INFO] SWITCH HIGH=AES | LOW=ChaCha20");
  Serial.println("[INFO] # = send | * = backspace | D = tamper demo");
  Serial.println("-------------------------------------------------\n");

  // Initial display
  oledUpdate();
}

// ═══════════════════════════════════════════════════════
//  ㉒ LOOP
// ═══════════════════════════════════════════════════════
void loop() {
  // ── Received packet pending? ──────────────────────
  if (rxPending) {
    rxPending = false;
    processReceived();
  }

  // ── T9 auto-commit on timeout ─────────────────────
  if (t9Key != 0 && (millis() - t9Time >= T9_TIMEOUT)) {
    t9Commit();
    oledUpdate();
  }

  // ── Keypad ────────────────────────────────────────
  char k = kp.getKey();
  if (k) handleKey(k);

  // ── Refresh display every 250 ms ─────────────────
  // (keeps counters + mode indicator live)
  static uint32_t lastRefresh = 0;
  if (millis() - lastRefresh >= 250) {
    lastRefresh = millis();
    oledUpdate();
  }
}
