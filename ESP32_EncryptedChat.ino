// Two-node ESP-NOW chat with selectable authenticated encryption.
#include <algorithm>
#include <esp_now.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <Keypad.h>
#include <esp_random.h>
#include <freertos/queue.h>
#include "link_config.h"
#include "packet_crypto.h"

static_assert(THIS_NODE == 0 || THIS_NODE == 1, "Set THIS_NODE to 0 or 1");
constexpr const char* MY_NAME = THIS_NODE == 0 ? "NODE-A" : "NODE-B";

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
QueueHandle_t receiveQueue = nullptr;
QueueHandle_t sendResults = nullptr;
bool awaitingSendResult = false;

// Packet counters
uint16_t txCount = 0, rxCount = 0, errCount = 0;

// Last measured encryption durations in microseconds.
uint32_t last_aes_enc_us = 0;
uint32_t last_chacha_enc_us = 0;

// Last received packet (for tamper demo)
Packet  lastRxPkt;
bool    hasRxPkt   = false;

// Compose buffer
char    composeMsg[MAX_PLAIN + 1];
uint8_t composeLen = 0;

// Received / tamper output
char rxPlain[MAX_PLAIN + 1];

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
//  ⑩ BUZZER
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
  display.setCursor(8, 30);  display.print("Initializing radio");
  display.display();
}

void oledUpdate() {
  bool useAes = digitalRead(SWITCH_PIN) == HIGH;
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);

  // ── Line 0: status bar ──────────────────────────────
  // Keep the display on one line once any count exceeds three digits.
  char bar[22];
  snprintf(bar, sizeof(bar), "%s T%03u R%03u E%03u", useAes ? "GCM" : "CCP",
           std::min<unsigned>(txCount, 999), std::min<unsigned>(rxCount, 999),
           std::min<unsigned>(errCount, 999));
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
    display.setCursor(0, 21); display.print("Modified tag blocked");
  }

  // ── Separator ───────────────────────────────────────
  display.drawLine(0, 42, 127, 42, SSD1306_WHITE);

  if (last_aes_enc_us || last_chacha_enc_us) {
    display.setCursor(0, 45);
    display.printf("GCM: %lu us", last_aes_enc_us);
    display.setCursor(0, 55);
    display.printf("CCP: %lu us", last_chacha_enc_us);
  } else {
    display.setCursor(0, 50); display.print("# send  * back  D demo");
  }

  display.display();
}

// ═══════════════════════════════════════════════════════
//  ⑭ RADIO SEND AND RECEIVE
// ═══════════════════════════════════════════════════════
const char* modeName(uint8_t mode) {
  return mode == AES_GCM_MODE ? "AES-128-GCM" : "ChaCha20-Poly1305";
}

void processReceived(const Packet& packet) {
  if (packet.sender != 1 - THIS_NODE) return;
  uint8_t plain[MAX_PLAIN + 1] = {};
  const uint32_t started = micros();
  if (!transformPacket(packet, AES_GCM_KEY, CHACHA_POLY_KEY, packet.cipher, plain)) {
    errCount++;
    Serial.println("[RX] Authentication failed");
    beepError();
    return;
  }
  Serial.printf("[RX] %s | bytes=%u | open_us=%lu\n",
                modeName(packet.mode), packet.length, micros() - started);
  lastRxPkt = packet;
  hasRxPkt = true;
  rxCount++;
  sanitise(reinterpret_cast<char*>(plain), packet.length);
  memcpy(rxPlain, plain, packet.length + 1);
  beepReceived();
  dispState = RECEIVED;
  oledUpdate();
}

void runTamperDemo() {
  if (!hasRxPkt) {
    Serial.println("[DEMO] Receive an authenticated message first");
    return;
  }
  Packet trial = lastRxPkt;
  trial.tag[0] ^= 1;
  uint8_t discarded[MAX_PLAIN] = {};
  if (transformPacket(trial, AES_GCM_KEY, CHACHA_POLY_KEY, trial.cipher, discarded)) {
    Serial.println("[DEMO] Authentication self-check failed");
    return;
  }
  Serial.println("[DEMO] Modified authentication tag rejected");
  beepError();
  dispState = TAMPER;
  oledUpdate();
}

void sendMessage() {
  if (!composeLen) return;
  esp_now_send_status_t status;
  if (awaitingSendResult) {
    if (xQueueReceive(sendResults, &status, 0) != pdTRUE) {
      Serial.println("[TX] Previous radio send is still pending");
      return;
    }
    awaitingSendResult = false;
  }

  Packet packet = {};
  packet.version = PACKET_VERSION;
  packet.mode = digitalRead(SWITCH_PIN) == HIGH ? AES_GCM_MODE : CHACHA_POLY_MODE;
  packet.sender = THIS_NODE;
  packet.length = composeLen;
  esp_fill_random(packet.nonce, sizeof(packet.nonce));
  const uint32_t started = micros();
  if (!transformPacket(packet, AES_GCM_KEY, CHACHA_POLY_KEY,
                       reinterpret_cast<uint8_t*>(composeMsg), packet.cipher, packet.tag)) {
    errCount++;
    Serial.println("[TX] Encryption failed");
    beepError();
    return;
  }
  uint32_t& elapsed = packet.mode == AES_GCM_MODE ? last_aes_enc_us : last_chacha_enc_us;
  elapsed = micros() - started;
  Serial.printf("[TX] %s | bytes=%u | seal_us=%lu\n", modeName(packet.mode), packet.length, elapsed);

  const esp_err_t result = esp_now_send(PEER_MAC, reinterpret_cast<uint8_t*>(&packet), sizeof(packet));
  if (result != ESP_OK) {
    errCount++;
    Serial.printf("[TX] Radio rejected send: %s\n", esp_err_to_name(result));
    beepError();
    return;
  }

  awaitingSendResult = xQueueReceive(sendResults, &status, pdMS_TO_TICKS(600)) != pdTRUE;
  if (awaitingSendResult || status != ESP_NOW_SEND_SUCCESS) {
    errCount++;
    Serial.println("[TX] Link-layer delivery unconfirmed");
    beepError();
    return;
  }

  txCount++;
  Serial.println("[TX] Link-layer delivery confirmed");
  beepSent();
  composeLen = 0;
  composeMsg[0] = '\0';
  t9Key = 0;
  t9Idx = 0;
  dispState = COMPOSE;
  oledUpdate();
}

void OnDataSent(const wifi_tx_info_t*, esp_now_send_status_t status) {
  xQueueSend(sendResults, &status, 0);
}

void OnDataRecv(const esp_now_recv_info_t* info, const uint8_t* data, int len) {
  if (!info || !info->src_addr || !data || len != static_cast<int>(sizeof(Packet)) ||
      memcmp(info->src_addr, PEER_MAC, sizeof(PEER_MAC)) != 0) return;
  Packet packet;
  memcpy(&packet, data, sizeof(packet));
  if (validHeader(packet)) xQueueSend(receiveQueue, &packet, 0);
}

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
  Serial.printf("  ESP32 AUTHENTICATED CHAT — %s\n", MY_NAME);
  Serial.println("=================================================");

  const uint8_t zero[32] = {};
  if (memcmp(PEER_MAC, zero, sizeof(PEER_MAC)) == 0 ||
      memcmp(AES_GCM_KEY, zero, sizeof(AES_GCM_KEY)) == 0 ||
      memcmp(CHACHA_POLY_KEY, zero, sizeof(CHACHA_POLY_KEY)) == 0) {
    Serial.println("Set peer address and both keys in link_config.h");
    while (true) delay(1000);
  }

  receiveQueue = xQueueCreate(4, sizeof(Packet));
  sendResults = xQueueCreate(1, sizeof(esp_now_send_status_t));
  if (!receiveQueue || !sendResults) {
    Serial.println("Unable to allocate radio queues");
    while (true) delay(1000);
  }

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

  // Long-range mode for compatible ESP32 peers.
  esp_wifi_set_protocol(WIFI_IF_STA,
    WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G |
    WIFI_PROTOCOL_11N | WIFI_PROTOCOL_LR);

  // ── ESP-NOW ────────────────────────────────────────
  if (esp_now_init() != ESP_OK) {
    Serial.println("[ERR] ESP-NOW init failed");
    display.clearDisplay();
    display.setCursor(4,20); display.print("ESP-NOW FAIL");
    display.display();
    while (1) { delay(500); }
  }
  if (esp_now_register_send_cb(OnDataSent) != ESP_OK ||
      esp_now_register_recv_cb(OnDataRecv) != ESP_OK) {
    Serial.println("[ERR] ESP-NOW callback registration failed");
    while (true) delay(1000);
  }

  // Register peer
  esp_now_peer_info_t peer = {};
  memcpy(peer.peer_addr, PEER_MAC, 6);
  peer.channel = 0;
  peer.ifidx = WIFI_IF_STA;
  peer.encrypt = false;
  if (esp_now_add_peer(&peer) != ESP_OK) {
    Serial.println("[ERR] Add peer failed — check MAC addresses");
    while (true) delay(1000);
  }

  Serial.println("[OK] Ready.");
  Serial.println("[INFO] SWITCH HIGH=AES-GCM | LOW=ChaCha20-Poly1305");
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
  Packet packet;
  if (xQueueReceive(receiveQueue, &packet, 0) == pdTRUE) {
    processReceived(packet);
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
