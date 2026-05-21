# Secure Wireless Communication Architecture using ESP32, AES-128, and ChaCha20

*A completely localized, dual-layer embedded architecture using the ESP-NOW peer-to-peer protocol for infrastructure-independent transmission, featuring a runtime switch-selectable dual-encryption mechanism.*

**Tags:** `embedded-security` `cryptography` `esp32` `aes-128` `chacha20` `esp-now` `aiot` `systems-architecture`

---

## Systems Architecture & Hardware

Wireless communication in IoT systems is inherently vulnerable to packet interception. Traditional cloud-based security models introduce latency, network dependencies, and overhead unsuitable for edge environments. This project circumvents these limitations by establishing a localized, offline-first peer-to-peer network utilizing the ESP-NOW protocol, fortified by a dynamic cryptographic pipeline.

The hardware implementation leverages two ESP32 microcontrollers configured as independent transceiver nodes. Each node interfaces with a 4x4 matrix keypad for plaintext input via a T9 multi-tap mapping state machine, an SSD1306 OLED display for the decrypted output and operational UI, and a physical hardware switch (GPIO 4) to toggle the active cryptographic algorithm in real-time.

<div align="center">
  <img src="assets/hardware_setup_1.jpeg" width="45%" alt="ESP32 Secure Transceiver Node - Setup A" />
  <img src="assets/hardware_setup_2.jpeg" width="45%" alt="ESP32 Secure Transceiver Node - Setup B" />
</div>

<div align="center">
  <h3>📹 Real-Time Cryptographic Pipeline Demo</h3>
  <video src="assets/demo_full_pipeline.mp4" width="80%" controls></video>
</div>

## Cryptographic Pipeline

The core architectural innovation is the dual-layer, dynamically selectable cryptographic engine. This design provides a direct performance comparison between a hardware-accelerated block cipher and a highly optimized software-based stream cipher.

1. **Cryptographic Engine 1 (AES-128-ECB):** 
   Implemented as a symmetric block cipher processing fixed 16-byte blocks with PKCS#7 padding. This engine explicitly targets the ESP32's embedded hardware cryptographic accelerator via the `mbedtls` library. Offloading these transformations to dedicated silicon achieves maximum throughput and minimizes CPU cycle consumption for standard payloads.

2. **Cryptographic Engine 2 (ChaCha20):**
   Implemented as a lightweight stream cipher executing Add-Rotate-XOR (ARX) operations in software, strictly adhering to RFC 8439. This engine eliminates padding overhead and hardware initialization latencies, serving as a highly efficient, CPU-bound alternative demonstrating stable software-execution efficiency for continuous streams.

To validate the cryptographic integrity, a physical tamper-demonstration mode is integrated. By triggering a deliberate wrong-key decryption on the last received packet, the system visualizes the resulting garbled output on the OLED display, demonstrating resilience against unauthorized decryption attempts.

## Benchmarking & Performance

Rigorous execution profiling was conducted to analyze the throughput and latency limits of both encryption engines, cross-validated using established OpenSSL and Crypto++ baselines.

- **AES-128 (Hardware Accelerated):** Achieved vastly superior data throughput and a significantly lower microsecond-per-byte execution cost. The direct hardware access bypasses main CPU bottlenecks, providing optimal efficiency for standardized fixed-block processing.
- **ChaCha20 (Software ARX-based):** Demonstrated lower initial execution latency by avoiding the overhead associated with hardware peripheral setup. While total throughput scales differently than AES, the ARX operations proved exceptionally robust for continuous, unpadded software stream generation.

Real-time microsecond ($\mu s$) execution benchmarks are computed and broadcasted to the terminal UI for every transmitted packet, empirically confirming the performance differential.

## Setup & Execution

### Prerequisites
- 2x ESP32 Development Boards
- 2x 4x4 Matrix Keypads
- 2x I2C SSD1306 OLED Displays
- 2x Toggle Switches

### Deployment Steps
1. **Obtain MAC Addresses:** Flash a standard MAC-scanning sketch to both ESP32 boards to log their base station MAC addresses.
2. **Configure Node Definitions:** Within `ESP32_EncryptedChat.ino`, cross-reference the retrieved MAC addresses in the respective `PEER_MAC` arrays.
3. **Flash Node A:** Set the preprocessor directive `#define THIS_NODE 0`. Compile and flash the firmware to the first ESP32 board.
4. **Flash Node B:** Modify the directive to `#define THIS_NODE 1`. Compile and flash the firmware to the second ESP32 board.
5. **Hardware Assembly:** Wire the components:
   - **Keypad:** Rows (13, 12, 14, 27), Columns (26, 25, 33, 32)
   - **OLED:** SDA=21, SCL=22
   - **Switch:** GPIO 4 (utilizing internal pull-up)
6. **Execution:** Power both nodes. Use the toggle switch to select the encryption mode (`HIGH` = AES-128, `LOW` = ChaCha20). Utilize the T9 keypad to compose and transmit messages. Monitor the 115200-baud serial terminal for comprehensive cryptographic hex dumps, execution benchmarks, and validation logs.
