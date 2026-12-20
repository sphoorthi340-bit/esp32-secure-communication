# ESP32 authenticated chat over ESP-NOW

[Follow an authenticated message](https://sphoorthi340-bit.github.io/Tech-Portfolio-Website/demos/message/) · [How it works](https://sphoorthi340-bit.github.io/Tech-Portfolio-Website/projects/message/)

Repository owner: [S Shashank Sphoorthi](https://github.com/sphoorthi340-bit).

Two ESP32 nodes exchange short keypad messages over ESP-NOW. The physical switch selects AES-128-GCM or ChaCha20-Poly1305. The receiver authenticates the packet before showing plaintext on its SSD1306 display. The serial monitor reports message length, measured crypto duration, and radio send status.

![Browser and recorded-host message walkthrough captured from the working build](docs/lab/walkthrough.gif)

Static fallback: ![Original ESP32 prototype](assets/hardware_setup_1.jpeg)

## Follow a message

![Working browser message demonstration](docs/lab/preview-1440.png)

Send HELLO, then run the known rejection example. Browser AES-128-GCM uses real Web Crypto with an ephemeral key; the ChaCha option replays a recorded Python cryptography host reference matching the existing C++ reference bytes. ESP-NOW is a labelled illustration, not a transmission. Recipient text is cleared before every operation and on authentication rejection.

```mermaid
flowchart LR
  Input[Keypad / sample input] --> Mode[Physical switch / browser selector]
  Mode --> Seal[Authenticated header and ciphertext]
  Seal --> Radio[ESP-NOW on hardware; illustrative in browser]
  Radio --> Verify[Tag verification]
  Verify --> Display[Accepted plaintext only]
```

| Path | Technology and job | Validation / limit |
|---|---|---|
| Browser AES | Native Web Crypto AES-GCM | Live ephemeral-key operation, no device timing |
| Recorded ChaCha | Python cryptography ChaCha20Poly1305 | Existing reference bytes and known rejection; fixed HELLO |
| Hardware | ESP32, Mbed TLS and Arduino Crypto | Original C++ reference checks below; device build not run in this pass |

Run `python -m http.server 3000 --directory docs/lab`. Static deployment uses a copy in the existing portfolio Pages catalogue. No host keys or board messages are published. Reset/refresh discards browser key material. Roll back by restoring the prior portfolio artifact. The existing C++ reference test remains the firmware verification procedure; host-library parity does not replace a device run.

## Hardware

| Component | Wiring |
| --- | --- |
| 4×4 keypad | Rows 13, 12, 14, 27 and columns 26, 25, 33, 32 |
| SSD1306 display | SDA 21, SCL 22, I²C address `0x3C` |
| Mode switch | GPIO 4 with internal pull-up |
| Buzzer | GPIO 15 |

Use two original ESP32 DevKit boards and check the pinout and power requirements for your specific modules.

## Build and configure

Use Arduino CLI 1.5.1 or Arduino IDE with ESP32 core 3.3.12. Install Keypad 3.1.1, Crypto 0.4.0, Adafruit SSD1306 2.5.17, Adafruit GFX 1.13.0, and Adafruit BusIO 1.17.4.

1. Place `ESP32_EncryptedChat.ino` and `packet_crypto.h` in a sketch directory named `ESP32_EncryptedChat`.
2. Copy `link_config.example.h` to `link_config.h` beside the sketch. Set each board's `THIS_NODE` to 0 or 1, and enter the other board's station MAC address.
3. Generate independent 16-byte AES-GCM and 32-byte ChaCha20-Poly1305 keys using a cryptographically secure generator. Configure the same key pair on both boards. Keep the local header and resulting firmware images private.
4. Compile and upload separately for each configured board. With Arduino CLI, use `arduino-cli compile --fqbn esp32:esp32:esp32doit-devkit-v1 ESP32_EncryptedChat`.

The firmware rejects the template's empty configuration. On the keypad, use the number keys to compose, `#` to send, and `*` to backspace. Switch high selects AES-GCM. Switch low selects ChaCha20-Poly1305. After receiving an authenticated message, `D` demonstrates authentication failure against a local copy.

## Protocol and measurement

Each fixed-size packet carries a version, algorithm, sender, message length, 96-bit random nonce, 128-bit authentication tag, and a ciphertext buffer for up to 48 bytes. Both algorithms authenticate the header and message. A link-layer acknowledgment indicates radio delivery. Verify receiver acceptance independently.

For comparison, keep the board, firmware, message length and radio conditions fixed. Record repeated `seal_us` and `open_us` measurements at each length and report the distribution. The repository includes [historical demo footage](assets/demo_full_pipeline.mp4) from the original cipher demonstration. Timing and behavior for the current protocol require a new board run.

This is a two-node lab prototype with manually provisioned keys. Key rotation, anti-replay state, and field measurements remain outside its current scope. Upgrade both boards together because the wire format changed.

## Host verification

With a C++ compiler, Mbed TLS development headers, and the Arduino Crypto 0.4.0 source unpacked, run this from the repository root in Bash:

```bash
crypto=/path/to/Crypto-0.4.0/src
g++ -std=c++11 -I. -I"$crypto" tests/packet_crypto_test.cpp \
  "$crypto"/{AuthenticatedCipher,BigNumberUtil,ChaCha,ChaChaPoly,Cipher,Crypto,Poly1305}.cpp \
  -lmbedcrypto -o /tmp/packet_crypto_test
/tmp/packet_crypto_test
```
