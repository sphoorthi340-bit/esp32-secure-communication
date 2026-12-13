#include "packet_crypto.h"

#include <assert.h>
#include <stdio.h>

int main() {
  uint8_t aes[16];
  uint8_t chacha[32];
  for (size_t i = 0; i < sizeof(chacha); i++) chacha[i] = i;
  memcpy(aes, chacha, sizeof(aes));

  const uint8_t message[] = {'H', 'E', 'L', 'L', 'O'};
  // Reference bytes from OpenSSL-backed AESGCM and ChaCha20Poly1305.
  const uint8_t expected[2][21] = {
    {0xdb, 0x29, 0xeb, 0x82, 0x29, 0xfb, 0x91, 0xc1, 0x70, 0x9e, 0x2c,
     0x71, 0x05, 0x0c, 0x7c, 0x0a, 0xdb, 0x0e, 0x29, 0xf1, 0xdb},
    {0xc1, 0xbe, 0x44, 0x4c, 0x66, 0x7e, 0x6b, 0x9d, 0x6d, 0x53, 0x48,
     0x2f, 0xd3, 0xaa, 0xfd, 0x9f, 0x92, 0xb8, 0xf1, 0x29, 0x7b}
  };

  for (uint8_t mode = AES_GCM_MODE; mode <= CHACHA_POLY_MODE; mode++) {
    Packet packet = {};
    packet.version = PACKET_VERSION;
    packet.mode = mode;
    packet.length = sizeof(message);
    for (size_t i = 0; i < sizeof(packet.nonce); i++) packet.nonce[i] = i;
    assert(transformPacket(packet, aes, chacha, message, packet.cipher, packet.tag));
    assert(memcmp(packet.cipher, expected[mode - 1], sizeof(message)) == 0);
    assert(memcmp(packet.tag, expected[mode - 1] + sizeof(message), sizeof(packet.tag)) == 0);

    uint8_t opened[MAX_PLAIN] = {};
    assert(transformPacket(packet, aes, chacha, packet.cipher, opened));
    assert(memcmp(opened, message, sizeof(message)) == 0);

    Packet invalid = packet;
    invalid.tag[0] ^= 1;
    assert(!transformPacket(invalid, aes, chacha, invalid.cipher, opened));
    invalid = packet;
    invalid.sender = 1;
    assert(!transformPacket(invalid, aes, chacha, invalid.cipher, opened));

    packet.length = MAX_PLAIN + 1;
    assert(!validHeader(packet));
    packet.length = MAX_PLAIN;
    packet.nonce[0] = 12;
    uint8_t fullMessage[MAX_PLAIN] = {};
    memset(fullMessage, 'X', sizeof(fullMessage));
    assert(transformPacket(packet, aes, chacha, fullMessage, packet.cipher, packet.tag));
    assert(transformPacket(packet, aes, chacha, packet.cipher, opened));
    assert(memcmp(opened, fullMessage, sizeof(fullMessage)) == 0);
  }
  puts("Both AEAD modes passed reference, round-trip, header, tag and length checks.");
}
