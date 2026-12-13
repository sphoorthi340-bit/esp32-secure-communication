#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <ChaChaPoly.h>
#include <mbedtls/gcm.h>

constexpr uint8_t PACKET_VERSION = 2;
constexpr size_t MAX_PLAIN = 48;
constexpr uint8_t AES_GCM_MODE = 1;
constexpr uint8_t CHACHA_POLY_MODE = 2;

struct Packet {
  uint8_t version;
  uint8_t mode;
  uint8_t sender;
  uint8_t length;
  uint8_t nonce[12];
  uint8_t tag[16];
  uint8_t cipher[MAX_PLAIN];
};

static_assert(sizeof(Packet) == 80, "Unexpected wire format");

inline bool validHeader(const Packet& packet) {
  return packet.version == PACKET_VERSION &&
         (packet.mode == AES_GCM_MODE || packet.mode == CHACHA_POLY_MODE) &&
         packet.sender <= 1 && packet.length > 0 && packet.length <= MAX_PLAIN;
}

inline bool transformPacket(const Packet& packet, const uint8_t aesKey[16],
                            const uint8_t chachaKey[32], const uint8_t* input,
                            uint8_t* output, uint8_t* newTag = nullptr) {
  if (!validHeader(packet)) return false;

  const uint8_t header[] = {packet.version, packet.mode, packet.sender, packet.length};
  if (packet.mode == AES_GCM_MODE) {
    mbedtls_gcm_context context;
    mbedtls_gcm_init(&context);
    int result = mbedtls_gcm_setkey(&context, MBEDTLS_CIPHER_ID_AES, aesKey, 128);
    if (result == 0 && newTag) {
      result = mbedtls_gcm_crypt_and_tag(&context, MBEDTLS_GCM_ENCRYPT, packet.length,
                                        packet.nonce, sizeof(packet.nonce), header, sizeof(header),
                                        input, output, sizeof(packet.tag), newTag);
    } else if (result == 0) {
      result = mbedtls_gcm_auth_decrypt(&context, packet.length,
                                       packet.nonce, sizeof(packet.nonce), header, sizeof(header),
                                       packet.tag, sizeof(packet.tag), input, output);
    }
    mbedtls_gcm_free(&context);
    return result == 0;
  }

  ChaChaPoly context;
  if (!context.setKey(chachaKey, 32) || !context.setIV(packet.nonce, sizeof(packet.nonce))) {
    return false;
  }
  context.addAuthData(header, sizeof(header));
  if (newTag) {
    context.encrypt(output, input, packet.length);
    context.computeTag(newTag, sizeof(packet.tag));
    return true;
  }
  context.decrypt(output, input, packet.length);
  if (context.checkTag(packet.tag, sizeof(packet.tag))) return true;
  memset(output, 0, packet.length);
  return false;
}
