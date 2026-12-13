#pragma once
#include <stdint.h>

#define THIS_NODE 0

// Set the other board's station address. The address differs on each board.
constexpr uint8_t PEER_MAC[6] = {0};

// Use independent random keys. Copy the same pair of keys to both boards.
constexpr uint8_t AES_GCM_KEY[16] = {0};
constexpr uint8_t CHACHA_POLY_KEY[32] = {0};
