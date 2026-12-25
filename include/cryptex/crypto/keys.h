#pragma once
#include <cryptex/crypto/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif
#define SALT_SIZE 16

struct KdfParams {
  uint32_t t_cost, m_cost, parallelism;
  unsigned char salt[SALT_SIZE];
};

struct WrappedDek {
  unsigned char edek[DEK_SIZE];
  unsigned char nonce[NONCE_SIZE];
  unsigned char tag[TAG_SIZE];
};

int keys_create(const char *pass, size_t pass_len, struct KdfParams *p,
                unsigned char dek[DEK_SIZE], struct WrappedDek *out);

int keys_unlock(const char *pass, size_t pass_len, const struct KdfParams *p,
                const struct WrappedDek *in, unsigned char dek[DEK_SIZE]);

#ifdef __cplusplus
}
#endif
