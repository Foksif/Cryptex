#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DEK_SIZE 32
#define NONCE_SIZE 12
#define TAG_SIZE 16

struct EncryptInput {
  const unsigned char *dek;
  const unsigned char *data;
  size_t data_size;
};

struct EncryptOutput {
  unsigned char *encdata;
  size_t encdata_capacity;
  size_t encdata_size;

  unsigned char nonce[NONCE_SIZE];
  unsigned char tag[TAG_SIZE];
};

struct DecryptInput {
  unsigned char dek[DEK_SIZE];
  const unsigned char *encdata;
  size_t encdata_size;

  unsigned char nonce[NONCE_SIZE];
  unsigned char tag[TAG_SIZE];
};

struct DecryptOutput {
  unsigned char *data;
  size_t data_capacity;
  size_t data_size;
};

int encrypt_data(const struct EncryptInput *input,
                 struct EncryptOutput *output);

int decrypt_data(const struct DecryptInput *input,
                 struct DecryptOutput *output);

int encrypt_filename(const uint64_t id, const uint32_t seq,
                     const unsigned char dek[32], char filename[16]);

#ifdef __cplusplus
}
#endif
