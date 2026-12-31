#define _DEFAULT_SOURCE

#include <cryptex/crypto/crypto.h>

#include <endian.h>
#include <limits.h>
#include <stdio.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <string.h>

int encrypt_data(const struct EncryptInput *input,
                 struct EncryptOutput *output) {

  fprintf(stderr, "[encrypt] Starting encryption\n");

  if (input == NULL || output == NULL) {
    fprintf(stderr, "[encrypt] ERROR: input or output is NULL\n");
    return 1;
  }

  output->encdata_size = 0;

  if (input->dek == NULL || output->encdata == NULL) {
    fprintf(stderr, "[encrypt] ERROR: invalid key or output buffer\n");
    return 1;
  }

  if (input->data_size > 0 && input->data == NULL) {
    fprintf(stderr, "[encrypt] ERROR: input data is NULL\n");
    return 1;
  }

  if (input->data_size > INT_MAX) {
    fprintf(stderr, "[encrypt] ERROR: input data too large: %zu\n",
            input->data_size);
    return 1;
  }

  if (output->encdata_capacity < input->data_size) {
    fprintf(stderr, "[encrypt] ERROR: insufficient capacity: %zu < %zu\n",
            output->encdata_capacity, input->data_size);
    return 1;
  }

  fprintf(stderr, "[encrypt] Input size: %zu bytes\n", input->data_size);

  if (RAND_bytes(output->nonce, NONCE_SIZE) != 1) {
    fprintf(stderr, "[encrypt] ERROR: RAND_bytes failed\n");
    goto err;
  }

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    fprintf(stderr, "[encrypt] ERROR: EVP_CIPHER_CTX_new failed\n");
    goto err;
  }

  int len = 0;
  int ciphertext_len = 0;

  if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, input->dek,
                         output->nonce) != 1) {
    fprintf(stderr, "[encrypt] ERROR: EVP_EncryptInit_ex failed\n");
    goto err_ctx;
  }

  fprintf(stderr, "[encrypt] Cipher initialized\n");

  if (EVP_EncryptUpdate(ctx, output->encdata, &len, input->data,
                        (int)input->data_size) != 1) {
    fprintf(stderr, "[encrypt] ERROR: EVP_EncryptUpdate failed\n");
    goto err_ctx;
  }

  ciphertext_len = len;

  if (EVP_EncryptFinal_ex(ctx, output->encdata + ciphertext_len, &len) != 1) {
    fprintf(stderr, "[encrypt] ERROR: EVP_EncryptFinal_ex failed\n");
    goto err_ctx;
  }

  ciphertext_len += len;
  output->encdata_size = ciphertext_len;

  fprintf(stderr, "[encrypt] Final ciphertext size: %d\n", ciphertext_len);

  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, TAG_SIZE, output->tag) !=
      1) {
    fprintf(stderr, "[encrypt] ERROR: getting authentication tag failed\n");
    goto err_ctx;
  }

  EVP_CIPHER_CTX_free(ctx);
  return 0;

err_ctx:
  EVP_CIPHER_CTX_free(ctx);

err: {
  unsigned long error_code;

  while ((error_code = ERR_get_error()) != 0) {
    char buffer[256];
    ERR_error_string_n(error_code, buffer, sizeof(buffer));
    fprintf(stderr, "[encrypt] OpenSSL: %s\n", buffer);
  }
}

  output->encdata_size = 0;
  fprintf(stderr, "[encrypt] FAILED\n");
  return 1;
}

int decrypt_data(const struct DecryptInput *input,
                 struct DecryptOutput *output) {

  fprintf(stderr, "[decrypt] Starting decryption\n");

  if (input == NULL || output == NULL) {
    fprintf(stderr, "[decrypt] ERROR: input or output is NULL\n");
    return 1;
  }

  output->data_size = 0;

  if (input->encdata == NULL && input->encdata_size > 0) {
    fprintf(stderr, "[decrypt] ERROR: encrypted data is NULL\n");
    return 1;
  }

  if (output->data == NULL) {
    fprintf(stderr, "[decrypt] ERROR: output buffer is NULL\n");
    return 1;
  }

  if (input->encdata_size > INT_MAX) {
    fprintf(stderr, "[decrypt] ERROR: encrypted data too large: %zu\n",
            input->encdata_size);
    return 1;
  }

  if (output->data_capacity < input->encdata_size) {
    fprintf(stderr, "[decrypt] ERROR: insufficient capacity: %zu < %zu\n",
            output->data_capacity, input->encdata_size);
    return 1;
  }

  fprintf(stderr, "[decrypt] Encrypted data size: %zu bytes\n",
          input->encdata_size);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

  if (ctx == NULL) {
    fprintf(stderr, "[decrypt] ERROR: EVP_CIPHER_CTX_new failed\n");
    goto err;
  }

  int len = 0;
  int plaintext_len = 0;

  if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, input->dek,
                         input->nonce) != 1) {
    fprintf(stderr, "[decrypt] ERROR: EVP_DecryptInit_ex failed\n");
    goto err_ctx;
  }

  if (EVP_DecryptUpdate(ctx, output->data, &len, input->encdata,
                        (int)input->encdata_size) != 1) {
    fprintf(stderr, "[decrypt] ERROR: EVP_DecryptUpdate failed\n");
    goto err_ctx;
  }

  plaintext_len = len;

  fprintf(stderr, "[decrypt] Decrypted: %d bytes\n", plaintext_len);

  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, TAG_SIZE,
                          (void *)input->tag) != 1) {
    fprintf(stderr, "[decrypt] ERROR: setting authentication tag failed\n");
    goto err_ctx;
  }

  if (EVP_DecryptFinal_ex(ctx, output->data + plaintext_len, &len) != 1) {
    fprintf(stderr, "[decrypt] ERROR: authentication failed or invalid data\n");
    goto err_ctx;
  }

  plaintext_len += len;
  output->data_size = plaintext_len;

  EVP_CIPHER_CTX_free(ctx);
  return 0;

err_ctx:
  EVP_CIPHER_CTX_free(ctx);

err: {
  unsigned long error_code;

  while ((error_code = ERR_get_error()) != 0) {
    char buffer[256];
    ERR_error_string_n(error_code, buffer, sizeof(buffer));
    fprintf(stderr, "[decrypt] OpenSSL: %s\n", buffer);
  }
}

  output->data_size = 0;
  fprintf(stderr, "[decrypt] FAILED\n");
  return 1;
}

struct nonce_struct {
  uint8_t nonce[NONCE_SIZE];
};
#if NONCE_SIZE != 16
#error INVALID NONCE_SIZE
#endif

struct nonce_struct encrypt_filename_nonce(const uint64_t id,
                                           const uint32_t seq) {
  struct nonce_struct nonce;

  uint64_t *nonce64 = (uint64_t *)&nonce.nonce;
  nonce64[0] = id;
  nonce64[1] = id;

  uint32_t *nonce32 = (uint32_t *)&nonce.nonce;
  nonce32[0] += seq;
  nonce32[1] += seq;
  nonce32[2] += seq;
  nonce32[3] += seq;

  return nonce;
}

int encrypt_filename(const uint64_t idh, const uint32_t seqh,
                     const unsigned char dek[32], char filename[16]) {
  uint64_t id = htole64(idh);
  uint64_t seq = htole32(seqh);

  uint8_t buf[sizeof(id) + sizeof(seq)];
  memcpy(buf, &id, sizeof(id));
  memcpy(buf + sizeof(id), &seq, sizeof(seq));

  struct nonce_struct nonce = encrypt_filename_nonce(id, seq);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL) {
    fprintf(stderr, "[encrypt] ERROR: EVP_CIPHER_CTX_new failed\n");
    goto err;
  }

  int len = 0;
  int ciphertext_len = 0;

  unsigned char encbuf[12];
  if (EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, dek, nonce.nonce) != 1) {
    fprintf(stderr, "[encrypt] ERROR: EVP_EncryptInit_ex failed\n");
    goto err_ctx;
  }

  fprintf(stderr, "[encrypt] Cipher initialized\n");

  if (EVP_EncryptUpdate(ctx, encbuf, &len, buf, (int)sizeof(buf)) != 1) {
    fprintf(stderr, "[encrypt] ERROR: EVP_EncryptUpdate failed\n");
    goto err_ctx;
  }

  ciphertext_len = len;

  if (EVP_EncryptFinal_ex(ctx, encbuf + ciphertext_len, &len) != 1) {
    fprintf(stderr, "[encrypt] ERROR: EVP_EncryptFinal_ex failed\n");
    goto err_ctx;
  }

  ciphertext_len += len;

  EVP_CIPHER_CTX_free(ctx);

  int written =
      EVP_EncodeBlock((unsigned char *)filename, encbuf, sizeof(encbuf));
  if (written < 0) {
    fprintf(stderr, "[base64] ERROR: EVP_EncodeBlock failed\n");
    goto err;
  }

  for (int i = 0; i < 16; ++i) {
    if (filename[i] == '/') {
      filename[i] = '_';
    }
  }
  return 0;
err_ctx:
  EVP_CIPHER_CTX_free(ctx);

err: {
  unsigned long error_code;

  while ((error_code = ERR_get_error()) != 0) {
    char buffer[256];
    ERR_error_string_n(error_code, buffer, sizeof(buffer));
    fprintf(stderr, "[encrypt] OpenSSL: %s\n", buffer);
  }
}

  fprintf(stderr, "[encrypt] FAILED\n");
  return 1;
}
