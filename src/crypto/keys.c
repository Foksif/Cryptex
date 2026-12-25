#include <argon2.h>
#include <cryptex/crypto/keys.h>
#include <openssl/rand.h>
#include <string.h>

#include <argon2.h>
#include <cryptex/crypto/keys.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <string.h>

int keys_create(const char *pass, size_t pass_len, struct KdfParams *p,
                unsigned char dek[DEK_SIZE], struct WrappedDek *out) {
  int ret = 1;
  unsigned char kek[DEK_SIZE];
  struct EncryptInput in = {0};
  struct EncryptOutput enc = {0};

  if (RAND_priv_bytes(dek, DEK_SIZE) != 1)
    goto done;
  if (RAND_bytes(p->salt, SALT_SIZE) != 1)
    goto done;

  if (argon2id_hash_raw(p->t_cost, p->m_cost, p->parallelism, pass, pass_len,
                        p->salt, SALT_SIZE, kek, sizeof(kek)) != ARGON2_OK)
    goto done;

  in.dek = kek;
  in.data = dek;
  in.data_size = DEK_SIZE;

  enc.encdata = out->edek;
  enc.encdata_capacity = DEK_SIZE;

  if (encrypt_data(&in, &enc) != 0)
    goto done;

  memcpy(out->nonce, enc.nonce, NONCE_SIZE);
  memcpy(out->tag, enc.tag, TAG_SIZE);
  ret = 0;

done:
  OPENSSL_cleanse(kek, sizeof(kek));
  if (ret != 0)
    OPENSSL_cleanse(dek, DEK_SIZE);
  return ret;
}

int keys_unlock(const char *pass, size_t pass_len, const struct KdfParams *p,
                const struct WrappedDek *in, unsigned char dek[DEK_SIZE]) {
  int ret = 1;
  unsigned char kek[DEK_SIZE];
  struct DecryptInput di = {0};
  struct DecryptOutput dout = {0};

  if (argon2id_hash_raw(p->t_cost, p->m_cost, p->parallelism, pass, pass_len,
                        p->salt, SALT_SIZE, kek, sizeof(kek)) != ARGON2_OK)
    goto done;

  memcpy(di.dek, kek, DEK_SIZE);
  memcpy(di.nonce, in->nonce, NONCE_SIZE);
  memcpy(di.tag, in->tag, TAG_SIZE);
  di.encdata = in->edek;
  di.encdata_size = DEK_SIZE;

  dout.data = dek;
  dout.data_capacity = DEK_SIZE;

  if (decrypt_data(&di, &dout) != 0)
    goto done;

  ret = 0;

done:
  OPENSSL_cleanse(kek, sizeof(kek));
  OPENSSL_cleanse(di.dek, sizeof(di.dek));
  if (ret != 0)
    OPENSSL_cleanse(dek, DEK_SIZE);
  return ret;
}
