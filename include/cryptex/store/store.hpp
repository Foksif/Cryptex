#pragma once

#include <argon2.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fmt/core.h>
#include <iostream>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <spdlog/spdlog.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <termios.h>
#include <unistd.h>

#include <cryptex/crypto/crypto.h>
#include <cryptex/utils.hpp>

#define CRYPTEX_NAME ".cryptex"

namespace cryptex {

class Store {
private:
  sqlite3 *db;
  unsigned char dek[32];
  int filepath_fd;

public:
  sqlite3 *getDB() const { return db; }

  const unsigned char *getDEK() const { return dek; }

  const int getFilepathFD() const { return filepath_fd; }

public:
  int initStore(int filepath_fd) {
    std::uint32_t t_cost = 3;
    std::uint32_t m_cost = 64 * 1024;
    std::uint32_t parallelism = 1;

    unsigned char dek[32];
    unsigned char kek[32];
    unsigned char salt[16];

    if (RAND_priv_bytes(dek, 32) != 1) {
      spdlog::critical("Не удалось сгенерировать DEK");
      return 1;
    }

    if (RAND_bytes(salt, 16) != 1) {
      spdlog::critical("Не удалось сгенерировать соль");
      return 1;
    }

    {
      std::string pass = readPassword();

      int rc =
          argon2id_hash_raw(t_cost, m_cost, parallelism, pass.data(),
                            pass.size(), salt, sizeof(salt), kek, sizeof(kek));
      if (rc != ARGON2_OK) {
        spdlog::critical("Не удалось сгенерировать KEK");
        return 1;
      }

      OPENSSL_cleanse(pass.data(), pass.size());
    }

    using CipherContext =
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

    CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);

    if (!ctx) {
      spdlog::critical("EVP_CIPHER_CTX_new failed");
      return 1;
    }

    unsigned char nonce[NONCE_SIZE];
    memset(nonce, 0, sizeof(nonce));

    if (EVP_EncryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, kek,
                           nonce) != 1) {
      spdlog::critical("EncryptInit failed");
      return 1;
    }

    unsigned char encrypted_dek[32];
    unsigned char tag[16];

    int len = 0;
    int ciphertext_len = 0;

    if (EVP_EncryptUpdate(ctx.get(), encrypted_dek, &len, dek, sizeof(dek)) !=
        1) {
      spdlog::critical("EncryptUpdate failed");
      return 1;
    }

    ciphertext_len += len;

    if (EVP_EncryptFinal_ex(ctx.get(), encrypted_dek + ciphertext_len, &len) !=
        1) {
      spdlog::critical("EncryptFinal failed");
      return 1;
    }

    ciphertext_len += len;

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
                            tag) != 1) {
      spdlog::critical("GET_TAG failed");
      return 1;
    }

    OPENSSL_cleanse(kek, sizeof(kek));

    nlohmann::json j;

    j["type"] = "argon2id";
    j["t_cost"] = t_cost;
    j["m_cost"] = m_cost;
    j["parallelism"] = parallelism;
    j["salt"] = toBase64(salt, sizeof(salt));
    j["edek"] = toBase64(encrypted_dek, sizeof(encrypted_dek));
    j["tag"] = toBase64(tag, sizeof(tag));

    std::string payload = j.dump();

    int fd = openat(filepath_fd, ".cryptex", O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd == -1) {
      spdlog::critical("Error creating .cryptex file");
      return 1;
    }

    if (write_all(fd, payload.data(), payload.size()) == -1) {
      spdlog::critical("Write error");
      return 1;
    }

    close(fd);

    sqlite3 *db = NULL;
    char *err = NULL;

    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
      if (db)
        sqlite3_close(db);
      return 1;
    }

    const char hello_world[14] = "Hello World!\n"; // size 13

    const char *init_sql =
        "PRAGMA temp_store = MEMORY;\n"
        "PRAGMA foreign_keys = ON;\n"
        "CREATE TABLE nodes (\n"
        "  id         INTEGER PRIMARY KEY,\n"
        "  parent_id  INTEGER REFERENCES nodes(id),\n"
        "  name       TEXT    NOT NULL,\n"
        "  symlinkto  TEXT    DEFAULT NULL,\n"
        "  chunks     BLOB    DEFAULT NULL,\n"
        "  is_dir     INTEGER NOT NULL CHECK (is_dir IN (0, 1, 2)),\n"
        "  size       INTEGER NOT NULL DEFAULT 0,\n"
        "  mtime      INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * "
        "1000 AS INTEGER)),\n"
        "  UNIQUE (parent_id, name)\n"
        ");\n"
        "INSERT INTO nodes (id, parent_id, name, is_dir, size, chunks) VALUES "
        "(1, NULL, '', 1, 0, NULL), (2, 1, 'hello_world', 0, 13, "
        "X'000000000D00');";

    /*
     * is_dir
     * 0 = file
     * 1 = dir
     * 2 = symlink
     */

    if (sqlite3_exec(db, init_sql, NULL, NULL, &err) != SQLITE_OK) {
      spdlog::error("SQL error: {}", err ? err : "unknown");
      sqlite3_free(err);
      sqlite3_close(db);
      return 1;
    }

    sqlite3_int64 db_size = 0;
    unsigned char *raw_db = sqlite3_serialize(db, "main", &db_size, 0);
    if (!raw_db) {
      sqlite3_close(db);
      return 1;
    }

    EncryptInput drr;
    drr.data = raw_db;
    drr.data_size = db_size;
    drr.dek = dek;

    EncryptOutput otr;

    otr.encdata = (unsigned char *)malloc(drr.data_size);
    if (otr.encdata == 0) {
      spdlog::critical("Ошибка выделения памяти");
      return 1;
    }

    otr.encdata_capacity = drr.data_size;

    if (encrypt_data(&drr, &otr) == 1) {
      spdlog::critical("Encrypt db error");
      return 1;
    }

    int dbfd =
        openat(filepath_fd, "index.cryptex", O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (dbfd == -1) {
      spdlog::critical("Error creating index.cryptex file");
      return 1;
    }

    iovec iov[3];
    iov[0].iov_base = otr.tag;
    iov[0].iov_len = TAG_SIZE;
    iov[1].iov_base = otr.nonce;
    iov[1].iov_len = NONCE_SIZE;
    iov[2].iov_base = otr.encdata;
    iov[2].iov_len = otr.encdata_size;

    if (writev_all(dbfd, iov, sizeof(iov) / sizeof(iovec)) == -1) {
      spdlog::critical("Error writing index.cryptex file");
      return 1;
    }

    close(dbfd);
    free(otr.encdata);

    sqlite3_free(raw_db);
    sqlite3_close(db);

    if (mkdirat(filepath_fd, "chunks", 0755) == -1) {
      spdlog::critical("Couldn't mkdir: {}",
                       std::system_category().message(errno));
      return 1;
    }

    const char chunks[] = "chunks/";
    char filename[16 + sizeof(chunks)];
    memcpy(filename, chunks, sizeof(chunks) - 1);
    filename[sizeof(chunks) - 1 + 16] = '\0';
    if (encrypt_filename(2, 0, dek, filename + sizeof(chunks) - 1) != 0) {
      spdlog::critical("Couldn't encrypt filename");
      return 1;
    }

    spdlog::info("Encoded hello world chunk filename: {}", filename);

    int chunkfd =
        openat(filepath_fd, filename, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (chunkfd == -1) {
      spdlog::critical("Couldn't open hello_world chunk file: {}",
                       std::system_category().message(errno));
      return 1;
    }

    EncryptInput chunkin;
    chunkin.data = (unsigned char *)hello_world;
    chunkin.data_size = sizeof(hello_world) - 1;
    chunkin.dek = dek;

    EncryptOutput chunkout;
    chunkout.encdata = (unsigned char *)malloc(sizeof(hello_world) - 1);
    chunkout.encdata_capacity = sizeof(hello_world) - 1;

    if (encrypt_data(&chunkin, &chunkout) == 1) {
      spdlog::critical("Encrypt hello_world file error");
      return 1;
    }

    iov[0].iov_base = chunkout.tag;
    iov[0].iov_len = TAG_SIZE;
    iov[1].iov_base = chunkout.nonce;
    iov[1].iov_len = NONCE_SIZE;
    iov[2].iov_base = chunkout.encdata;
    iov[2].iov_len = chunkout.encdata_size;

    if (writev_all(chunkfd, iov, sizeof(iov) / sizeof(iovec)) == -1) {
      spdlog::critical("Error writing hello_world chunk file");
      return 1;
    }

    close(chunkfd);
    OPENSSL_cleanse(dek, sizeof(dek));

    return 0;
  }

  int mount(int dirfd, const char *mountpath) {
    this->filepath_fd = dirfd;
    int fdfd = openat(dirfd, CRYPTEX_NAME, O_RDONLY);
    if (fdfd == -1) {
      spdlog::critical("Error opening cryptex");
      return 1;
    }

    struct stat sizebuf;

    if (fstat(fdfd, &sizebuf) == -1) {
      spdlog::critical("stat error");
      return 1;
    };

    if (sizebuf.st_size <= 0) {
      spdlog::critical("Cryptex is empty");
      close(fdfd);
      return 1;
    }

    void *mapping = mmap(NULL, sizebuf.st_size, PROT_READ,
                         MAP_SHARED | MAP_POPULATE, fdfd, 0);

    if (mapping == MAP_FAILED) {
      spdlog::critical("Map failed");
      close(fdfd);
      return 1;
    }

    unsigned char *data = (unsigned char *)mapping;
    size_t data_size = sizebuf.st_size;

    nlohmann::json json;

    try {
      json = nlohmann::json::parse(data, data + data_size);
    } catch (const nlohmann::json::parse_error &e) {
      spdlog::critical("Invalid JSON: {}", e.what());
      munmap(mapping, data_size);
      close(fdfd);
      return 1;
    }
    munmap(mapping, data_size);

    std::string esalt = json["salt"].get<std::string>();

    unsigned char *bsalt = NULL;
    size_t bsalt_size = 0;

    if (base64_decode(esalt.c_str(), esalt.size(), &bsalt, &bsalt_size) != 0) {
      return 1;
    }

    std::string pass = readPassword();

    unsigned char kek[32];
    std::uint32_t t_cost = json["t_cost"].get<std::uint32_t>();
    std::uint32_t m_cost = json["m_cost"].get<std::uint32_t>();
    std::uint32_t parallelism = json["parallelism"].get<std::uint32_t>();
    unsigned char salt[16];

    if (bsalt_size != sizeof(salt)) {
      free(bsalt);
      return 1;
    }

    memcpy(salt, bsalt, sizeof(salt));
    free(bsalt);
    bsalt = NULL;

    int rc =
        argon2id_hash_raw(t_cost, m_cost, parallelism, pass.data(), pass.size(),
                          salt, sizeof(salt), kek, sizeof(kek));

    if (rc != ARGON2_OK) {
      spdlog::critical("Не удалось сгенерировать KEK");
      return 1;
    }

    std::string etag = json["tag"].get<std::string>();
    unsigned char *btag = NULL;
    size_t btag_size = 0;

    if (base64_decode(etag.c_str(), etag.size(), &btag, &btag_size) != 0) {
      return 1;
    }

    OPENSSL_cleanse(pass.data(), pass.size());

    unsigned char nonce[NONCE_SIZE];
    memset(nonce, 0, sizeof(nonce));

    DecryptInput di;
    memcpy(di.dek, kek, sizeof(di.dek));
    memcpy(di.nonce, nonce, sizeof(di.nonce));
    memcpy(di.tag, btag, sizeof(di.tag));
    free(btag);

    std::string bedek = json["edek"].get<std::string>();
    unsigned char *bdek = NULL;
    size_t bdek_size = 0;

    if (base64_decode(bedek.c_str(), bedek.size(), &bdek, &bdek_size) != 0) {
      return 1;
    }

    di.encdata = bdek;
    di.encdata_size = bdek_size;

    DecryptOutput doo;
    unsigned char *dek = (unsigned char *)malloc(bdek_size);
    doo.data = dek;

    if (decrypt_data(&di, &doo) == 1) {
      spdlog::critical("Decrypt dek error");
      return 1;
    }

    int index_filefd = openat(dirfd, "index.cryptex", O_RDONLY);
    if (index_filefd == -1) {
      spdlog::critical("Cannot open index.cryptex");
      return 1;
    }

    struct stat indexstat;

    if (fstat(index_filefd, &indexstat) == -1) {
      spdlog::critical("stat error");
      return 1;
    };

    if (indexstat.st_size <= 0) {
      spdlog::critical("Cryptex is empty");
      close(index_filefd);
      return 1;
    }

    void *indexmmap = mmap(NULL, indexstat.st_size, PROT_READ,
                           MAP_SHARED | MAP_POPULATE, index_filefd, 0);

    if (indexmmap == MAP_FAILED) {
      spdlog::critical("Map failed");
      close(fdfd);
      return 1;
    }

    DecryptInput input;
    memcpy(input.tag, indexmmap, sizeof(input.tag));
    memcpy(input.nonce, (unsigned char *)indexmmap + sizeof(input.tag),
           sizeof(input.nonce));
    memcpy(input.dek, dek, sizeof(input.dek));

    input.encdata =
        (unsigned char *)indexmmap + sizeof(input.tag) + sizeof(input.nonce);
    input.encdata_size =
        indexstat.st_size - sizeof(input.tag) - sizeof(input.nonce);

    DecryptOutput output;
    output.data = (unsigned char *)sqlite3_malloc64(input.encdata_size);
    output.data_capacity = input.encdata_size;

    if (decrypt_data(&input, &output) == 1) {
      spdlog::critical("Decrypt index error");
      return 1;
    }

    munmap(indexmmap, indexstat.st_size);

    sqlite3 *db = NULL;
    rc = sqlite3_open(":memory:", &db);
    if (rc != SQLITE_OK) {
      return rc;
    }

    unsigned int flags =
        SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE;
    rc = sqlite3_deserialize(db, "main", output.data,
                             (sqlite3_int64)output.data_size,
                             (sqlite3_int64)output.data_size, flags);
    if (rc != SQLITE_OK) {
      sqlite3_close(db);
      return 1;
    }

    this->db = db;
    memcpy(this->dek, dek, sizeof(this->dek));
    return 0;
  }

  int save_db_image() {
    sqlite3_int64 db_size = 0;
    unsigned char *raw_db = sqlite3_serialize(db, "main", &db_size, 0);
    if (!raw_db) {
      sqlite3_close(db);
      return 1;
    }

    EncryptInput drr;
    drr.data = raw_db;
    drr.data_size = db_size;
    drr.dek = dek;

    EncryptOutput otr;

    otr.encdata = (unsigned char *)malloc(drr.data_size);
    if (otr.encdata == 0) {
      spdlog::critical("Ошибка выделения памяти");
      return 1;
    }

    otr.encdata_capacity = drr.data_size;

    if (encrypt_data(&drr, &otr) == 1) {
      spdlog::critical("Encrypt db error");
      return 1;
    }

    int temp_index_fd = openat(filepath_fd, "index.cryptex.temp",
                               O_WRONLY | O_CREAT | O_TRUNC, 0644);

    if (temp_index_fd == -1) {
      spdlog::critical("Error creating index.cryptex file");
      return 1;
    }

    iovec iov[3];
    iov[0].iov_base = otr.tag;
    iov[0].iov_len = TAG_SIZE;
    iov[1].iov_base = otr.nonce;
    iov[1].iov_len = NONCE_SIZE;
    iov[2].iov_base = otr.encdata;
    iov[2].iov_len = otr.encdata_size;

    if (writev_all(temp_index_fd, iov, sizeof(iov) / sizeof(iovec)) == -1) {
      spdlog::critical("Error writing index.cryptex file");
      return 1;
    }

    close(temp_index_fd);
    free(otr.encdata);

    sqlite3_free(raw_db);
    sqlite3_close(db);

    if (renameat(filepath_fd, "index.cryptex.temp", filepath_fd,
                 "index.cryptex") == -1) {
      spdlog::critical("Error renaming index");
      return 1;
    };

    return 0;
  }

private:
  std::string readPassword() {
    std::cout << "Введите пароль: " << std::flush;

    termios oldt{};
    tcgetattr(STDIN_FILENO, &oldt);

    termios newt = oldt;
    newt.c_lflag &= ~ECHO;
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);

    std::string pass;
    std::getline(std::cin, pass);

    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    std::cout << "\n";

    return pass;
  }

  std::string toBase64(const unsigned char *data, size_t len) {
    size_t out_len = 4 * ((len + 2) / 3);
    std::string out(out_len, '\0');

    int written = EVP_EncodeBlock(reinterpret_cast<unsigned char *>(out.data()),
                                  data, static_cast<int>(len));

    if (written < 0) {
      return {};
    }
    out.resize(static_cast<size_t>(written));
    return out;
  }

  int base64_decode(const char *input, size_t input_size,
                    unsigned char **output, size_t *output_size) {
    if (input == NULL || output == NULL || output_size == NULL)
      return 1;

    *output = NULL;
    *output_size = 0;

    if (input_size == 0 || input_size > INT_MAX)
      return 1;

    size_t capacity = (input_size / 4) * 3;

    unsigned char *buffer = (unsigned char *)malloc(capacity);
    if (buffer == NULL)
      return 1;

    int decoded_size =
        EVP_DecodeBlock(buffer, (const unsigned char *)input, (int)input_size);

    if (decoded_size < 0) {
      free(buffer);
      return 1;
    }

    if (input_size > 0 && input[input_size - 1] == '=')
      decoded_size--;

    if (input_size > 1 && input[input_size - 2] == '=')
      decoded_size--;

    *output = buffer;
    *output_size = (size_t)decoded_size;

    return 0;
  }
};
} // namespace cryptex
