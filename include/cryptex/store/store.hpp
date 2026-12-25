#pragma once

#include "cryptex/crypto/keys.h"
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
    const std::uint32_t t_cost = 3;
    const std::uint32_t m_cost = 64 * 1024;
    const std::uint32_t parallelism = 1;
    const char hello_world[] = "Hello World!\n"; // size 13
    const size_t hello_len = sizeof(hello_world) - 1;
    const size_t prefix_len = sizeof("chunks/") - 1;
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

    int ret = 1;
    int fd = -1, dbfd = -1, chunkfd = -1;
    bool made_header = false, made_index = false;
    bool made_dir = false, made_chunk = false;

    sqlite3 *db = NULL;
    char *err = NULL;
    unsigned char *raw_db = NULL;
    sqlite3_int64 db_size = 0;
    EncryptInput drr{}, chunkin{};
    EncryptOutput otr{}, chunkout{};
    iovec iov[3];

    KdfParams params = {t_cost, m_cost, parallelism, {0}};
    WrappedDek wrapped{};

    char filename[16 + sizeof("chunks/")] = "chunks/";

    nlohmann::json j;
    std::string payload;

    {
      std::string pass = readPassword();
      int rc = keys_create(pass.data(), pass.size(), &params, dek, &wrapped);
      OPENSSL_cleanse(pass.data(), pass.size());

      if (rc != 0) {
        spdlog::critical("Не удалось создать ключи");
        goto out;
      }
    }

    j["type"] = "argon2id";
    j["t_cost"] = t_cost;
    j["m_cost"] = m_cost;
    j["parallelism"] = parallelism;
    j["salt"] = toBase64(params.salt, SALT_SIZE);
    j["edek"] = toBase64(wrapped.edek, DEK_SIZE);
    j["nonce"] = toBase64(wrapped.nonce, NONCE_SIZE);
    j["tag"] = toBase64(wrapped.tag, TAG_SIZE);
    payload = j.dump();

    fd = openat(filepath_fd, ".cryptex", O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd == -1) {
      spdlog::critical("Error creating .cryptex file");
      goto out;
    }
    made_header = true;

    if (write_all(fd, payload.data(), payload.size()) == -1) {
      spdlog::critical("Write error");
      goto out;
    }

    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
      spdlog::critical("Cannot open database");
      goto out;
    }

    if (sqlite3_exec(db, init_sql, NULL, NULL, &err) != SQLITE_OK) {
      spdlog::error("SQL error: {}", err ? err : "unknown");
      goto out;
    }

    raw_db = sqlite3_serialize(db, "main", &db_size, 0);
    if (!raw_db) {
      spdlog::critical("Cannot serialize database");
      goto out;
    }

    drr.dek = dek;
    drr.data = raw_db;
    drr.data_size = db_size;

    otr.encdata = (unsigned char *)malloc(db_size);
    if (!otr.encdata) {
      spdlog::critical("Ошибка выделения памяти");
      goto out;
    }
    otr.encdata_capacity = db_size;

    if (encrypt_data(&drr, &otr) != 0) {
      spdlog::critical("Encrypt db error");
      goto out;
    }

    dbfd =
        openat(filepath_fd, "index.cryptex", O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (dbfd == -1) {
      spdlog::critical("Error creating index.cryptex file");
      goto out;
    }
    made_index = true;

    iov[0].iov_base = otr.tag;
    iov[0].iov_len = TAG_SIZE;
    iov[1].iov_base = otr.nonce;
    iov[1].iov_len = NONCE_SIZE;
    iov[2].iov_base = otr.encdata;
    iov[2].iov_len = otr.encdata_size;

    if (writev_all(dbfd, iov, 3) == -1) {
      spdlog::critical("Error writing index.cryptex file");
      goto out;
    }

    if (mkdirat(filepath_fd, "chunks", 0755) == -1) {
      spdlog::critical("Couldn't mkdir: {}",
                       std::system_category().message(errno));
      goto out;
    }
    made_dir = true;

    if (encrypt_filename(2, 0, dek, filename + prefix_len) != 0) {
      spdlog::critical("Couldn't encrypt filename");
      goto out;
    }

    chunkfd = openat(filepath_fd, filename, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (chunkfd == -1) {
      spdlog::critical("Couldn't open hello_world chunk file: {}",
                       std::system_category().message(errno));
      goto out;
    }
    made_chunk = true;

    chunkin.dek = dek;
    chunkin.data = (const unsigned char *)hello_world;
    chunkin.data_size = hello_len;

    chunkout.encdata = (unsigned char *)malloc(hello_len);
    if (!chunkout.encdata) {
      spdlog::critical("Ошибка выделения памяти");
      goto out;
    }
    chunkout.encdata_capacity = hello_len;

    if (encrypt_data(&chunkin, &chunkout) != 0) {
      spdlog::critical("Encrypt hello_world file error");
      goto out;
    }

    iov[0].iov_base = chunkout.tag;
    iov[0].iov_len = TAG_SIZE;
    iov[1].iov_base = chunkout.nonce;
    iov[1].iov_len = NONCE_SIZE;
    iov[2].iov_base = chunkout.encdata;
    iov[2].iov_len = chunkout.encdata_size;

    if (writev_all(chunkfd, iov, 3) == -1) {
      spdlog::critical("Error writing hello_world chunk file");
      goto out;
    }

    ret = 0;

  out:
    if (fd != -1)
      close(fd);
    if (dbfd != -1)
      close(dbfd);
    if (chunkfd != -1)
      close(chunkfd);

    if (ret != 0) {
      if (made_chunk)
        unlinkat(filepath_fd, filename, 0);
      if (made_dir)
        unlinkat(filepath_fd, "chunks", AT_REMOVEDIR);
      if (made_index)
        unlinkat(filepath_fd, "index.cryptex", 0);
      if (made_header)
        unlinkat(filepath_fd, ".cryptex", 0);
    }

    free(otr.encdata);
    free(chunkout.encdata);
    sqlite3_free(raw_db);
    sqlite3_free(err);
    sqlite3_close(db);
    OPENSSL_cleanse(dek, sizeof(dek));

    return ret;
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
      close(fdfd);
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
      close(fdfd);
    } catch (const nlohmann::json::parse_error &e) {
      spdlog::critical("Invalid JSON: {}", e.what());
      munmap(mapping, data_size);
      close(fdfd);
      return 1;
    }
    munmap(mapping, data_size);

    KdfParams params{};
    WrappedDek wrapped{};

    params.t_cost = json["t_cost"].get<std::uint32_t>();
    params.m_cost = json["m_cost"].get<std::uint32_t>();
    params.parallelism = json["parallelism"].get<std::uint32_t>();

    std::string esalt = json["salt"].get<std::string>();
    std::string eedek = json["edek"].get<std::string>();
    std::string enonce = json["nonce"].get<std::string>();
    std::string etag = json["tag"].get<std::string>();

    unsigned char *bsalt = NULL, *bedek = NULL, *bnonce = NULL, *btag = NULL;
    size_t salt_len = 0, edek_len = 0, nonce_len = 0, tag_len = 0;

    int ok = 1;

    if (base64_decode(esalt.c_str(), esalt.size(), &bsalt, &salt_len) != 0)
      ok = 0;
    if (base64_decode(eedek.c_str(), eedek.size(), &bedek, &edek_len) != 0)
      ok = 0;
    if (base64_decode(enonce.c_str(), enonce.size(), &bnonce, &nonce_len) != 0)
      ok = 0;
    if (base64_decode(etag.c_str(), etag.size(), &btag, &tag_len) != 0)
      ok = 0;

    if (salt_len != SALT_SIZE)
      ok = 0;
    if (edek_len != DEK_SIZE)
      ok = 0;
    if (nonce_len != NONCE_SIZE)
      ok = 0;
    if (tag_len != TAG_SIZE)
      ok = 0;

    if (ok) {
      memcpy(params.salt, bsalt, SALT_SIZE);
      memcpy(wrapped.edek, bedek, DEK_SIZE);
      memcpy(wrapped.nonce, bnonce, NONCE_SIZE);
      memcpy(wrapped.tag, btag, TAG_SIZE);
    }

    free(bsalt);
    free(bedek);
    free(bnonce);
    free(btag);

    if (!ok) {
      spdlog::critical("Повреждён .cryptex");
      return 1;
    }

    std::string pass = readPassword();
    int rc = keys_unlock(pass.data(), pass.size(), &params, &wrapped, dek);
    OPENSSL_cleanse(pass.data(), pass.size());

    if (rc != 0) {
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
      close(index_filefd);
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

    close(index_filefd);

    if (indexmmap == MAP_FAILED) {
      spdlog::critical("Map failed");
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
