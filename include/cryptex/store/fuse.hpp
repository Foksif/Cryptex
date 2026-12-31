#include "cryptex/crypto/crypto.h"
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <endian.h>
#include <spdlog/spdlog.h>
#include <sqlite3.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#define FUSE_USE_VERSION 31

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <fuse.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cryptex/store/store.hpp"

#define BLOCK_SIZE 1024

namespace cryptex {

inline struct fuse *fuse;

inline static char temp_buf[BLOCK_SIZE];

class Fuse {
private:
  Store store;

public:
  const char *mountpoint;
  uint16_t uid;

  Fuse(Store store, const char *mountpoint)
      : store(store), mountpoint(mountpoint) {}

  static void *hello_init(struct fuse_conn_info *conn,
                          struct fuse_config *cfg) {
    cfg->kernel_cache = 1;
    cfg->attr_timeout = 1e9;
    cfg->entry_timeout = 1e9;
    cfg->negative_timeout = 1e9;

    return fuse_get_context()->private_data;
  }

  static int hello_getattr(const char *path, struct stat *stbuf,
                           struct fuse_file_info *fi) {
    (void)fi;
    int res = 0;
    *stbuf = {};

    spdlog::info("EVENT: getattr {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      if (ret == EIO)
        spdlog::error("Error while resolving path");
      else
        spdlog::error("Resolving path: {}",
                      std::system_category().message(ret));
      return -ret;
    }

    const char *sql = "SELECT size, mtime, length(chunks) FROM nodes "
                      "WHERE id = ?1;";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      spdlog::error("Error while preparing sql statement");
      return -EIO;
    }

    sqlite3_bind_int64(stmt, 1, node_id);

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      sqlite3_int64 size = sqlite3_column_int64(stmt, 0);
      int64_t mtime_ms = sqlite3_column_int64(stmt, 1);
      struct timespec mtim{};
      mtim.tv_sec = static_cast<time_t>(mtime_ms / 1000LL);
      mtim.tv_nsec = static_cast<long>((mtime_ms % 1000LL) * 1000000LL);
      sqlite3_int64 chunks_length = sqlite3_column_int64(stmt, 2);

      stbuf->st_uid = self->uid;
      stbuf->st_size = size;
      stbuf->st_mtim = mtim;
      stbuf->st_ctim = mtim;
      stbuf->st_atim = mtim;
      stbuf->st_ino = node_id;
      stbuf->st_blksize = BLOCK_SIZE;
      stbuf->st_blocks = chunks_length / 6 * (BLOCK_SIZE / 512);

      if (is_dir == 0) {
        stbuf->st_mode = S_IFREG | 0600;
        stbuf->st_nlink = 1;
      } else if (is_dir == 1) {
        stbuf->st_mode = S_IFDIR | 0700;
        stbuf->st_nlink = 2;
      } else if (is_dir == 2) {
        stbuf->st_mode = S_IFLNK | 0777;
        stbuf->st_nlink = 1;
      }

    } else if (rc == SQLITE_DONE) {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file stat");
      return -EIO;
    } else {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file stat");
      return -EIO;
    }

    sqlite3_finalize(stmt);

    return 0;
  }

  static int hello_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                           off_t offset, struct fuse_file_info *fi,
                           enum fuse_readdir_flags flags) {
    (void)offset;
    (void)fi;
    (void)flags;
    spdlog::info("EVENT: readdir {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    if (!is_dir) {
      return -ENOTDIR;
    }

    const char *sql = "SELECT name FROM nodes "
                      "WHERE parent_id = ?1;";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      return -EIO;
    }

    sqlite3_bind_int64(stmt, 1, node_id);

    filler(buf, ".", NULL, 0, FUSE_FILL_DIR_DEFAULTS);
    filler(buf, "..", NULL, 0, FUSE_FILL_DIR_DEFAULTS);

    while (1) {
      int rc = sqlite3_step(stmt);

      if (rc == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(stmt, 0);

        if (filler(buf, (const char *)name, NULL, 0, FUSE_FILL_DIR_DEFAULTS) !=
            0) {
          sqlite3_finalize(stmt);
          break;
        }

      } else if (rc == SQLITE_DONE) {
        sqlite3_finalize(stmt);
        break;
      } else {
        sqlite3_finalize(stmt);
        return -EIO;
      }
    }

    return 0;
  }

  static int hello_open(const char *path, struct fuse_file_info *fi) {
    spdlog::info("EVENT: open {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    if (fi->flags & O_TRUNC) {
      int rc = cryptex_truncate(path, 0, fi);
      if (rc != 0) {
        return rc;
      }
    }

    return 0;
  }

  static int cryptex_write(const char *path, const char *buf, size_t size,
                           off_t offset, struct fuse_file_info *fi) {
    (void)fi;
    spdlog::info("EVENT: write {}, size: {}, by: {}", path, size, offset);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    uint32_t seq = (off_t)offset / BLOCK_SIZE;
    uint16_t size_write = static_cast<uint16_t>(std::min<size_t>(
        BLOCK_SIZE - static_cast<size_t>(offset % BLOCK_SIZE), size));
    uint32_t block_offset = static_cast<uint64_t>(offset) % BLOCK_SIZE;
    uint64_t new_size = offset + size;

    uint32_t needed_size = block_offset + size_write;

    uint32_t chunk_seq;
    uint16_t chunk_size;

    bool exists = false;

    const char *sql = "SELECT size,chunks FROM nodes "
                      "WHERE id = ?1;";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      spdlog::error("Error while preparing sql statement");
      return -EIO;
    }

    sqlite3_bind_int64(stmt, 1, node_id);

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      sqlite3_int64 size = sqlite3_column_int64(stmt, 0);
      const unsigned char *blob = (unsigned char *)sqlite3_column_blob(stmt, 1);
      int blob_size = sqlite3_column_bytes(stmt, 1);

      int newblob_size = blob_size + sizeof(uint32_t) + sizeof(uint16_t);
      unsigned char *newblob = (unsigned char *)malloc(newblob_size);
      bool found = false;

      new_size = std::max((uint64_t)size, new_size);

      for (int i = 0; i + 6 <= blob_size; i += 6) {
        memcpy(&chunk_seq, blob + i, sizeof(chunk_seq));
        memcpy(&chunk_size, blob + i + sizeof(chunk_seq), sizeof(chunk_size));

        chunk_seq = le32toh(chunk_seq);
        chunk_size = le16toh(chunk_size);

        if (chunk_seq == seq) {
          memcpy(newblob, blob, blob_size);
          newblob_size = blob_size;

          needed_size = std::max<uint16_t>(
              chunk_size, static_cast<uint16_t>(
                              std::min<uint32_t>(needed_size, BLOCK_SIZE)));
          uint16_t chunk_size = htole16(needed_size);
          memcpy(newblob + i + sizeof(chunk_seq), &chunk_size,
                 sizeof(chunk_size));
          found = true;
          spdlog::info("chunk exists");
          exists = true;
          break;
        }
        if (chunk_seq > seq) {
          spdlog::info("insert in middle");
          memcpy(newblob, blob, i);
          memcpy(newblob + i + 6, blob + i, blob_size - i);

          uint32_t chunk_sequence = htole32(seq);
          uint16_t chunk_size = htole16(needed_size);
          memcpy(newblob + i, &chunk_sequence, sizeof(chunk_sequence));
          memcpy(newblob + i + sizeof(chunk_sequence), &chunk_size,
                 sizeof(chunk_size));
          found = true;
          break;
        }
      }
      if (!found) {
        memcpy(newblob, blob, blob_size);
        spdlog::info("insert in end");

        uint32_t chunk_sequence = htole32(seq);
        uint16_t chunk_size = htole16(needed_size);
        memcpy(newblob + blob_size, &chunk_sequence, sizeof(chunk_sequence));
        memcpy(newblob + blob_size + sizeof(chunk_sequence), &chunk_size,
               sizeof(chunk_size));
      }
      sqlite3_finalize(stmt);

      sqlite3_prepare_v2(
          self->store.getDB(),
          "UPDATE nodes SET size = ?1, chunks = ?2 WHERE id = ?3", -1, &stmt,
          NULL);

      sqlite3_bind_int64(stmt, 1, new_size);
      sqlite3_bind_blob(stmt, 2, newblob, newblob_size, SQLITE_TRANSIENT);
      sqlite3_bind_int64(stmt, 3, node_id);

      int rc = sqlite3_step(stmt);

      if (rc != SQLITE_DONE) {
        spdlog::error("Error while changing db file stats");
        return -EIO;
      }

      sqlite3_finalize(stmt);
      free(newblob);
    } else if (rc == SQLITE_DONE) {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file");
      return -EIO;
    } else {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file");
      return -EIO;
    }

    memset(temp_buf, 0, needed_size - size_write);

    const char chunks[] = "chunks/";
    char filename[16 + sizeof(chunks)];
    memcpy(filename, chunks, sizeof(chunks) - 1);
    filename[sizeof(chunks) - 1 + 16] = '\0';

    if (encrypt_filename(node_id, seq, self->store.getDEK(),
                         filename + sizeof(chunks) - 1) != 0) {
      spdlog::error("Cannot encrypt filename");
      return -EIO;
    }
    spdlog::info("chunk_name inputs: node_id={} seq={}", node_id, seq);
    spdlog::info("Encrypted chunkpath: {}", filename);

    int chunk_fd =
        openat(self->store.getFilepathFD(), filename,
               O_RDWR | (exists ? 0 : O_CREAT | O_EXCL | O_TRUNC), 0644);
    if (chunk_fd == -1) {
      spdlog::critical("Couldn't open chunk file: {}",
                       std::system_category().message(errno));
      return -EIO;
    }

    struct stat chunkstat;
    if (fstat(chunk_fd, &chunkstat) == -1) {
      spdlog::critical("Couldn't stat  chunk file: {}",
                       std::system_category().message(errno));
      return -EIO;
    }

    size_t mmap_size = needed_size + TAG_SIZE + NONCE_SIZE;
    ftruncate(chunk_fd, mmap_size);
    void *mapping = mmap(NULL, mmap_size, PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_POPULATE, chunk_fd, 0);
    if (mapping == (void *)-1) {

      spdlog::critical("mmap failed", std::system_category().message(errno));
      return -EIO;
    }
    close(chunk_fd);

    if (exists) {
      DecryptInput input;
      memcpy(input.tag, mapping, sizeof(input.tag));
      memcpy(input.nonce, (char *)mapping + sizeof(input.tag),
             sizeof(input.nonce));
      memcpy(input.dek, self->store.getDEK(), sizeof(input.dek));
      input.encdata =
          (unsigned char *)mapping + sizeof(input.tag) + sizeof(input.nonce);
      input.encdata_size =
          chunkstat.st_size - sizeof(input.tag) - sizeof(input.nonce);

      DecryptOutput output;
      if (input.encdata_size > size)
        output.data = (unsigned char *)temp_buf;
      else
        output.data = (unsigned char *)buf;

      output.data_capacity = input.encdata_size;

      if (decrypt_data(&input, &output) == 1) {
        spdlog::critical("Decrypt data error");
        return -EIO;
      }
    }

    memcpy(temp_buf + block_offset, buf, size_write);

    EncryptInput in;
    in.data = (unsigned char *)temp_buf;
    in.data_size = needed_size;
    in.dek = self->store.getDEK();

    EncryptOutput out;
    out.encdata = (unsigned char *)mapping + TAG_SIZE + NONCE_SIZE;
    out.encdata_capacity = needed_size;

    if (encrypt_data(&in, &out) == 1) {
      spdlog::critical("Encrypt data error");
      return -EIO;
    }

    memcpy(mapping, out.tag, sizeof(out.tag));
    memcpy((unsigned char *)mapping + sizeof(out.tag), out.nonce,
           sizeof(out.nonce));

    munmap(mapping, mmap_size);
    return size_write;
  }

  static int hello_read(const char *path, char *buf, size_t size, off_t offset,
                        struct fuse_file_info *fi) {
    (void)fi;
    spdlog::info("EVENT: read {}, size: {}, by: {}", path, size, offset);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    uint32_t seq = (off_t)offset / BLOCK_SIZE;
    uint16_t size_read = (uint16_t)std::min(
        (uint64_t)(BLOCK_SIZE - (offset % BLOCK_SIZE)), (uint64_t)size);
    uint16_t size_to_read = 0;

    spdlog::info("size_read: {}", size_read);

    const char *sql = "SELECT size, chunks FROM nodes "
                      "WHERE id = ?1;";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      spdlog::error("Error while preparing sql statement");
      return -EIO;
    }

    sqlite3_bind_int64(stmt, 1, node_id);

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      sqlite3_int64 file_size = sqlite3_column_int64(stmt, 0);
      const unsigned char *blob = (unsigned char *)sqlite3_column_blob(stmt, 1);
      int blob_size = sqlite3_column_bytes(stmt, 1);

      size_read = std::min(size_read, (uint16_t)((uint64_t)file_size - offset));
      spdlog::info("size read: {}, file_size: {}, offset: {}", size_read,
                   file_size, offset);

      uint32_t chunk_seq;
      uint16_t chunk_size;
      for (int i = 0; i + 6 <= blob_size; i += 6) {
        memcpy(&chunk_seq, blob + i, sizeof(chunk_seq));
        memcpy(&chunk_size, blob + i + sizeof(chunk_seq), sizeof(chunk_size));

        chunk_seq = le32toh(chunk_seq);
        chunk_size = le16toh(chunk_size);

        if (chunk_seq > seq)
          break;

        if (chunk_seq == seq) {
          size_to_read = chunk_size;
          break;
        }
      }

      sqlite3_finalize(stmt);
    } else if (rc == SQLITE_DONE) {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file");
      return -EIO;
    } else {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file");
      return -EIO;
    }

    if (size_to_read > 0) {
      const char chunks[] = "chunks/";
      char filename[16 + sizeof(chunks)];
      memcpy(filename, chunks, sizeof(chunks) - 1);
      filename[sizeof(chunks) - 1 + 16] = '\0';

      if (encrypt_filename(node_id, seq, self->store.getDEK(),
                           filename + sizeof(chunks) - 1) != 0) {
        spdlog::error("Cannot encrypt filename");
        return -EIO;
      }

      spdlog::info("chunk_name inputs: node_id={} seq={}", node_id, seq);

      spdlog::info("Encrypted chunkpath: {}", filename);

      int chunk_fd = openat(self->store.getFilepathFD(), filename, O_RDONLY);
      if (chunk_fd == -1) {
        spdlog::critical("Couldn't open chunk file: {}",
                         std::system_category().message(errno));
        return -EIO;
      }

      struct stat chunkstat;
      if (fstat(chunk_fd, &chunkstat) == -1) {
        spdlog::critical("Couldn't stat  chunk file: {}",
                         std::system_category().message(errno));
        return -EIO;
      }

      void *mapping = mmap(NULL, chunkstat.st_size, PROT_READ,
                           MAP_SHARED | MAP_POPULATE, chunk_fd, 0);
      close(chunk_fd);

      DecryptInput input;
      memcpy(input.tag, mapping, sizeof(input.tag));
      memcpy(input.nonce, (char *)mapping + sizeof(input.tag),
             sizeof(input.nonce));
      memcpy(input.dek, self->store.getDEK(), sizeof(input.dek));
      input.encdata =
          (unsigned char *)mapping + sizeof(input.tag) + sizeof(input.nonce);
      input.encdata_size =
          chunkstat.st_size - sizeof(input.tag) - sizeof(input.nonce);

      DecryptOutput output;
      if (input.encdata_size > size)
        output.data = (unsigned char *)temp_buf;
      else
        output.data = (unsigned char *)buf;

      output.data_capacity = input.encdata_size;

      if (decrypt_data(&input, &output) == 1) {
        spdlog::critical("Decrypt index error");
        return -EIO;
      }

      munmap(mapping, chunkstat.st_size);
    }

    spdlog::info("Reading, from disk: {}, from zeros: {}", size_to_read,
                 size_read - size_to_read);
    memset(buf + size_to_read, 0, size_read - size_to_read);

    return size_read;
  }

  static int cryptex_mkdir(const char *path, mode_t mode) {
    spdlog::info("EVENT: mkdir {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    char *copy_path = strdup(path);
    int pointer = 0;
    int path_len = strlen(copy_path);
    for (int i = path_len; i > 0; i--) {
      if (copy_path[i] == '/') {
        pointer = i;
        break;
      }
    }

    copy_path[pointer++] = '\0';

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), copy_path, &node_id,
                           &is_dir)) != 0) {
      free(copy_path);
      return -ret;
    }

    if (!is_dir) {
      free(copy_path);
      return -ENOTDIR;
    }

    const char *sql =
        "INSERT INTO nodes (parent_id, name, is_dir, size) VALUES "
        "(?1, ?2, 1, 0);";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      free(copy_path);
      return -EIO;
    }

    sqlite3_bind_int64(stmt, 1, node_id);
    sqlite3_bind_text(stmt, 2, copy_path + pointer, -1, SQLITE_TRANSIENT);
    free(copy_path);

    int rc = sqlite3_step(stmt);

    if (rc != SQLITE_DONE) {
      sqlite3_finalize(stmt);
      return -EIO;
    }

    sqlite3_finalize(stmt);
    return 0;
  }

  static int cryptex_statfs(const char *path, struct statvfs *stbuf) {
    spdlog::info("EVENT: statfs {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);
    *stbuf = {};

    struct statvfs fsstbuf;
    int res = fstatvfs(self->store.getFilepathFD(), &fsstbuf);
    if (res < 0) {
      spdlog::error("fstatfs: {}", std::system_category().message(errno));
      return -errno;
    }

    const char *sql =
        "SELECT COUNT(*) AS row_count, COALESCE(SUM(LENGTH(chunks)), 0) AS "
        "total_chunks_bytes FROM nodes;";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      spdlog::error("Error while preparing sql statement");
      return -EIO;
    }

    sqlite3_int64 used_inodes;
    sqlite3_int64 used_blocks;

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      used_inodes = sqlite3_column_int64(stmt, 0);
      used_blocks = sqlite3_column_int64(stmt, 1) / 6;
    } else if (rc == SQLITE_DONE) {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file");
      return -EIO;
    } else {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file");
      return -EIO;
    }

    stbuf->f_bsize = BLOCK_SIZE;
    stbuf->f_frsize = BLOCK_SIZE;

    stbuf->f_bfree = (fsstbuf.f_bfree * fsstbuf.f_frsize / stbuf->f_frsize);
    stbuf->f_bavail = stbuf->f_bfree;
    stbuf->f_blocks = stbuf->f_bfree + used_blocks;

    stbuf->f_files = INT64_MAX;
    stbuf->f_ffree = stbuf->f_files - used_inodes;
    stbuf->f_favail = stbuf->f_ffree;

    stbuf->f_namemax = 4096;
    sqlite3_finalize(stmt);
    return 0;
  }

  static int cryptex_symlink(const char *target, const char *linkpath) {
    spdlog::info("EVENT: symlink {} -> {}", linkpath, target);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    const char *last_slash = linkpath;
    for (const char *i = linkpath; *i != '\0'; i++) {
      if (*i == '/') {
        last_slash = i;
      }
    }

    char *path = (char *)malloc(last_slash - linkpath + 1);
    memcpy(path, linkpath, last_slash - linkpath + 1);
    path[last_slash - linkpath] = '\0';

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      spdlog::error("Resolving path: {}, for: {}",
                    std::system_category().message(ret), path);
      free(path);
      return -ret;
    }
    free(path);

    if (is_dir != 1) {
      return -ENOTDIR;
    }

    const char *sql =
        "INSERT INTO nodes (parent_id, name, symlinkto, is_dir) VALUES "
        "(?1, ?2, ?3, 2);";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      return -EIO;
    }

    sqlite3_bind_int64(stmt, 1, node_id);
    sqlite3_bind_text(stmt, 2, last_slash + 1, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, target, -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);

    if (rc != SQLITE_DONE) {
      sqlite3_finalize(stmt);
      return -EIO;
    }

    sqlite3_finalize(stmt);

    return 0;
  }

  static int cryptex_readlink(const char *path, char *buf, size_t size) {
    spdlog::info("EVENT: readlink {}", path);
    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    if (is_dir != 2) {
      return -EINVAL;
    }

    const char *sql = "SELECT symlinkto FROM nodes "
                      "WHERE id = ?1;";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      spdlog::error("Error while preparing sql statement");
      return -EIO;
    }

    sqlite3_bind_int64(stmt, 1, node_id);

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      const char *symlinkto = (char *)sqlite3_column_text(stmt, 0);
      size_t len = strlen(symlinkto);
      if (len >= size) {
        return -ENAMETOOLONG;
      }

      memcpy(buf, symlinkto, len + 1);
      sqlite3_finalize(stmt);
      return 0;
    } else if (rc == SQLITE_DONE) {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file");
      return -EIO;
    } else {
      sqlite3_finalize(stmt);
      spdlog::error("Error while reading file");
      return -EIO;
    }
  }

  static int cryptex_access(const char *path, int mask) {
    spdlog::info("EVENT: access {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    return 0;
  }

  static int cryptex_create(const char *path, mode_t mode,
                            struct fuse_file_info *fi) {
    (void)fi;
    spdlog::info("EVENT: create {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    char *copy_path = strdup(path);
    int pointer = 0;
    int path_len = strlen(copy_path);
    for (int i = path_len; i > 0; i--) {
      if (copy_path[i] == '/') {
        pointer = i;
        break;
      }
    }

    copy_path[pointer++] = '\0';

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), copy_path, &node_id,
                           &is_dir)) != 0) {
      free(copy_path);
      return -ret;
    }

    if (!is_dir) {
      free(copy_path);
      return -ENOTDIR;
    }

    const char *sql =
        "INSERT INTO nodes (parent_id, name, is_dir, size) VALUES "
        "(?1, ?2, 0, 0);";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      free(copy_path);
      return -EIO;
    }

    sqlite3_bind_int64(stmt, 1, node_id);
    sqlite3_bind_text(stmt, 2, copy_path + pointer, -1, SQLITE_TRANSIENT);
    free(copy_path);

    int rc = sqlite3_step(stmt);

    if (rc != SQLITE_DONE) {
      sqlite3_finalize(stmt);
      return -EIO;
    }

    sqlite3_finalize(stmt);

    if (self->store.save_db_image() != 0) {
      spdlog::error("Проблемы при сохранении бд");
      return -EIO;
    };

    return 0;
  }

  static int cryptex_utimens(const char *path, const struct timespec tv[2],
                             struct fuse_file_info *fi) {
    spdlog::info("EVENT: utimens {}", path);
    (void)fi;

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    if (tv && tv[1].tv_nsec == UTIME_OMIT) {
      return 0;
    }

    int64_t mtime_ms = 0;
    if (!tv || tv[1].tv_nsec == UTIME_NOW) {
      struct timespec now{};
      if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        return -errno;
      }
      mtime_ms = static_cast<int64_t>(now.tv_sec) * 1000LL +
                 static_cast<int64_t>(now.tv_nsec) / 1000000LL;
    } else {
      mtime_ms = static_cast<int64_t>(tv[1].tv_sec) * 1000LL +
                 static_cast<int64_t>(tv[1].tv_nsec) / 1000000LL;
    }

    sqlite3 *db = self->store.getDB();
    sqlite3_stmt *stmt = nullptr;
    const char *sql = "UPDATE nodes SET mtime = ?1 WHERE id = ?2;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
      spdlog::error("utimens prepare failed: {}", sqlite3_errmsg(db));
      return -EIO;
    }

    sqlite3_bind_int64(stmt, 1, mtime_ms);
    sqlite3_bind_int64(stmt, 2, node_id);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
      spdlog::error("utimens step failed: {}", sqlite3_errmsg(db));
      return -EIO;
    }

    return 0;
  }

  static int cryptex_rmdir(const char *path) {
    spdlog::info("EVENT: rmdir {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    if (is_dir != 1) {
      return -ENOTDIR;
    }

    const char *sql = "SELECT name FROM nodes "
                      "WHERE parent_id = ?1;";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      return -EIO;
    }

    if (sqlite3_bind_int64(stmt, 1, node_id) != SQLITE_OK) {
      sqlite3_finalize(stmt);
      return -EIO;
    }
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc == SQLITE_ROW) {
      return -ENOTEMPTY;
    } else if (rc != SQLITE_DONE) {
      return -EIO;
    }

    sql = "DELETE FROM nodes WHERE id = ?1;";
    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      return -EIO;
    }

    if (sqlite3_bind_int64(stmt, 1, node_id) != SQLITE_OK) {
      sqlite3_finalize(stmt);
      return -EIO;
    }
    int rcC = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rcC != SQLITE_DONE) {
      return -EIO;
    }

    return 0;
  }

  static int cryptex_unlink(const char *path) {
    spdlog::info("EVENT: unlink {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    if (is_dir == 1) {
      return -EISDIR;
    }

    const char *sql = "SELECT chunks FROM nodes "
                      "WHERE id = ?1;";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      spdlog::error("Error while preparing sql statement");
      return -EIO;
    }

    if (sqlite3_bind_int64(stmt, 1, node_id) != SQLITE_OK) {
      sqlite3_finalize(stmt);
      return -EIO;
    }

    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      const unsigned char *blob = (unsigned char *)sqlite3_column_blob(stmt, 1);
      int blob_size = sqlite3_column_bytes(stmt, 1);

      uint32_t chunk_seq;
      uint16_t chunk_size;
      for (int i = 0; i + 6 <= blob_size; i += 6) {
        memcpy(&chunk_seq, blob + i, sizeof(chunk_seq));
        memcpy(&chunk_size, blob + i + sizeof(chunk_seq), sizeof(chunk_size));

        chunk_seq = le32toh(chunk_seq);
        chunk_size = le16toh(chunk_size);

        char filename[16];

        if (encrypt_filename(node_id, chunk_seq, self->store.getDEK(),
                             filename) != 0) {
          sqlite3_finalize(stmt);
          return -EIO;
        };

        if (unlinkat(self->store.getFilepathFD(),
                     (std::string("chunks/") + filename).c_str(), 0) == -1) {
          spdlog::warn("Не удалось удалить чанк: {}", filename);
        }
      }
    }

    sql = "DELETE FROM nodes WHERE id = ?1;";
    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      return -EIO;
    }

    if (sqlite3_bind_int64(stmt, 1, node_id) != SQLITE_OK) {
      sqlite3_finalize(stmt);
      return -EIO;
    }
    int rcC = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rcC != SQLITE_DONE) {
      return -EIO;
    }

    return 0;
  }

  static int cryptex_truncate(const char *path, off_t size,
                              struct fuse_file_info *fi) {
    (void)fi;
    spdlog::info("EVENT: truncate {}", path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    sqlite3_int64 node_id;
    int is_dir;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), path, &node_id, &is_dir)) !=
        0) {
      return -ret;
    }

    if (is_dir == 1) {
      return -EISDIR;
    }

    const char *sql = "SELECT name, size, chunks FROM nodes "
                      "WHERE id = ?1;";

    sqlite3_stmt *stmt = nullptr;

    if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
        SQLITE_OK) {
      return -EIO;
    }

    if (sqlite3_bind_int64(stmt, 1, node_id) != SQLITE_OK) {
      sqlite3_finalize(stmt);
      return -EIO;
    }
    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
      sqlite3_finalize(stmt);
      return -EIO;
    }
    const unsigned char *name = sqlite3_column_text(stmt, 0);
    int sql_size = sqlite3_column_int(stmt, 1);
    unsigned char *blob = (unsigned char *)sqlite3_column_blob(stmt, 2);
    int blob_size = sqlite3_column_bytes(stmt, 2);
    std::vector<unsigned char> data(blob, blob + blob_size);
    std::vector<uint32_t> drop;

    sqlite3_finalize(stmt);

    if (sql_size < size) {
      sql = "UPDATE nodes SET size = ?1 WHERE id = ?2;";
      if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
          SQLITE_OK) {
        return -EIO;
      }

      if (sqlite3_bind_int64(stmt, 1, size) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -EIO;
      }
      if (sqlite3_bind_int64(stmt, 2, node_id) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -EIO;
      }
      int rc = sqlite3_step(stmt);
      sqlite3_finalize(stmt);
      if (rc != SQLITE_DONE)
        return -EIO;
      if (self->store.save_db_image() != 0)
        return -EIO;

      return 0;
    } else if (sql_size > size) {
      uint32_t chunk_seq;
      uint16_t chunk_size;

      int seq = size / BLOCK_SIZE + (size % BLOCK_SIZE > 0);
      int new_len = 0;

      for (int i = 0; i + 6 <= blob_size; i += 6) {
        memcpy(&chunk_seq, data.data() + i, sizeof(chunk_seq));
        memcpy(&chunk_size, data.data() + i + sizeof(chunk_seq),
               sizeof(chunk_size));

        chunk_seq = le32toh(chunk_seq);
        chunk_size = le16toh(chunk_size);
        off_t full = size / BLOCK_SIZE;
        off_t tail = size % BLOCK_SIZE;

        if (chunk_seq > full || (chunk_seq == full && tail == 0)) {
          drop.push_back(chunk_seq);
          continue;
        }

        if (chunk_seq == full && chunk_size > tail) {
          uint16_t cut = htole16(tail);
          memcpy(data.data() + i + 4, &cut, sizeof(cut));
        }

        new_len = i + 6;
      }

      data.resize(new_len);

      sql = "UPDATE nodes SET size = ?1, chunks = ?2 WHERE id = ?3;";

      if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
          SQLITE_OK) {
        return -EIO;
      }

      if (sqlite3_bind_int64(stmt, 1, size) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -EIO;
      }

      int brc = data.empty() ? sqlite3_bind_zeroblob(stmt, 2, 0)
                             : sqlite3_bind_blob(stmt, 2, data.data(),
                                                 static_cast<int>(data.size()),
                                                 SQLITE_TRANSIENT);

      if (brc != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -EIO;
      }

      if (sqlite3_bind_int64(stmt, 3, node_id) != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -EIO;
      }

      int rc = sqlite3_step(stmt);
      if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return -EIO;
      }
      sqlite3_finalize(stmt);
      if (self->store.save_db_image() != 0)
        return -EIO;
      for (uint32_t s : drop) {
        char fname[17] = {0};
        if (encrypt_filename(node_id, s, self->store.getDEK(), fname) != 0) {
          spdlog::warn("Не удалось получить имя чанка {}", s);
          continue;
        }
        if (unlinkat(self->store.getFilepathFD(),
                     (std::string("chunks/") + fname).c_str(), 0) == -1) {
          spdlog::warn("Не удалось удалить чанк: {}", fname);
        }
      }

      return 0;
    } else {
      return 0;
    }
  }

  static int cryptex_rename(const char *old_path, const char *new_path,
                            unsigned int flags) {

    spdlog::info("EVENT: rename {}", old_path);

    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);

    if (fuse_get_context()->uid != self->uid) {
      return -EACCES;
    }

    sqlite3_int64 node_id_old_path;
    int is_dir_old_path;

    int ret;
    if ((ret = resolvePath(self->store.getDB(), old_path, &node_id_old_path,
                           &is_dir_old_path)) != 0) {
      return -ret;
    }

    char *copy_new_path = strdup(new_path);
    int pointer = 0;
    int new_path_len = strlen(copy_new_path);
    for (int i = new_path_len; i > 0; i--) {
      if (copy_new_path[i] == '/') {
        pointer = i;
        break;
      }
    }

    copy_new_path[pointer++] = '\0';

    sqlite3_int64 node_id_new_path;
    int is_dir_new_path;

    if ((ret = resolvePath(self->store.getDB(), copy_new_path,
                           &node_id_new_path, &is_dir_new_path)) != 0) {
      return -ret;
    }

    if (is_dir_new_path != 1) {
      return -ENOTDIR;
    }

    sqlite3_int64 node_id_new_file;
    int is_dir_new_file;

    ret = resolvePath(self->store.getDB(), copy_new_path + pointer,
                      &node_id_new_file, &is_dir_new_file);

    if (ret == 0) {
      if (is_dir_new_file == 1) {
        if (is_dir_old_path == 0) {
          free(copy_new_path);
          return -ENOTDIR;
        }

        const char *sql = "SELECT name FROM nodes "
                          "WHERE parent_id = ?1;";

        sqlite3_stmt *stmt = nullptr;

        if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
            SQLITE_OK) {
          free(copy_new_path);
          return -EIO;
        }

        if (sqlite3_bind_int64(stmt, 1, node_id_new_file) != SQLITE_OK) {
          free(copy_new_path);
          sqlite3_finalize(stmt);
          return -EIO;
        }
        int rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        if (rc == SQLITE_ROW) {
          free(copy_new_path);
          return -ENOTEMPTY;
        } else if (rc != SQLITE_DONE) {
          free(copy_new_path);
          return -EIO;
        }

        sql = "DELETE FROM nodes WHERE id = ?1;";
        if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
            SQLITE_OK) {
          free(copy_new_path);
          return -EIO;
        }

        if (sqlite3_bind_int64(stmt, 1, node_id_new_file) != SQLITE_OK) {
          sqlite3_finalize(stmt);
          free(copy_new_path);
          return -EIO;
        }
        rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE) {
          free(copy_new_path);
          return -EIO;
        }

        sql = "UPDATE nodes SET parent_id = ?1, name = ?2 WHERE id = ?3;";
        if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
            SQLITE_OK) {
          free(copy_new_path);
          return -EIO;
        }

        if (sqlite3_bind_int64(stmt, 1, node_id_new_path) != SQLITE_OK) {
          free(copy_new_path);
          sqlite3_finalize(stmt);
          return -EIO;
        }

        if (sqlite3_bind_text(stmt, 2, copy_new_path + pointer, -1,
                              SQLITE_TRANSIENT) != SQLITE_OK) {
          free(copy_new_path);
          sqlite3_finalize(stmt);
          return -EIO;
        }

        if (sqlite3_bind_int64(stmt, 3, node_id_old_path) != SQLITE_OK) {
          free(copy_new_path);
          sqlite3_finalize(stmt);
          return -EIO;
        }

        rc = sqlite3_step(stmt);

        if (rc != SQLITE_DONE) {
          free(copy_new_path);
          sqlite3_finalize(stmt);
          return -EIO;
        }

        free(copy_new_path);
        sqlite3_finalize(stmt);

        return 0;
      } else if (is_dir_new_file == 0) {
        if (is_dir_old_path == 1) {
          free(copy_new_path);
          return -EISDIR;
        }

        if (sqlite3_exec(self->store.getDB(), "BEGIN IMMEDIATE;", nullptr,
                         nullptr, nullptr) != SQLITE_OK) {
          free(copy_new_path);
          return -EIO;
        }

        const char *sql = "SELECT chunks FROM nodes "
                          "WHERE id = ?1;";

        sqlite3_stmt *stmt = nullptr;

        if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
            SQLITE_OK) {
          spdlog::error("Error while preparing sql statement");
          free(copy_new_path);
          return -EIO;
        }

        if (sqlite3_bind_int64(stmt, 1, node_id_new_file) != SQLITE_OK) {
          free(copy_new_path);
          sqlite3_finalize(stmt);
          sqlite3_exec(self->store.getDB(), "ROLLBACK;", nullptr, nullptr,
                       nullptr);
          return -EIO;
        }

        char **chunks_names = NULL;
        int chunks_count = 0;

        auto cleanup = [&]() {
          for (int i = 0; i < chunks_count; i++) {
            free(chunks_names[i]);
          }

          free(chunks_names);
          free(copy_new_path);

          if (stmt != nullptr) {
            sqlite3_finalize(stmt);
            stmt = nullptr;
          }

          sqlite3_exec(self->store.getDB(), "ROLLBACK;", nullptr, nullptr,
                       nullptr);
        };

        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
          const unsigned char *blob =
              (unsigned char *)sqlite3_column_blob(stmt, 1);
          int blob_size = sqlite3_column_bytes(stmt, 1);

          uint32_t chunk_seq;
          uint16_t chunk_size;
          for (int i = 0; i + 6 <= blob_size; i += 6) {
            memcpy(&chunk_seq, blob + i, sizeof(chunk_seq));
            memcpy(&chunk_size, blob + i + sizeof(chunk_seq),
                   sizeof(chunk_size));

            chunk_seq = le32toh(chunk_seq);
            chunk_size = le16toh(chunk_size);

            char filename[16];

            if (encrypt_filename(node_id_new_file, chunk_seq,
                                 self->store.getDEK(), filename) != 0) {
              cleanup();
              return -EIO;
            };

            char **tmp = (char **)realloc(chunks_names,
                                          (chunks_count + 1) * sizeof(char *));

            if (tmp == NULL) {
              cleanup();
              return -ENOMEM;
            }

            chunks_names = tmp;

            char *chunk_name = (char *)malloc(strlen(filename) + 1);
            if (chunk_name == NULL) {
              cleanup();
              return -ENOMEM;
            }

            strcpy(chunk_name, filename);

            chunks_names[chunks_count] = chunk_name;
            chunks_count++;
          }
        } else if (rc != SQLITE_DONE) {
          cleanup();
          return -EIO;
        }

        sqlite3_finalize(stmt);
        stmt = nullptr;

        sql = "DELETE FROM nodes WHERE id = ?1;";
        if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
            SQLITE_OK) {
          cleanup();
          return -EIO;
        }

        if (sqlite3_bind_int64(stmt, 1, node_id_new_file) != SQLITE_OK) {
          cleanup();
          return -EIO;
        }
        int rcC = sqlite3_step(stmt);

        if (rcC != SQLITE_DONE) {
          cleanup();
          return -EIO;
        }

        sql = "UPDATE nodes SET parent_id = ?1, name = ?2 WHERE id = ?3;";

        if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
            SQLITE_OK) {
          cleanup();
          return -EIO;
        }

        if (sqlite3_bind_int64(stmt, 1, node_id_new_path) != SQLITE_OK) {
          cleanup();
          return -EIO;
        }

        if (sqlite3_bind_text(stmt, 2, copy_new_path + pointer, -1,
                              SQLITE_TRANSIENT) != SQLITE_OK) {
          cleanup();
          return -EIO;
        }

        if (sqlite3_bind_int64(stmt, 3, node_id_old_path) != SQLITE_OK) {
          cleanup();
          return -EIO;
        }

        rc = sqlite3_step(stmt);

        if (rc != SQLITE_DONE) {
          cleanup();
          return -EIO;
        }

        sqlite3_finalize(stmt);
        stmt = nullptr;

        if (sqlite3_exec(self->store.getDB(), "COMMIT;", nullptr, nullptr,
                         nullptr) != SQLITE_OK) {
          cleanup();
          return -EIO;
        }

        for (int i = 0; i < chunks_count; i++) {
          if (unlinkat(self->store.getFilepathFD(),
                       (std::string("chunks/") + chunks_names[i]).c_str(),
                       0) != 0) {
            spdlog::warn("Не удалось удалить чанк: {}", chunks_names[i]);
          }
          free(chunks_names[i]);
        }

        free(chunks_names);
        free(copy_new_path);
        return 0;
      } else {
        // TODO: Симлинки потом надо будет сделать их вроде тоже можно
        free(copy_new_path);
        return -EIO;
      }
    } else if (ret == ENOENT) {
      const char *sql =
          "UPDATE nodes SET parent_id = ?1, name = ?2 WHERE id = ?3;";

      sqlite3_stmt *stmt = nullptr;

      if (sqlite3_prepare_v2(self->store.getDB(), sql, -1, &stmt, nullptr) !=
          SQLITE_OK) {
        free(copy_new_path);
        return -EIO;
      }

      if (sqlite3_bind_int64(stmt, 1, node_id_new_path) != SQLITE_OK) {
        free(copy_new_path);
        sqlite3_finalize(stmt);
        return -EIO;
      }

      if (sqlite3_bind_text(stmt, 2, copy_new_path + pointer, -1,
                            SQLITE_TRANSIENT) != SQLITE_OK) {
        free(copy_new_path);
        sqlite3_finalize(stmt);
        return -EIO;
      }

      if (sqlite3_bind_int64(stmt, 3, node_id_old_path) != SQLITE_OK) {
        free(copy_new_path);
        sqlite3_finalize(stmt);
        return -EIO;
      }

      int rc = sqlite3_step(stmt);

      if (rc != SQLITE_DONE) {
        free(copy_new_path);
        sqlite3_finalize(stmt);
        return -EIO;
      }

      free(copy_new_path);
      sqlite3_finalize(stmt);
      return 0;
    } else {
      free(copy_new_path);
      return -ret;
    }
  }

  static void ctyptex_fuse_destroy(void *private_data) {
    Fuse *self = static_cast<Fuse *>(fuse_get_context()->private_data);
    if (self->store.save_db_image() != 0)
      spdlog::error("БД не сохранена");
    sqlite3_close(self->store.getDB());
  }

  static inline const struct fuse_operations hello_oper = {
      .getattr = hello_getattr,
      .readlink = cryptex_readlink,
      .mkdir = cryptex_mkdir,
      .unlink = cryptex_unlink,
      .rmdir = cryptex_rmdir,
      .symlink = cryptex_symlink,
      .rename = cryptex_rename,
      .truncate = cryptex_truncate,
      .open = hello_open,
      .read = hello_read,
      .write = cryptex_write,
      .statfs = cryptex_statfs,
      .readdir = hello_readdir,
      .init = hello_init,
      .destroy = ctyptex_fuse_destroy,
      .access = cryptex_access,
      .create = cryptex_create,
      .utimens = cryptex_utimens,
  };

  static void signal_handler(int sig) {
    (void)sig;

    spdlog::info("Signal handler");
    fuse_exit(fuse);
  }

  inline int run_my_fs() {
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    char *argv[] = {(char *)"cryptex", (char *)"-d", nullptr};
    struct fuse_args args = FUSE_ARGS_INIT(2, argv);
    int ret = 1;

    this->uid = getuid();

    fuse = fuse_new(&args, &hello_oper, sizeof(hello_oper), this);
    if (!fuse)
      goto out_args;

    if (fuse_mount(fuse, mountpoint) != 0)
      goto out_destroy;

    ret = fuse_loop(fuse);

    fuse_unmount(fuse);

  out_destroy:
    fuse_destroy(fuse);
  out_args:
    fuse_opt_free_args(&args);
    return ret;
  }

private:
  static int resolvePath(sqlite3 *db, const char *path, sqlite3_int64 *node_id,
                         int *is_dir) {
    if (db == nullptr || path == nullptr || node_id == nullptr) {
      spdlog::error("null");
      return EIO;
    }

    sqlite3_int64 current_id = 1;
    int current_isdir = 1;

    std::string copy(path);
    char *saveptr = nullptr;

    for (char *part = strtok_r(copy.data(), "/", &saveptr); part != nullptr;
         part = strtok_r(nullptr, "/", &saveptr)) {

      const char *sql = "SELECT id, is_dir FROM nodes "
                        "WHERE parent_id = ?1 AND name = ?2;";

      sqlite3_stmt *stmt = nullptr;

      if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        spdlog::error("Not ok");
        return EIO;
      }

      sqlite3_bind_int64(stmt, 1, current_id);
      sqlite3_bind_text(stmt, 2, part, -1, SQLITE_TRANSIENT);

      int rc = sqlite3_step(stmt);

      if (rc == SQLITE_ROW) {
        current_id = sqlite3_column_int64(stmt, 0);
        current_isdir = sqlite3_column_int(stmt, 1);

        if (saveptr != nullptr && *saveptr != '\0' && current_isdir != 1) {
          sqlite3_finalize(stmt);
          return ENOTDIR;
        }

      } else if (rc == SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return ENOENT;
      } else {
        sqlite3_finalize(stmt);
        spdlog::error("Not ok 2");
        return EIO;
      }

      sqlite3_finalize(stmt);
    }

    *node_id = current_id;
    *is_dir = current_isdir;
    return 0;
  }
};
} // namespace cryptex
