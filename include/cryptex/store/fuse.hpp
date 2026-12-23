#define FUSE_USE_VERSION 31

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <fuse.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static void *hello_init(struct fuse_conn_info *conn, struct fuse_config *cfg) {
  cfg->kernel_cache = 1;

  fuse_set_feature_flag(conn, FUSE_CAP_ASYNC_READ);
  fuse_unset_feature_flag(conn, FUSE_CAP_ASYNC_READ);

  return NULL;
}

static int hello_getattr(const char *path, struct stat *stbuf,
                         struct fuse_file_info *fi) {
  (void)fi;
  int res = 0;

  memset(stbuf, 0, sizeof(struct stat));
  if (strcmp(path, "/") == 0) {
    stbuf->st_mode = S_IFDIR | 0755;
    stbuf->st_nlink = 2;
  } else if (strcmp(path + 1, "hello") == 0) {
    stbuf->st_mode = S_IFREG | 0444;
    stbuf->st_nlink = 1;
    stbuf->st_size = strlen("cryptex");
  } else
    res = -ENOENT;

  return res;
}

static int hello_readdir(const char *path, void *buf, fuse_fill_dir_t filler,
                         off_t offset, struct fuse_file_info *fi,
                         enum fuse_readdir_flags flags) {
  (void)offset;
  (void)fi;
  (void)flags;

  if (strcmp(path, "/") != 0)
    return -ENOENT;

  filler(buf, ".", NULL, 0, FUSE_FILL_DIR_DEFAULTS);
  filler(buf, "..", NULL, 0, FUSE_FILL_DIR_DEFAULTS);
  filler(buf, "hello", NULL, 0, FUSE_FILL_DIR_DEFAULTS);

  return 0;
}

static int hello_open(const char *path, struct fuse_file_info *fi) {
  if (strcmp(path + 1, "hello") != 0)
    return -ENOENT;

  if ((fi->flags & O_ACCMODE) != O_RDONLY)
    return -EACCES;

  return 0;
}

static int hello_read(const char *path, char *buf, size_t size, off_t offset,
                      struct fuse_file_info *fi) {
  size_t len;
  (void)fi;
  if (strcmp(path + 1, "hello") != 0)
    return -ENOENT;

  len = strlen("cryptex");
  if (offset < len) {
    if (offset + size > len)
      size = len - offset;
    memcpy(buf, &"cryptex" + offset, size);
  } else
    size = 0;

  return size;
}

static const struct fuse_operations hello_oper = {
    .getattr = hello_getattr,
    .open = hello_open,
    .read = hello_read,
    .readdir = hello_readdir,
    .init = hello_init,
};

static void show_help(const char *progname) {
  printf("usage: %s [options] <mountpoint>\n\n", progname);
  printf("File-system specific options:\n"
         "    --name=<s>          Name of the \"hello\" file\n"
         "                        (default: \"hello\")\n"
         "    --contents=<s>      Contents \"hello\" file\n"
         "                        (default \"Hello, World!\\n\")\n"
         "\n");
}

inline int run_my_fs(const char *mountpoint) {
  char *argv[] = {const_cast<char *>("cryptex"), nullptr};
  struct fuse_args args = FUSE_ARGS_INIT(1, argv);
  struct fuse *fuse;
  int ret = 1;

  fuse = fuse_new(&args, &hello_oper, sizeof(hello_oper), NULL);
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
