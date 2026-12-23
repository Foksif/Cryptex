#include <errno.h>
#include <sys/uio.h>
#include <unistd.h>

inline int write_all(int fd, const void *buf, size_t len) {
  const unsigned char *p = (const unsigned char *)buf;
  size_t left = len;

  while (left > 0) {
    ssize_t n = write(fd, p, left);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    p += (size_t)n;
    left -= (size_t)n;
  }
  return 0;
}

inline int writev_all(int fd, struct iovec *iov, int iovcnt) {
  int idx = 0;

  while (idx < iovcnt) {
    int chunk = iovcnt - idx;
    if (chunk > UIO_MAXIOV) {
      chunk = UIO_MAXIOV;
    }

    ssize_t n = writev(fd, iov + idx, chunk);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }

    size_t written = (size_t)n;
    while (idx < iovcnt && written > 0) {
      if (written >= iov[idx].iov_len) {
        written -= iov[idx].iov_len;
        iov[idx].iov_base = (char *)iov[idx].iov_base + iov[idx].iov_len;
        iov[idx].iov_len = 0;
        idx++;
      } else {
        iov[idx].iov_base = (char *)iov[idx].iov_base + written;
        iov[idx].iov_len -= written;
        written = 0;
      }
    }
  }
  return 0;
}
