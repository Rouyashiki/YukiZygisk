/* SPDX-License-Identifier: Apache-2.0 */
/*
 * YukiZygisk - Reusable standalone kernel control client.
 *
 * License: Apache-2.0
 *
 * Author: Rouyashiki Developers
 */

#include "host.hpp"

#include "uapi/yukizygisk.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace yzctl {
namespace {

// Control session admission verifies that the syscall originates inside
// yzctl's own executable VMA rather than the shared libc trampoline.
long control_open_syscall(unsigned long magic1, unsigned long magic2,
                          unsigned long cmd, unsigned long out_fd) {
#if defined(__ANDROID__) && defined(__aarch64__)
  register unsigned long x0 __asm__("x0") = magic1;
  register unsigned long x1 __asm__("x1") = magic2;
  register unsigned long x2 __asm__("x2") = cmd;
  register unsigned long x3 __asm__("x3") = out_fd;
  register long x8 __asm__("x8") = SYS_reboot;
  __asm__ volatile("svc #0"
                   : "+r"(x0)
                   : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
                   : "memory", "cc");
  if (static_cast<long>(x0) < 0 && static_cast<long>(x0) >= -4095) {
    errno = -static_cast<long>(x0);
    return -1;
  }
  return static_cast<long>(x0);
#else
  return syscall(SYS_reboot, magic1, magic2, cmd, out_fd);
#endif
}

bool has_loader_environment() {
  if (environ == nullptr)
    return false;
  for (char **variable = environ; *variable != nullptr; ++variable) {
    if (strncmp(*variable, "LD_", 3) == 0)
      return true;
  }
  return false;
}

} // namespace

Host::~Host() {
  if (fd_ >= 0)
    close(fd_);
}

bool Host::open(std::string *error) {
  if (fd_ >= 0)
    return true;

  int delivered_fd = -ENODEV;
  errno = 0;
  const long result = control_open_syscall(
      static_cast<unsigned long>(YZ_REBOOT_MAGIC1),
      static_cast<unsigned long>(YZ_REBOOT_CONTROL_MAGIC2),
      static_cast<unsigned long>(YZ_REBOOT_CMD_OPEN),
      reinterpret_cast<unsigned long>(&delivered_fd));
  const int saved_errno = errno;
  (void)result;

  if (delivered_fd < 0) {
    // The reboot probe delivers the session result through out_fd; the
    // underlying reboot syscall returns EINVAL/EPERM for this private magic.
    const int session_errno = delivered_fd >= -4095
                                  ? -delivered_fd
                                  : (saved_errno ? saved_errno : EIO);
    if (error != nullptr) {
      *error = "cannot open YukiZygisk kernel control session: ";
      *error += strerror(session_errno);
      if (session_errno == EACCES && has_loader_environment()) {
        *error += " (LD_* loader environment detected; clear "
                  "LD_PRELOAD/LD_LIBRARY_PATH or use su -)";
      }
    }
    errno = session_errno;
    return false;
  }

  const int flags = fcntl(delivered_fd, F_GETFD);
  if (flags < 0 || fcntl(delivered_fd, F_SETFD, flags | FD_CLOEXEC) != 0) {
    const int fd_errno = errno;
    close(delivered_fd);
    if (error != nullptr) {
      *error = "cannot secure YukiZygisk kernel control fd: ";
      *error += strerror(fd_errno);
    }
    errno = fd_errno;
    return false;
  }

  fd_ = delivered_fd;
  return true;
}

int Host::call(unsigned long request, void *arg) const {
  if (fd_ < 0) {
    errno = ENODEV;
    return -1;
  }
  return ioctl(fd_, request, arg);
}

bool Host::query_viola(yz_viola_status *status, bool *supported,
                       std::string *error) const {
  if (!status || !supported) {
    errno = EINVAL;
    return false;
  }
  *supported = false;
  *status = {};
  status->size = sizeof(*status);
  status->version = YZ_VIOLA_VERSION;
  if (call(YZ_IOCTL_VIOLA_STATUS, status) != 0) {
    // Existing kernels have no Viola ioctl. Keep their status ABI usable,
    // without interpreting its absence as successful authentication.
    if (errno == ENOTTY)
      return true;
    if (error) {
      *error = "cannot query Viola status: ";
      *error += strerror(errno);
    }
    return false;
  }
  if (status->size != sizeof(*status) ||
      status->version != YZ_VIOLA_VERSION) {
    if (error)
      *error = "unsupported Viola status ABI";
    errno = EPROTO;
    return false;
  }
  *supported = true;
  return true;
}

bool Host::available() const { return fd_ >= 0; }

} // namespace yzctl
