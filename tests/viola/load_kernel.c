/* SPDX-License-Identifier: Apache-2.0 */
/*
 * YukiZygisk - Verify the real kernel loading path before any loading syscall.
 *
 * License: Apache-2.0
 *
 * Author: Rouyashiki Developers
 */
#define syscall fixture_syscall
#define uname fixture_uname
#define main viola_program_main
#include "userspace/viola/main.c"
#undef main
#include <stdarg.h>

static int calls;
static int runtime_state;
static int init_module_errno;

int fixture_uname(struct utsname *uts) {
  memset(uts, 0, sizeof(*uts));
  unsigned android = 0, major = 0, minor = 0;
  const char *kmi = viola_kmi_name(7);
  if (!kmi || sscanf(kmi, "android%u-%u.%u", &android, &major, &minor) != 3) {
    errno = EINVAL;
    return -1;
  }
  snprintf(uts->release, sizeof(uts->release), "%u.%u.0-android%u-0-gki",
           major, minor, android);
  return 0;
}

static int fixture_property(const char *name, char *value, uint32_t *serial) {
  *serial = runtime_state == 2 ? 2 : 1;
  strcpy(value, !strcmp(name, "ro.zygote") ? "zygote64_32" :
                !strcmp(name, "sys.boot_completed") ? "0" :
                runtime_state == 1 ? "running" : "stopped");
  return 0;
}

long fixture_syscall(long number, ...) {
  if (number == SYS_reboot) {
    errno = ENOSYS;
    return -1;
  }
  ++calls;
  if (number != SYS_init_module)
    abort();
  /* The fixture never loads a host kernel module. */
  if (init_module_errno) {
    errno = init_module_errno;
    return -1;
  }
  return 0;
}

static int self_test_guard(void) {
  static const uint8_t minimal_gzip[19] = {
      0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 3,
      0x03, 0, 0, 0, 0, 0, 0, 0, 0};
  static const uint8_t named_gzip[25] = {
      0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 3,
      'c', 'f', 'g', ':', '1', '\0',
      0x03, 0, 0, 0, 0, 0, 0, 0, 0};
  static const uint8_t reserved_gzip[19] = {
      0x1f, 0x8b, 0x08, 0x20, 0, 0, 0, 0, 0, 3,
      0x03, 0, 0, 0, 0, 0, 0, 0, 0};
  static const uint8_t unterminated_name[19] = {
      0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 3,
      'x', 0, 0, 0, 0, 0, 0, 0, 0};
  size_t offset = 0;
  if (yz_gzip_deflate_offset(minimal_gzip, sizeof(minimal_gzip), &offset) ||
      offset != 10)
    return 1;
  if (yz_gzip_deflate_offset(named_gzip, sizeof(named_gzip), &offset) ||
      offset != 16)
    return 1;
  if (!yz_gzip_deflate_offset(reserved_gzip, sizeof(reserved_gzip), &offset) ||
      !yz_gzip_deflate_offset(unterminated_name, sizeof(unterminated_name),
                              &offset) ||
      !yz_gzip_deflate_offset(minimal_gzip, 18, &offset))
    return 1;
  const char both_crlf[] =
      "CONFIG_KSU_SUSFS=y\r\nCONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y";
  const char warn_only[] = "CONFIG_ARM64=y\r\nCONFIG_KSU_SUSFS=y";
  const char similar_only[] =
      "# CONFIG_KSU_SUSFS=y\nCONFIG_KSU_SUSFS=y_extra\n"
      "PREFIX_CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y\n";
  if (yz_scan_kernel_config(both_crlf, sizeof(both_crlf) - 1) !=
      YZ_KCONFIG_REJECT_HIDE_SYMBOLS)
    return 1;
  if (yz_scan_kernel_config(warn_only, sizeof(warn_only) - 1) !=
      YZ_KCONFIG_WARN_SUSFS)
    return 1;
  if (yz_scan_kernel_config(similar_only, sizeof(similar_only) - 1) !=
      YZ_KCONFIG_OK)
    return 1;
  if (yz_scan_kernel_config("", 0) != YZ_KCONFIG_OK)
    return 1;
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "--self-test-guard"))
    return self_test_guard();
  if (argc == 4 && !strcmp(argv[1], "--launch-config")) {
    const char *err_env = getenv("VIOLA_FIXTURE_INIT_ERRNO");
    if (err_env)
      init_module_errno = atoi(err_env);
    kernel_config_path = argv[3];
    struct package package = {.dirfd = -1};
    int result = load_package(&package, argv[2]);
    if (!result)
      result = launch(&package, -1);
    if (package.dirfd >= 0)
      close(package.dirfd);
    printf("%d\n", result);
    return 0;
  }
  if (argc < 2 || argc > 4)
    return 2;
  const char *err_env = getenv("VIOLA_FIXTURE_INIT_ERRNO");
  if (err_env)
    init_module_errno = atoi(err_env);
  kernel_config_path = argc == 4 ? argv[3] : NULL;
  if (argc >= 3) {
    startup_property = fixture_property;
    if (yz_runtime_guard_capture(&startup_guard, startup_property))
      abort();
    runtime_state = atoi(argv[2]);
  }
  struct package package = {.dirfd = -1};
  int result = load_package(&package, argv[1]);
  if (!result)
    result = load_kernel(&package, 7);
  if (package.dirfd >= 0)
    close(package.dirfd);
  printf("%d %d\n", result, calls);
  return 0;
}
