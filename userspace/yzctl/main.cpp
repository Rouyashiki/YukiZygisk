/* SPDX-License-Identifier: Apache-2.0 */
/*
 * YukiZygisk - Standalone control command line client.
 *
 * License: Apache-2.0
 *
 * Author: Rouyashiki Developers
 */

#include "host.hpp"
#include "policy.hpp"
#include "status.hpp"
#include "userspace/zygisk/daemon/module_description.hpp"
#include "userspace/zygisk/late_load.hpp"
#include "userspace/zygisk/settings.hpp"

#include "uapi/yukizygisk.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>
#include <utility>

namespace {

void usage(FILE *stream) {
  fprintf(stream,
          "Usage:\n"
          "  yzctl status [--json] [--modules-dir DIR] [--config FILE]\n"
          "  yzctl reload\n"
          "  yzctl ensure-daemon [--abi 32|64|all]\n"
          "  yzctl description {starting|startup-failed|kernel-unavailable|late-load-pending} "
          "--module-dir DIR\n"
          "  yzctl config get\n"
          "  yzctl config set KEY VALUE [KEY VALUE ...]\n");
}

bool option_value(int argc, char **argv, int *index, const char *name,
                  std::string *value) {
  const char *argument = argv[*index];
  const size_t name_length = strlen(name);
  if (strcmp(argument, name) == 0) {
    if (*index + 1 >= argc)
      return false;
    *value = argv[++(*index)];
    return true;
  }
  if (strncmp(argument, name, name_length) == 0 &&
      argument[name_length] == '=') {
    *value = argument + name_length + 1;
    return true;
  }
  return false;
}

void print_policy_reboot_notice() {
  if (yukizygisk::fixed_policy::reboot_required())
    puts("  SELinux: previously loaded fixed rules may still apply. "
         "Fully reboot to clear them.");
}

int unavailable_status(bool json_output, bool deferred,
                       const std::string &error) {
  const std::string policy_error = yukizygisk::late_load::policy_error();
  const bool waiting = deferred && policy_error.empty();
  const auto &failure = deferred ? policy_error : error;
  if (json_output) {
    auto status = json::Value::object();
    status["kernel_alive"] = false;
    status["late_load"] = deferred || yukizygisk::late_load::active();
    status["late_load_pending"] = deferred;
    status["policy"] = yukizygisk::fixed_policy::status_json({}, false);
    if (!policy_error.empty())
      status["late_load_error"] = policy_error;
    if (!waiting)
      status["error"] = failure;
    puts(json::dump(status).c_str());
  } else {
    if (!policy_error.empty())
      printf("YukiZygisk status\n  Late-load: %s\n", policy_error.c_str());
    if (waiting)
      puts("YukiZygisk status\n"
           "  Late-load: core activation deferred.\n"
           "  After late-load finishes, manually "
           "soft-reboot from KernelSU to activate injection.");
    print_policy_reboot_notice();
  }
  if (waiting)
    return 0;
  fprintf(stderr, "yzctl: %s\n", failure.c_str());
  return 1;
}

int status_command(int argc, char **argv) {
  yzctl::StatusOptions options;
  bool json = false;
  for (int i = 2; i < argc; ++i) {
    std::string value;
    if (strcmp(argv[i], "--json") == 0) {
      json = true;
    } else if (option_value(argc, argv, &i, "--modules-dir", &value)) {
      if (value.empty()) {
        fprintf(stderr, "yzctl: --modules-dir cannot be empty\n");
        return 2;
      }
      options.modules_dir = std::move(value);
    } else if (option_value(argc, argv, &i, "--config", &value)) {
      if (value.empty()) {
        fprintf(stderr, "yzctl: --config cannot be empty\n");
        return 2;
      }
      options.config_path = std::move(value);
    } else {
      fprintf(stderr, "yzctl: unknown status option: %s\n", argv[i]);
      return 2;
    }
  }

  yzctl::Host host;
  std::string error;
  if (!host.open(&error)) {
    const bool deferred =
        errno == ENODEV && yukizygisk::late_load::activation_pending();
    return unavailable_status(json, deferred, error);
  }

  yzctl::StatusDocument status;
  if (!yzctl::query_status(host, options, &status, &error))
    return unavailable_status(json, false, error);

  if (json) {
    puts(status.json.c_str());
  } else {
    printf("YukiZygisk status\n"
           "  Kernel control: available\n"
           "  ABI: %s\n"
           "  Root implementation: %s\n"
           "  Safe mode: %s\n"
           "  Injected records: %zu\n"
           "  Zygotes: %zu\n"
           "  Zygisk modules: %zu\n"
           "  Native modules: %s\n",
           status.abi.c_str(), status.root_impl.c_str(),
           status.safe_mode ? "active" : "inactive", status.injected,
           status.zygotes, status.zygisk_modules,
           status.native_modules_disabled
               ? "disabled"
               : std::to_string(status.native_modules).c_str());
    std::string policy_error;
    if (status.policy_supported && status.policy.error) {
      policy_error = yukizygisk::fixed_policy::error_message(status.policy);
      puts(policy_error.c_str());
      if (status.late_load_pending)
        puts("  Late-load activation is pending until the policy error is "
             "resolved.");
    } else {
      if (status.policy_supported && status.policy.missing_av)
        puts(yukizygisk::fixed_policy::denial_message(status.policy).c_str());
      if (status.late_load_pending && status.late_load_error.empty())
        puts("  Late-load mode: please soft-reboot Android to complete injection.");
    }
    if (!status.late_load_error.empty() && status.late_load_error != policy_error)
      printf("  Late-load: %s\n", status.late_load_error.c_str());
    print_policy_reboot_notice();
  }
  return 0;
}

int reload_command(int argc, bool allow_deferred = false) {
  if (argc != 2) {
    fprintf(stderr, "yzctl: reload takes no options\n");
    return 2;
  }

  yzctl::Host host;
  std::string error;
  if (!host.open(&error)) {
    // Pending can survive an interrupted launch with a ready daemon. Only an
    // absent core may defer a saved configuration; a live one needs reload.
    if (allow_deferred && errno == ENODEV &&
        yukizygisk::late_load::activation_pending()) {
      puts("Runtime configuration saved. It applies when late-load activates.");
      return 0;
    }
    fprintf(stderr, "yzctl: %s\n", error.c_str());
    return 1;
  }
  if (host.call(YZ_IOCTL_RELOAD, nullptr) != 0) {
    fprintf(stderr, "yzctl: kernel reload failed: %s\n", strerror(errno));
    return 1;
  }
  puts("YukiZygisk reload signalled");
  return 0;
}

int ensure_daemon_command(int argc, char **argv) {
  std::string abi = "all";
  for (int i = 2; i < argc; ++i) {
    if (!option_value(argc, argv, &i, "--abi", &abi) ||
        (abi != "all" && abi != "32" && abi != "64")) {
      fprintf(stderr, "yzctl: expected ensure-daemon [--abi 32|64|all]\n");
      return 2;
    }
  }
  if (geteuid() != 0) {
    fprintf(stderr, "yzctl: ensure-daemon requires root\n");
    return 1;
  }
  if (yukizygisk::late_load::activation_pending()) {
    const auto reason = yukizygisk::late_load::policy_error();
    if (!reason.empty()) {
      fprintf(stderr, "%s\n", reason.c_str());
      return 1;
    }
    fprintf(stderr, "yzctl: late-load activation is deferred; "
                    "soft-reboot from KernelSU after late-load finishes\n");
    return 1;
  }
  char path[] = "/data/adb/modules/yukizygisk/bin/viola";
  char operation[] = "ensure";
  char module_option[] = "--module-dir";
  char module[] = "/data/adb/modules/yukizygisk";
  char abi_option[] = "--abi";
  char environment_path[] = "PATH=/system/bin:/system/xbin";
  char *arguments[] = {path,       operation,  module_option, module,
                       abi_option, abi.data(), nullptr};
  char *environment[] = {environment_path, nullptr};
  execve(path, arguments, environment);
  fprintf(stderr, "yzctl: cannot execute Viola recovery: %s\n",
          strerror(errno));
  return 2;
}

int description_command(int argc, char **argv) {
  if (argc < 5) {
    usage(stderr);
    return 2;
  }
  std::string state;
  if (strcmp(argv[2], "starting") == 0)
    state = "daemon⏳ kernel⏳";
  else if (strcmp(argv[2], "startup-failed") == 0) {
    state = "startup❌";
    const auto reason = yukizygisk::late_load::policy_error();
    if (!reason.empty())
      state += " " + reason;
    state += " | daemon❔ kernel❔";
  } else if (strcmp(argv[2], "kernel-unavailable") == 0)
    state = "status❌ | daemon❔ kernel❔";
  else if (strcmp(argv[2], "late-load-pending") == 0)
    state = "late-load⚠️ 请在 KernelSU 中手动软重启激活 / "
            "soft-reboot from KernelSU to activate | daemon⏳ kernel⏳";
  if (state.empty() || strcmp(argv[3], "--module-dir") != 0 ||
      argv[4][0] == '\0' || argc != 5) {
    usage(stderr);
    return 2;
  }
  if (!yukizygisk::description::update(argv[4], state)) {
    fprintf(stderr, "yzctl: module description update failed\n");
    return 1;
  }
  return 0;
}

int config_command(int argc, char **argv) {
  const auto *path = yzctl::policy::kConfig;
  if (argc == 3 && strcmp(argv[2], "get") == 0) {
    json::Value root;
    std::string original;
    if (!yukizygisk::settings::read(path, &root, &original)) {
      fprintf(stderr, "yzctl: configuration read failed: %s\n",
              strerror(errno));
      return 1;
    }
    puts(json::dump_object_members(root, original).c_str());
    return 0;
  }
  if (argc < 5 || strcmp(argv[2], "set") != 0 || argc % 2 != 1) {
    fprintf(
        stderr,
        "yzctl: expected config get or config set KEY VALUE [KEY VALUE ...]\n");
    return 2;
  }
  const std::vector<std::string> pairs(argv + 3, argv + argc);
  bool policy_changed = false;
  bool native_mode_changed = false;
  for (size_t i = 0; i < pairs.size(); i += 2) {
    policy_changed |= pairs[i] == "fixed_sepolicy";
    native_mode_changed |= pairs[i] == "disable_native_modules";
  }
  yzctl::policy::PreparedRules rules;
  const auto prepare = [&](const json::Value &config) {
    return !policy_changed || rules.prepare(config);
  };
  const auto save = [&](const std::string &document,
                        const std::string &original) {
    if (!policy_changed)
      return yukizygisk::settings::detail::write_text_atomic(path, document);
    return rules.save(original, &document);
  };
  const auto apply_runtime = [](bool pending) {
    return !pending || reload_command(2, true) == 0;
  };
  if (!yukizygisk::settings::update(path, pairs, save, apply_runtime,
                                    prepare)) {
    fprintf(stderr, "yzctl: configuration update failed: %s\n",
            strerror(errno));
    return 1;
  }
  if (policy_changed)
    puts("YukiZygisk configuration saved. A soft reboot may load new grants. "
         "Fully reboot to switch modes or revoke old grants.");
  else if (native_mode_changed)
    puts("YukiZygisk configuration saved. Reboot to apply native module "
         "changes.");
  return 0;
}

} // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    usage(stderr);
    return 2;
  }
  if (strcmp(argv[1], "status") == 0)
    return status_command(argc, argv);
  if (strcmp(argv[1], "ensure-daemon") == 0)
    return ensure_daemon_command(argc, argv);
  if (strcmp(argv[1], "reload") == 0)
    return reload_command(argc);
  if (strcmp(argv[1], "description") == 0)
    return description_command(argc, argv);
  if (strcmp(argv[1], "policy-install") == 0 && (argc == 3 || argc == 4))
    return yzctl::policy::publish(argv[2], argc == 4 ? argv[3] : nullptr);
  if (strcmp(argv[1], "policy-refresh") == 0 && argc == 2)
    return yzctl::policy::publish(nullptr);
  if (strcmp(argv[1], "policy-launch-failed") == 0 && argc == 2) {
    if (yzctl::policy::record_launch_policy_error())
      return 0;
    fprintf(stderr, "yzctl: cannot record the launch policy error: %s\n",
            strerror(errno));
    return 1;
  }
  if (strcmp(argv[1], "policy-boot") == 0) {
    if (argc != 2) {
      usage(stderr);
      return 2;
    }
    if (!yzctl::policy::prepare_boot()) {
      fprintf(stderr, "yzctl: boot policy preparation failed: %s\n",
              strerror(errno));
      return 1;
    }
    return 0;
  }
  if (strcmp(argv[1], "config") == 0)
    return config_command(argc, argv);
  if (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "--help") == 0 ||
      strcmp(argv[1], "-h") == 0) {
    usage(stdout);
    return 0;
  }
  fprintf(stderr, "yzctl: unknown command: %s\n", argv[1]);
  usage(stderr);
  return 2;
}
