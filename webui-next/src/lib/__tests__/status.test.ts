import assert from "node:assert/strict";
import { test } from "vitest";
import { DEFAULT_CONFIG, normalizeStatus } from "../api";
import { type Language, translations } from "../i18n";
import { configSavePhase, policyModeText, statusPresentation, type Translate } from "../status";
import type { Policy } from "../types";

function translator(locale: Language): Translate {
  const strings = translations[locale];
  return (key, fallback = key, values = {}) =>
    String(strings[key] ?? fallback).replace(/\{(\w+)\}/g, (_match, name: string) =>
      String(values[name] ?? `{${name}}`),
    );
}

test("save phases map to existing translation keys", () => {
  for (const pending of [false, true]) {
    for (const changes of [
      { fixed_sepolicy: true },
      { fixed_sepolicy: false },
      { fixed_sepolicy: true, denylist_mode: 1 as const },
      { fixed_sepolicy: true, disable_native_modules: true },
    ]) {
      const phase = configSavePhase(changes, pending);
      assert.equal(phase, "savedPolicy");
      for (const strings of Object.values(translations)) assert.ok(strings[`settings.${phase}`]);
    }
    for (const changes of [
      { disable_native_modules: true },
      { disable_native_modules: false },
      { disable_native_modules: true, denylist_mode: 1 as const },
    ]) {
      const phase = configSavePhase(changes, pending);
      assert.equal(phase, "savedReboot");
      for (const strings of Object.values(translations)) assert.ok(strings[`settings.${phase}`]);
    }
    assert.equal(configSavePhase({ denylist_mode: 1 as const }, pending), pending ? "savedPending" : "saved");
  }
});

test("runtime cards cover offline, deferred, blocked and active policy", () => {
  const prepareError = "boot policy preparation failed: Operation not permitted";
  const policy: Policy = { supported: false, reboot_required: true };
  const online = normalizeStatus({ kernel_alive: true, abi: "arm64-v8a" });
  const blockedBoot = normalizeStatus({
    late_load: true,
    late_load_pending: true,
    late_load_error: prepareError,
    policy,
  });
  const fixed: Policy = { supported: true, initialized: true, requested: true, active: true, error: 0 };

  for (const locale of Object.keys(translations) as Language[]) {
    const t = translator(locale);
    const strings = translations[locale];
    const card = (value?: Policy) => statusPresentation({ ...online, policy: value }, true, t);

    for (const reachable of [true, false]) {
      const blocked = statusPresentation(
        { ...blockedBoot, available: reachable, kernel_alive: reachable },
        true,
        t,
      );
      assert.equal(blocked.tone, "danger");
      assert.equal(blocked.description, t("settings.policyRebootRequired", "", { status: prepareError }));
    }

    for (const fixed_sepolicy of [false, true]) {
      for (const configReady of [false, true]) {
        const preferred =
          strings[
            configReady
              ? fixed_sepolicy
                ? "settings.policyFixed"
                : "settings.policyTemporary"
              : "common.unknown"
          ];
        assert.equal(
          policyModeText(
            {
              status: { policy: fixed },
              config: { ...DEFAULT_CONFIG, fixed_sepolicy },
              configReady,
            },
            t,
          ),
          t("settings.policyState", "", { active: strings["settings.policyFixed"], preferred }),
          locale,
        );
      }
    }

    const denied = policyModeText(
      {
        status: {
          policy: {
            ...fixed,
            missing_source: "netd",
            missing_target: "yukizygisk_file",
            missing_class: "file",
            missing_av: 0x44412,
          },
        },
        config: { ...DEFAULT_CONFIG, fixed_sepolicy: true },
        configReady: true,
      },
      t,
    );
    assert.ok(
      denied.includes("netd") && denied.includes("yukizygisk_file") && denied.includes("0x44412"),
      locale,
    );

    const deferred = policyModeText(
      {
        status: { policy: { ...fixed, active: false, requested: false } },
        config: { ...DEFAULT_CONFIG, fixed_sepolicy: true },
        configReady: true,
      },
      t,
    );
    assert.ok(
      deferred.includes(strings["settings.policyTemporary"]) &&
        deferred.includes(strings["settings.policyFixed"]),
    );
    assert.doesNotMatch(deferred, /Next boot|下次启动/i);

    for (const [error, key] of [
      [-13, "settings.policyRejected"],
      [-101, "settings.policyMountRejected"],
    ] as const) {
      const blocked = card({ ...fixed, active: false, error, reboot_required: true });
      assert.equal(blocked.tone, "danger", locale);
      assert.equal(blocked.title, strings["settings.fixedPolicy"]);
      const reason = t("settings.policyError", "", { status: strings[key], error });
      assert.equal(blocked.description, t("settings.policyRebootRequired", "", { status: reason }));
      for (const reboot_required of [false, true]) {
        const late = statusPresentation(
          {
            ...online,
            late_load_pending: true,
            policy: { ...fixed, active: false, error, reboot_required },
          },
          true,
          t,
        );
        const detail = t("status.lateLoadBlocked", "", { error: reason });
        assert.equal(late.tone, "danger", locale);
        assert.equal(late.title, blocked.title);
        assert.equal(
          late.description,
          reboot_required
            ? t("settings.policyRebootRequired", "", { status: detail.replace(/[.。]$/, "") })
            : detail,
        );
      }
    }

    assert.equal(
      statusPresentation({ ...online, policy: fixed, late_load_pending: true }, true, t).title,
      strings["status.lateLoad"],
    );

    const pending = card({ ...fixed, initialized: false, active: false });
    assert.equal(pending.tone, "warning");
    assert.equal(pending.description, strings["settings.policyPending"]);

    for (const healthy of [
      fixed,
      { ...fixed, requested: false, active: false },
      { supported: false },
      undefined,
    ])
      assert.equal(card(healthy).title, strings["status.running"]);

    assert.equal(
      card({ ...fixed, reboot_required: true }).description,
      t("settings.policyRebootRequired", "", {
        status: strings["status.runningDesc"].replace(/[.。]$/, ""),
      }),
    );

    const safe = statusPresentation(
      { ...online, policy: { ...fixed, reboot_required: true }, safe_mode: true },
      true,
      t,
    );
    assert.equal(safe.title, strings["status.safeMode"]);
    assert.equal(
      safe.description,
      t("settings.policyRebootRequired", "", {
        status: strings["status.safeModeDesc"].replace(/[.。]$/, ""),
      }),
    );
  }
});
