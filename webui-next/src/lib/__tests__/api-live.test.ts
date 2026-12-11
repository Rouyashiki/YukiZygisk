import assert from "node:assert/strict";
import { test } from "vitest";

type Reply = [number, string, string];

let reply: Reply = [0, "", ""];
const commands: string[] = [];
const callbacks = globalThis as unknown as Record<
  string,
  (errno: number, stdout: string, stderr: string) => void
>;

globalThis.ksu = {
  exec(command, _options, callback) {
    commands.push(command);
    callbacks[callback](...reply);
  },
};

const { api, getRuntimeMode } = await import("../api");

test("host mode is selected when the WebUI bridge exists", () => {
  assert.equal(getRuntimeMode(), "live");
});

test("status normalization follows the yzctl exit code", async () => {
  const error = "cannot open YukiZygisk kernel control session: No such device";
  const policy = { supported: false, reboot_required: true };

  reply = [1, JSON.stringify({ kernel_alive: false, policy, error }), `yzctl: ${error}`];
  let status = await api.getStatus();
  assert.equal(status.available, false);
  assert.equal(status.late_load_pending, false);
  assert.equal(status.error, error);
  assert.deepEqual(status.policy, policy);

  reply = [1, JSON.stringify({ late_load: true, late_load_pending: true, error }), error];
  assert.equal((await api.getStatus()).late_load_pending, false);

  reply = [0, JSON.stringify({ kernel_alive: false, late_load: true, late_load_pending: true, policy }), ""];
  status = await api.getStatus();
  assert.equal(status.late_load_pending, true);
  assert.equal(status.error, "");
  assert.deepEqual(status.policy, policy);

  const prepareError = "boot policy preparation failed: Operation not permitted";
  reply = [
    1,
    JSON.stringify({
      late_load: true,
      late_load_pending: true,
      late_load_error: prepareError,
      error: prepareError,
      policy,
    }),
    prepareError,
  ];
  const blockedBoot = await api.getStatus();
  assert.equal(blockedBoot.late_load_pending, true);
  assert.equal(blockedBoot.late_load_error, prepareError);

  for (const [stdout, stderr] of [
    ["", "legacy status error"],
    ["legacy status error", ""],
  ]) {
    reply = [1, stdout, stderr];
    const legacy = await api.getStatus();
    assert.equal(legacy.available, false);
    assert.equal(legacy.error, "legacy status error");
  }

  reply = [0, "invalid JSON", ""];
  assert.match((await api.getStatus()).error, /invalid status JSON/);

  reply = [
    0,
    JSON.stringify({ kernel_alive: true, native_modules_disabled: true, policy: { reboot_required: false } }),
    "",
  ];
  status = await api.getStatus();
  assert.equal(status.available, true);
  assert.equal(status.native_modules_disabled, true);
  assert.equal(status.policy?.reboot_required, false);
});

test("module deployment follows the loaded kernel module", async () => {
  for (const [stdout, expected] of [
    ["lkm\n", "lkm"],
    ["builtin\n", "builtin"],
    ["unknown\n", "unknown"],
    ["", "unknown"],
  ] as const) {
    reply = [0, stdout, ""];
    assert.equal(await api.getModuleDeployment(), expected);
  }
  assert.match(commands.at(-1) ?? "", /\/proc\/modules/);

  reply = [1, "", "denied"];
  assert.equal(await api.getModuleDeployment(), "unknown");
});

test("configuration and reload go through yzctl with quoted arguments", async () => {
  reply = [0, JSON.stringify({ denylist_mode: 2 }), ""];
  const saved = await api.saveConfig({ denylist_mode: 2 });
  assert.equal(saved.denylist_mode, 2);
  assert.equal(
    commands.at(-2),
    "'/data/adb/modules/yukizygisk/bin/yzctl' 'config' 'set' 'denylist_mode' '2'",
  );

  reply = [1, "", "kernel reload failed"];
  await assert.rejects(api.reload(), /kernel reload failed/);

  reply = [1, "", "failed to read yzconfig.json"];
  await assert.rejects(api.loadConfig(), /failed to read yzconfig.json/);
});
