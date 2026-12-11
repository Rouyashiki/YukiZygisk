import assert from "node:assert/strict";
import { test } from "vitest";
import { api, getRuntimeMode, normalizeConfig, normalizeStatus } from "../api";

test("normalization keeps defaults and derives the zygote monitor", () => {
  assert.deepEqual(normalizeConfig({}), {
    yukilinker: true,
    anonymous_memory: true,
    disable_native_modules: false,
    fixed_sepolicy: false,
    denylist_mode: 0,
    dmesg_log: false,
    crash_protection: true,
  });
  assert.equal(normalizeConfig({ denylist_mode: 7 as never }).denylist_mode, 0);

  const derived = normalizeStatus({ zygotes: [{ pid: 1771, abi: "arm64-v8a" }] });
  assert.deepEqual(derived.zygote_monitor, [{ pid: 1771, abi: "arm64-v8a", state: "injected" }]);

  const explicit = normalizeStatus({ zygote_monitor: [] });
  assert.deepEqual(explicit.zygote_monitor, []);
});

test("mock backend answers status, config and metadata without a host", async () => {
  assert.equal(getRuntimeMode(), "mock");

  const status = await api.getStatus();
  assert.equal(status.available, true);
  assert.equal(status.modules.length, 2);
  assert.equal(status.zygote_monitor.length, 2);

  assert.equal((await api.loadConfig()).denylist_mode, 1);
  assert.equal((await api.saveConfig({ denylist_mode: 2 })).denylist_mode, 2);
  assert.equal((await api.loadConfig()).denylist_mode, 2);

  assert.equal((await api.getModuleMeta()).version, "v0.6.0-10075");
  assert.equal((await api.getSystemInfo()).selinux, "Enforcing");
  assert.equal(await api.reload(), true);
});
