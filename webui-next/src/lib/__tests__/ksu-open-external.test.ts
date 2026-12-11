import assert from "node:assert/strict";
import { afterEach, test } from "vitest";
import { openExternal } from "../ksu";

const store = globalThis as unknown as Record<string, unknown>;

afterEach(() => {
  store.ksu = undefined;
  store.ksu_download = undefined;
});

test("external links use the host download bridge", () => {
  const opened: string[] = [];
  store.ksu_download = { openExternal: (url: string) => opened.push(url) };
  assert.equal(openExternal("https://github.com/Anatdx"), true);
  assert.deepEqual(opened, ["https://github.com/Anatdx"]);
});

test("external links fall back to the host bridge", () => {
  const opened: string[] = [];
  store.ksu = {
    exec() {},
    openExternal: (url: string) => opened.push(url),
  };
  assert.equal(openExternal("https://github.com/5ec1cff"), true);
  assert.deepEqual(opened, ["https://github.com/5ec1cff"]);
});

test("external links stay in the page without a host bridge", () => {
  assert.equal(openExternal("https://github.com/0ctobot"), false);
});

test("non-http links are rejected", () => {
  const opened: string[] = [];
  store.ksu_download = { openExternal: (url: string) => opened.push(url) };
  assert.equal(openExternal("javascript:alert(1)"), false);
  assert.deepEqual(opened, []);
});
