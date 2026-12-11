/* SPDX-License-Identifier: MIT */
/*
 * YukiZygisk - WebUI X host bridge.
 *
 * Derived from KOWX712/ksu-webui-demo and Kagami's static WebUI bridge.
 *
 * License: MIT
 *
 * Authors: KOWX712 and Rouyashiki Developers
 */

export interface ExecResult {
  errno: number;
  stdout: string;
  stderr: string;
}

export interface ExecError extends Error {
  code?: string;
}

interface KsuBridge {
  exec(command: string, options: string, callback: string): void;
  enableEdgeToEdge?(enabled: boolean): void;
  enableInsets?(enabled: boolean): void;
  fullScreen?(enabled: boolean): void;
  toast?(message: string): void;
  openExternal?(url: string): void;
}

interface KsuDownloadBridge {
  openExternal?(url: string): void;
}

declare global {
  var ksu: KsuBridge | undefined;
  var ksu_download: KsuDownloadBridge | undefined;
}

const store = globalThis as unknown as Record<string, unknown>;
let callbackCounter = 0;

function host(): KsuBridge | undefined {
  return globalThis.ksu;
}

function uniqueName(prefix: string): string {
  callbackCounter += 1;
  return `${prefix}_callback_${Date.now()}_${callbackCounter}`;
}

export function hasKernelSU(): boolean {
  return typeof globalThis.ksu !== "undefined";
}

export function exec(
  command: string,
  options: Record<string, unknown> = {},
  timeoutMs = 15000,
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    const bridge = host();
    if (!bridge) {
      resolve({ errno: 1, stdout: "", stderr: "ksu is not defined" });
      return;
    }

    const callbackName = uniqueName("exec");
    const timeout = setTimeout(() => {
      delete store[callbackName];
      const error: ExecError = new Error("The WebUI host did not respond in time");
      error.code = "ETIMEDOUT";
      reject(error);
    }, timeoutMs);

    store[callbackName] = (errno: number, stdout: string, stderr: string) => {
      clearTimeout(timeout);
      delete store[callbackName];
      resolve({ errno, stdout, stderr });
    };

    try {
      bridge.exec(command, JSON.stringify(options), callbackName);
    } catch (error) {
      clearTimeout(timeout);
      delete store[callbackName];
      reject(error);
    }
  });
}

export async function enableEdgeToEdge(enabled = true): Promise<boolean> {
  const bridge = host();
  if (!bridge) return false;
  if (typeof bridge.enableEdgeToEdge === "function") {
    bridge.enableEdgeToEdge(enabled);
    return true;
  }
  if (typeof bridge.enableInsets === "function") {
    bridge.enableInsets(enabled);
    return true;
  }
  return false;
}

export function setFullScreen(enabled = true): boolean {
  const bridge = host();
  if (!bridge || typeof bridge.fullScreen !== "function") return false;
  bridge.fullScreen(enabled);
  return true;
}

export function toast(message: string): void {
  const bridge = host();
  if (bridge && typeof bridge.toast === "function") {
    bridge.toast(String(message));
    return;
  }
  console.log(`[toast] ${message}`);
}

export function openExternal(url: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;

  const download = globalThis.ksu_download;
  if (download && typeof download.openExternal === "function") {
    download.openExternal(parsed.href);
    return true;
  }

  const bridge = host();
  if (bridge && typeof bridge.openExternal === "function") {
    bridge.openExternal(parsed.href);
    return true;
  }

  return false;
}
