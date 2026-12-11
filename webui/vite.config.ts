import { execFileSync } from "node:child_process";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import vue from "@vitejs/plugin-vue";
import { loadEnv } from "vite";
import { defineConfig, type Plugin } from "vitest/config";

const REPOSITORY = "Rouyashiki/YukiZygisk";
const CONTRIBUTORS_FILE = "public/contributors.json";
const AVATAR_DIR = "public/avatars";
const AVATAR_SIZE = 200;

interface GithubContributor {
  login: string;
  avatar_url: string;
  html_url: string;
  type: string;
}

interface WallContributor {
  login: string;
  profileUrl: string;
  avatar: string;
}

async function github(token: string | undefined, path: string): Promise<Response> {
  return fetch(`https://api.github.com${path}`, {
    headers: {
      Accept: "application/vnd.github+json",
      "User-Agent": "YukiZygisk-WebUI",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
}

async function fetchContributors(token: string | undefined): Promise<GithubContributor[]> {
  const contributors: GithubContributor[] = [];
  for (let page = 1; page <= 10; page += 1) {
    const response = await github(
      token,
      `/repos/${REPOSITORY}/contributors?per_page=100&page=${page}&anon=0`,
    );
    if (!response.ok) {
      throw new Error(
        `GitHub contributors request failed (${response.status}). Set GITHUB_TOKEN to raise the API limit.`,
      );
    }
    const batch = (await response.json()) as GithubContributor[];
    contributors.push(...batch);
    if (batch.length < 100) break;
  }
  return contributors.filter(
    (contributor) => contributor.type !== "Bot" && !contributor.login.endsWith("[bot]"),
  );
}

function avatarUrl(contributor: GithubContributor): string {
  const separator = contributor.avatar_url.includes("?") ? "&" : "?";
  return `${contributor.avatar_url}${separator}s=${AVATAR_SIZE}`;
}

function localGithubToken(): string | undefined {
  if (process.env.CI) return undefined;
  try {
    return (
      execFileSync("gh", ["auth", "token"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      }).trim() || undefined
    );
  } catch {
    return undefined;
  }
}

function contributorsDev(token: string | undefined): Plugin {
  let cached: { at: number; data: WallContributor[] } | undefined;
  let loading: Promise<WallContributor[]> | undefined;

  const load = (): Promise<WallContributor[]> => {
    if (cached && Date.now() - cached.at < 60_000) return Promise.resolve(cached.data);
    if (!loading) {
      loading = fetchContributors(token)
        .then((contributors) =>
          contributors.map((contributor) => ({
            login: contributor.login,
            profileUrl: contributor.html_url,
            avatar: avatarUrl(contributor),
          })),
        )
        .then((data) => {
          cached = { at: Date.now(), data };
          return data;
        })
        .finally(() => {
          loading = undefined;
        });
    }
    return loading;
  };

  return {
    name: "contributors-dev",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use("/contributors.json", async (_request, response) => {
        response.setHeader("Content-Type", "application/json");
        response.setHeader("Cache-Control", "no-store");
        try {
          response.end(JSON.stringify(await load()));
        } catch (error) {
          try {
            response.end(await readFile(CONTRIBUTORS_FILE, "utf8"));
          } catch {
            response.statusCode = 502;
            response.end(JSON.stringify({ error: error instanceof Error ? error.message : String(error) }));
          }
        }
      });
    },
  };
}

function contributorsBuild(token: string | undefined): Plugin {
  return {
    name: "contributors-build",
    apply: "build",
    async buildStart() {
      const contributors = await fetchContributors(token);
      await rm(AVATAR_DIR, { recursive: true, force: true });
      await mkdir(AVATAR_DIR, { recursive: true });
      const data: WallContributor[] = [];
      for (const contributor of contributors) {
        const response = await fetch(avatarUrl(contributor), {
          headers: { "User-Agent": "YukiZygisk-WebUI" },
        });
        if (!response.ok) {
          throw new Error(`Avatar request failed for ${contributor.login} (${response.status}).`);
        }
        const mime = response.headers.get("content-type") ?? "";
        const extension = mime.includes("png") ? "png" : mime.includes("webp") ? "webp" : "jpg";
        const file = `${contributor.login}.${extension}`;
        await writeFile(join(AVATAR_DIR, file), new Uint8Array(await response.arrayBuffer()));
        data.push({
          login: contributor.login,
          profileUrl: contributor.html_url,
          avatar: `./avatars/${encodeURIComponent(file)}`,
        });
      }
      await writeFile(CONTRIBUTORS_FILE, `${JSON.stringify(data, null, 2)}\n`);
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const token =
    env.GITHUB_TOKEN ||
    env.GH_TOKEN ||
    process.env.GITHUB_TOKEN ||
    process.env.GH_TOKEN ||
    localGithubToken();
  return {
    base: "./",
    plugins: [
      vue({
        template: { compilerOptions: { isCustomElement: (tag) => tag.startsWith("md-") } },
      }),
      contributorsDev(token),
      contributorsBuild(token),
    ],
    build: { target: "es2020", outDir: "../build/webui", emptyOutDir: true },
    test: {
      include: ["src/**/*.test.ts"],
      server: { deps: { inline: ["@material/material-color-utilities"] } },
    },
  };
});
