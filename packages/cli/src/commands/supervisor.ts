import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { PGlite } from "@electric-sql/pglite";
import { FULL_BPS, OPEN_SCOUTER_VERSION } from "@open-scouter/core";
import { LocalChain, encodePubkeyAddress } from "@open-scouter/solana";
import { Effect } from "effect";
import { defineCommand } from "../runner.ts";
import { checkStatePermissions, verifyFixturesProvenance } from "./doctor.ts";

const SERVICE_NAME_RE = /^[a-z][a-z0-9-]*$/;
const ENV_EXPORT_PREFIX_RE = /^export\s+([A-Z_][A-Z0-9_]*)=(.+)$/;
const SAFE_UNQUOTED_ENV_VALUE_RE = /^[A-Za-z0-9_./:@+=-]+$/;
const BLOCKED_ENV_KEYS = new Set<string>([
  "PATH",
  "HOME",
  "NODE_OPTIONS",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "IFS",
  "SHELL",
  "ENV",
  "BASH_ENV",
]);
const MAX_READY_MARKER_SCAN_BYTES = 512 * 1024;

export interface ServiceHealthProbeConfig {
  readonly url: string;
  readonly expect: Readonly<Record<string, unknown>>;
  readonly token_file?: string;
}

export interface SupervisedServiceConfig {
  readonly name: string;
  readonly command: readonly string[];
  readonly cwd: string;
  readonly depends_on?: readonly string[];
  readonly env_file?: string;
  readonly env_keys?: readonly string[];
  readonly health?: ServiceHealthProbeConfig;
  readonly ready_marker?: string;
  readonly startup_grace?: number;
}

export interface ServiceRuntimeStatus {
  readonly pid: number | null;
  readonly ready: boolean;
  readonly running: boolean;
}

export interface RuntimeStatusSnapshot {
  readonly observed_at: number;
  readonly launch_agent: false;
  readonly services: Readonly<Record<string, ServiceRuntimeStatus>>;
}

interface ManagedChild {
  readonly child: ChildProcess;
  readonly logFd: number;
  readonly logOffset: number;
  readonly startedAt: number;
  failures: number;
  readyMarkerSeen: boolean;
  spawnFailed: boolean;
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error: unknown) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function parseSafeEnvExportLine(line: string): readonly [string, string] | null {
  const match = ENV_EXPORT_PREFIX_RE.exec(line);
  if (!match) return null;
  const key = match[1];
  const rawVal = match[2].trim();
  if (rawVal.length === 0 || rawVal.includes("\0") || rawVal.includes("\n") || rawVal.includes("\r")) {
    return null;
  }
  if (rawVal.startsWith("'") && rawVal.endsWith("'") && rawVal.length >= 2) {
    const inner = rawVal.slice(1, -1);
    return inner.includes("'") ? null : [key, inner];
  }
  if (rawVal.startsWith('"') && rawVal.endsWith('"') && rawVal.length >= 2) {
    const inner = rawVal.slice(1, -1);
    if (inner.includes("`") || inner.includes("$(") || /(?:^|[^\\])"/.test(inner)) {
      return null;
    }
    return [key, inner.replaceAll('\\"', '"').replaceAll("\\\\", "\\")];
  }
  if (!SAFE_UNQUOTED_ENV_VALUE_RE.test(rawVal)) {
    return null;
  }
  return [key, rawVal];
}

export function validateServiceConfigs(configs: readonly SupervisedServiceConfig[]): void {
  const seen: string[] = [];
  for (const service of configs) {
    if (!SERVICE_NAME_RE.test(service.name)) {
      throw new Error(`Invalid service name "${service.name}" (expected ^[a-z][a-z0-9-]*$).`);
    }
    if (seen.includes(service.name)) {
      throw new Error(`Duplicate service name "${service.name}".`);
    }
    for (const dep of service.depends_on ?? []) {
      if (!seen.includes(dep)) {
        throw new Error(`Dependency "${dep}" must precede service "${service.name}".`);
      }
    }
    if (!Array.isArray(service.command) || service.command.length === 0) {
      throw new Error(`Service "${service.name}" must declare a non-empty command array.`);
    }
    if (service.health) {
      let parsed: URL;
      try {
        parsed = new URL(service.health.url);
      } catch {
        throw new Error(`Service "${service.name}" has invalid health URL.`);
      }
      if (parsed.protocol !== "http:" || parsed.hostname !== "127.0.0.1") {
        throw new Error(`Service "${service.name}" health probe must use http://127.0.0.1 loopback.`);
      }
    }
    seen.push(service.name);
  }
}

export function buildServiceEnvironment(
  service: SupervisedServiceConfig,
  baseEnv: Readonly<Record<string, string | undefined>> = process.env,
): Record<string, string> {
  const env: Record<string, string> = {
    PATH: baseEnv.PATH ?? "",
    HOME: baseEnv.HOME ?? os.homedir(),
  };
  if (!service.env_file) return env;
  const stat = fs.lstatSync(service.env_file);
  if (!stat.isFile()) {
    throw new Error(`Service "${service.name}" env_file must be a regular non-symlink file.`);
  }
  if ((stat.mode & 0o077) !== 0) {
    throw new Error(`Service "${service.name}" env_file must have private permissions (0600).`);
  }
  const allowed = new Set(
    (service.env_keys ?? []).filter((key) => !BLOCKED_ENV_KEYS.has(key)),
  );
  const lines = fs.readFileSync(service.env_file, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const parsed = parseSafeEnvExportLine(line.trim());
    if (parsed && allowed.has(parsed[0])) {
      env[parsed[0]] = parsed[1];
    }
  }
  return env;
}

export async function probeLoopbackHealth(probe: ServiceHealthProbeConfig): Promise<boolean> {
  const parsed = new URL(probe.url);
  if (parsed.protocol !== "http:" || parsed.hostname !== "127.0.0.1") {
    return false;
  }
  const headers: Record<string, string> = { Accept: "application/json" };
  if (probe.token_file) {
    try {
      const tokenStat = fs.lstatSync(probe.token_file);
      if (tokenStat.isFile()) {
        headers.Authorization = `Bearer ${fs.readFileSync(probe.token_file, "utf8").trim()}`;
      }
    } catch {
      return false;
    }
  }
  try {
    const response = await fetch(probe.url, {
      headers,
      redirect: "error",
      signal: AbortSignal.timeout(2_000),
    });
    if (!response.ok) return false;
    const payload = (await response.json()) as Record<string, unknown>;
    return Object.entries(probe.expect).every(
      ([key, expected]) => Object.hasOwn(payload, key) && payload[key] === expected,
    );
  } catch {
    return false;
  }
}

function isLoopbackPortOccupied(port: number): Promise<boolean> {
  const socket = net.createConnection({ host: "127.0.0.1", port });
  const probe = Effect.promise<boolean>(
    () =>
      new Promise<boolean>((resolve) => {
        let settled = false;
        const finish = (occupied: boolean) => {
          if (settled) return;
          settled = true;
          socket.destroy();
          resolve(occupied);
        };
        socket.once("connect", () => finish(true));
        socket.once("error", () => finish(false));
      }),
  );
  return Effect.runPromise(
    Effect.race(probe, Effect.sleep("1 second").pipe(Effect.as(false))).pipe(
      Effect.ensuring(
        Effect.sync(() => {
          socket.destroy();
        }),
      ),
    ),
  );
}

function acquireSupervisorLock(stateDir: string): () => void {
  const lockPath = path.join(stateDir, "supervisor.lock");
  let fd: number;
  try {
    fd = fs.openSync(lockPath, "wx", 0o600);
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    let raw = "";
    try {
      raw = fs.readFileSync(lockPath, "utf8").trim();
    } catch (readErr: unknown) {
      if ((readErr as NodeJS.ErrnoException).code !== "ENOENT") throw readErr;
    }
    const existingPid = Number.parseInt(raw, 10);
    if (Number.isInteger(existingPid) && existingPid > 0 && isProcessAlive(existingPid)) {
      throw new Error(`Supervisor lock is already held by live PID ${existingPid}.`, { cause: error });
    }
    fs.rmSync(lockPath, { force: true });
    fd = fs.openSync(lockPath, "wx", 0o600);
  }
  try {
    fs.writeFileSync(fd, `${process.pid}\n`, "utf8");
  } catch (error: unknown) {
    try {
      fs.closeSync(fd);
    } finally {
      fs.rmSync(lockPath, { force: true });
    }
    throw error;
  }
  return () => {
    try {
      fs.closeSync(fd);
    } finally {
      fs.rmSync(lockPath, { force: true });
    }
  };
}

async function terminateProcessGroup(child: ChildProcess): Promise<void> {
  const pid = child.pid;
  if (!pid) return;
  try {
    process.kill(-pid, "SIGTERM");
  } catch {
    return;
  }
  for (let tick = 0; tick < 20; tick += 1) {
    if (child.exitCode !== null || child.signalCode !== null) return;
    await Effect.runPromise(Effect.sleep("100 millis"));
  }
  try {
    process.kill(-pid, "SIGKILL");
  } catch {
    return;
  }
}

function checkReadyMarker(stateDir: string, name: string, marker: string, offset: number): boolean {
  const logPath = path.join(stateDir, `${name}-supervised.log`);
  let fd: number;
  try {
    fd = fs.openSync(logPath, "r");
  } catch {
    return false;
  }
  try {
    const fileSize = fs.fstatSync(fd).size;
    if (fileSize <= offset) return false;
    const available = fileSize - offset;
    const toRead = Math.min(available, MAX_READY_MARKER_SCAN_BYTES);
    const startByte = fileSize - toRead;
    const buffer = Buffer.allocUnsafe(toRead);
    const bytesRead = fs.readSync(fd, buffer, 0, toRead, startByte);
    return buffer.subarray(0, bytesRead).toString("utf8").includes(marker);
  } finally {
    fs.closeSync(fd);
  }
}

function writeStatusAtomic(stateDir: string, snapshot: RuntimeStatusSnapshot): void {
  const tmpPath = path.join(stateDir, "runtime-status.json.tmp");
  const finalPath = path.join(stateDir, "runtime-status.json");
  fs.writeFileSync(tmpPath, `${JSON.stringify(snapshot, null, 2)}\n`, { mode: 0o600 });
  fs.chmodSync(tmpPath, 0o600);
  fs.renameSync(tmpPath, finalPath);
}

export async function runSupervisor(options: {
  readonly stateDir: string;
  readonly dryRun?: boolean;
  readonly once?: boolean;
  readonly pollMs?: number;
  readonly maxTicks?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
}): Promise<RuntimeStatusSnapshot> {
  const resolvedState = path.resolve(options.stateDir);
  if (!fs.existsSync(resolvedState) || !fs.statSync(resolvedState).isDirectory()) {
    throw new Error(`Private state directory is required: ${resolvedState}`);
  }
  if ((fs.statSync(resolvedState).mode & 0o077) !== 0) {
    throw new Error(`State directory must be private (mode 0700): ${resolvedState}`);
  }
  const servicesPath = path.join(resolvedState, "services.json");
  if (!fs.existsSync(servicesPath)) {
    throw new Error(`Missing services.json in ${resolvedState}`);
  }
  const configs = JSON.parse(fs.readFileSync(servicesPath, "utf8")) as readonly SupervisedServiceConfig[];
  validateServiceConfigs(configs);

  if (options.dryRun) {
    const dryServices: Record<string, ServiceRuntimeStatus> = {};
    for (const svc of configs) {
      dryServices[svc.name] = { pid: null, ready: false, running: false };
    }
    return { observed_at: Date.now() / 1000, launch_agent: false, services: dryServices };
  }

  const releaseLock = acquireSupervisorLock(resolvedState);
  const children = new Map<string, ManagedChild>();
  let running = true;
  const onStop = () => {
    running = false;
  };
  process.on("SIGINT", onStop);
  process.on("SIGTERM", onStop);

  let lastSnapshot: RuntimeStatusSnapshot = {
    observed_at: Date.now() / 1000,
    launch_agent: false,
    services: {},
  };

  try {
    const limit = options.once ? 2 : options.maxTicks ?? Number.POSITIVE_INFINITY;
    const pollMs = Math.max(50, options.pollMs ?? 250);
    for (let tick = 0; running && tick < limit; tick += 1) {
      const statuses: Record<string, ServiceRuntimeStatus> = {};
      for (const service of configs) {
        if (!running) break;
        let managed = children.get(service.name);
        let ready = false;
        if (
          managed &&
          !managed.spawnFailed &&
          managed.child.exitCode === null &&
          managed.child.signalCode === null
        ) {
          if (service.health) {
            ready = await probeLoopbackHealth(service.health);
          } else if (service.ready_marker) {
            if (!managed.readyMarkerSeen) {
              managed.readyMarkerSeen = checkReadyMarker(
                resolvedState,
                service.name,
                service.ready_marker,
                managed.logOffset,
              );
            }
            ready = managed.readyMarkerSeen;
          } else {
            ready = true;
          }
          managed.failures = ready ? 0 : managed.failures + 1;
          const graceMs = (service.startup_grace ?? 90) * 1000;
          if (managed.failures >= 3 && Date.now() - managed.startedAt > graceMs) {
            await terminateProcessGroup(managed.child);
            fs.closeSync(managed.logFd);
            children.delete(service.name);
            managed = undefined;
            ready = false;
          }
        } else if (managed) {
          await terminateProcessGroup(managed.child);
          fs.closeSync(managed.logFd);
          children.delete(service.name);
          managed = undefined;
        }

        if (!managed) {
          const depsReady = (service.depends_on ?? []).every((dep) => statuses[dep]?.ready === true);
          if (depsReady) {
            if (service.health) {
              const port = Number.parseInt(new URL(service.health.url).port, 10);
              if (port > 0 && (await isLoopbackPortOccupied(port))) {
                throw new Error(`Service "${service.name}" port ${port} is already owned by another process.`);
              }
            }
            const childEnv = buildServiceEnvironment(service, options.env);
            const logPath = path.join(resolvedState, `${service.name}-supervised.log`);
            const logFd = fs.openSync(logPath, "a", 0o600);
            const logOffset = fs.statSync(logPath).size;
            const [executable, ...args] = service.command;
            let child: ChildProcess;
            try {
              child = spawn(executable, args, {
                cwd: service.cwd,
                env: childEnv,
                stdio: ["ignore", logFd, logFd],
                detached: true,
              });
            } catch (error: unknown) {
              fs.closeSync(logFd);
              throw error;
            }
            const spawnedManaged: ManagedChild = {
              child,
              logFd,
              logOffset,
              startedAt: Date.now(),
              failures: 0,
              readyMarkerSeen: false,
              spawnFailed: false,
            };
            child.on("error", () => {
              spawnedManaged.spawnFailed = true;
            });
            managed = spawnedManaged;
            children.set(service.name, managed);
          }
        }

        statuses[service.name] = {
          pid: managed?.child.pid ?? null,
          ready,
          running:
            managed !== undefined &&
            !managed.spawnFailed &&
            managed.child.exitCode === null &&
            managed.child.signalCode === null,
        };
      }

      lastSnapshot = {
        observed_at: Date.now() / 1000,
        launch_agent: false,
        services: statuses,
      };
      writeStatusAtomic(resolvedState, lastSnapshot);
      if (tick + 1 < limit && running) {
        await Effect.runPromise(Effect.sleep(`${pollMs} millis`));
      }
    }
    return lastSnapshot;
  } finally {
    process.off("SIGINT", onStop);
    process.off("SIGTERM", onStop);
    for (const service of [...configs].reverse()) {
      const managed = children.get(service.name);
      if (managed) {
        await terminateProcessGroup(managed.child);
        fs.closeSync(managed.logFd);
        children.delete(service.name);
      }
    }
    releaseLock();
  }
}

function listWorkspacePackages(rootDir: string): readonly { readonly name: string; readonly path: string }[] {
  const results: { readonly name: string; readonly path: string }[] = [];
  for (const parent of ["apps", "packages"]) {
    const dir = path.join(rootDir, parent);
    if (!fs.existsSync(dir)) continue;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const pkgPath = path.join(dir, entry.name, "package.json");
      if (!fs.existsSync(pkgPath)) continue;
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { readonly name?: string };
      results.push({ name: pkg.name ?? entry.name, path: `${parent}/${entry.name}` });
    }
  }
  return results.sort((a, b) => a.path.localeCompare(b.path));
}

function listSpecFiles(rootDir: string): readonly string[] {
  const specRoot = path.join(rootDir, "spec");
  if (!fs.existsSync(specRoot)) return [];
  const specs: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".md")) specs.push(path.relative(rootDir, full).split(path.sep).join("/"));
    }
  };
  walk(specRoot);
  return specs.sort();
}

export const upCommand = defineCommand({
  name: "up",
  summary: "Manual foreground local supervisor with strict env_keys allowlist and process-group cleanup (no LaunchAgent)",
  usage: "pnpm cli up --state <dir> [--dry-run] [--once] [--poll-ms <ms>] [--json]",
  flags: {
    state: { kind: "string", description: "Private state directory containing services.json" },
    "dry-run": { kind: "boolean", description: "Validate services.json, dependency order, and loopback health URLs without spawning" },
    once: { kind: "boolean", description: "Run a single supervision lifecycle check and shut down cleanly" },
    "poll-ms": { kind: "string", description: "Health polling interval in milliseconds (default 250)" },
  },
  run: async ({ flags }, ctx) => {
    if (!flags.state) {
      return { ok: false, message: "Missing required --state <dir> option.", exitCode: 2 };
    }
    const pollMs = flags["poll-ms"] ? Number.parseInt(flags["poll-ms"], 10) : 250;
    if (!Number.isFinite(pollMs) || pollMs <= 0) {
      return { ok: false, message: "--poll-ms must be a positive integer.", exitCode: 2 };
    }
    const snapshot = await runSupervisor({
      stateDir: path.resolve(ctx.cwd, flags.state),
      dryRun: flags["dry-run"],
      once: flags.once,
      pollMs,
      env: ctx.env,
    });
    return {
      ok: true,
      data: snapshot,
      lines: [
        `Supervisor ${flags["dry-run"] ? "validated" : "completed"} (${Object.keys(snapshot.services).length} service(s), LaunchAgent=false).`,
      ],
    };
  },
});

export const statusCommand = defineCommand({
  name: "status",
  summary: "Inspect Open Scouter workspace packages, specs, and optional local supervised state",
  usage: "pnpm cli status [--state <dir>] [--json]",
  flags: {
    state: { kind: "string", description: "Optional state directory to inspect runtime-status.json and probes" },
  },
  run: async ({ flags }, ctx) => {
    const packages = listWorkspacePackages(ctx.rootDir);
    const specs = listSpecFiles(ctx.rootDir);
    const fixtures = verifyFixturesProvenance(ctx.rootDir);
    let stateReport: Record<string, unknown> | null = null;
    if (flags.state) {
      const resolvedState = path.resolve(ctx.cwd, flags.state);
      const perms = checkStatePermissions(resolvedState);
      const statusFile = path.join(resolvedState, "runtime-status.json");
      const servicesFile = path.join(resolvedState, "services.json");
      const manifestFile = path.join(resolvedState, "migration-manifest.json");
      const runtimeStatus = fs.existsSync(statusFile)
        ? (JSON.parse(fs.readFileSync(statusFile, "utf8")) as RuntimeStatusSnapshot)
        : null;
      const probeResults: Record<string, boolean> = {};
      if (fs.existsSync(servicesFile)) {
        const services = JSON.parse(fs.readFileSync(servicesFile, "utf8")) as readonly SupervisedServiceConfig[];
        for (const svc of services) {
          if (svc.health) {
            probeResults[svc.name] = await probeLoopbackHealth(svc.health);
          }
        }
      }
      stateReport = {
        stateDir: resolvedState,
        permissionsOk: perms.ok,
        permissionsDetail: perms.detail,
        hasMigrationManifest: fs.existsSync(manifestFile),
        runtimeStatus,
        healthProbes: probeResults,
      };
    }
    const data = {
      name: "open-scouter",
      version: OPEN_SCOUTER_VERSION,
      launchAgent: false,
      packages,
      specs,
      fixtures,
      state: stateReport,
    };
    return {
      ok: true,
      data,
      lines: [
        `Open Scouter v${OPEN_SCOUTER_VERSION} · ${packages.length} packages · ${specs.length} specs`,
        `Fixtures: ${fixtures.detail}`,
      ],
    };
  },
});

interface FixtureBuildFile {
  readonly build: {
    readonly inAmount: string;
    readonly outAmount: string;
    readonly otherAmountThreshold: string;
    readonly slippageBps: number;
    readonly swapMode: string;
    readonly routePlan: readonly { readonly bps: number }[];
  };
}

async function verifyFixtureBuildFile(rootDir: string, direction: "sol-to-usdc" | "usdc-to-sol") {
  const fixturesDir = path.join(rootDir, "fixtures");
  const filePath = path.join(fixturesDir, `${direction}-local-result.json`);
  const parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as FixtureBuildFile;
  const { build } = parsed;
  const bpsSum = build.routePlan.reduce((sum, leg) => sum + leg.bps, 0);
  const quoted = BigInt(build.outAmount);
  const expectedMin = (quoted * BigInt(FULL_BPS - build.slippageBps) + BigInt(FULL_BPS - 1)) / BigInt(FULL_BPS);
  const thresholdMatchesCeil = BigInt(build.otherAmountThreshold) === expectedMin;

  const { publicKey } = crypto.generateKeyPairSync("ed25519");
  const rawPub = new Uint8Array(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
  const ephemeralSigner = encodePubkeyAddress(rawPub);
  const chain = await LocalChain.create(direction, { fixturesDir });
  let simulatedOutput: string;
  let litesvmOk: boolean;
  try {
    const compiled = await chain.compileAndSimulate(ephemeralSigner);
    simulatedOutput = compiled.simulation.output;
    litesvmOk = BigInt(simulatedOutput) >= chain.quote.minimumOutput;
  } finally {
    chain.close();
  }

  return {
    direction,
    inAmount: build.inAmount,
    outAmount: build.outAmount,
    minimumOutput: build.otherAmountThreshold,
    simulatedOutput,
    litesvmOk,
    slippageBps: build.slippageBps,
    legs: build.routePlan.length,
    bpsSum,
    valid: build.swapMode === "ExactIn" && bpsSum === FULL_BPS && thresholdMatchesCeil && litesvmOk,
  };
}

export const rehearseCommand = defineCommand({
  name: "rehearse",
  summary: "Run non-destructive OB-02 fixture, LiteSVM simulation, storage, and optional supervisor rehearsal checks",
  usage: "pnpm cli rehearse [--state <dir>] [--direction sol-to-usdc|usdc-to-sol] [--json]",
  flags: {
    state: { kind: "string", description: "Optional state directory to validate services.json and private permissions" },
    direction: { kind: "string", description: "Fixture direction to verify (sol-to-usdc, usdc-to-sol, or both)" },
  },
  run: async ({ flags }, ctx) => {
    if (
      flags.direction !== undefined &&
      flags.direction !== "sol-to-usdc" &&
      flags.direction !== "usdc-to-sol" &&
      flags.direction !== "both"
    ) {
      return {
        ok: false,
        message: '--direction must be "sol-to-usdc", "usdc-to-sol", or "both".',
        exitCode: 2,
      };
    }
    const provenance = verifyFixturesProvenance(ctx.rootDir);
    const directions: readonly ("sol-to-usdc" | "usdc-to-sol")[] =
      flags.direction === "sol-to-usdc"
        ? ["sol-to-usdc"]
        : flags.direction === "usdc-to-sol"
          ? ["usdc-to-sol"]
          : ["sol-to-usdc", "usdc-to-sol"];
    const fixtureChecks = [];
    for (const dir of directions) {
      fixtureChecks.push(await verifyFixtureBuildFile(ctx.rootDir, dir));
    }

    const sqliteDb = new DatabaseSync(":memory:");
    const sqliteOk = (sqliteDb.prepare("SELECT 1 AS ok").get() as { readonly ok?: number })?.ok === 1;
    sqliteDb.close();

    const pg = new PGlite();
    let pgliteOk: boolean;
    try {
      const res = await pg.query<{ readonly ok: number }>("SELECT 1 AS ok");
      pgliteOk = res.rows[0]?.ok === 1;
    } finally {
      await pg.close();
    }

    let stateValidation: { readonly ok: boolean; readonly serviceCount: number; readonly detail: string } | null = null;
    if (flags.state) {
      const resolvedState = path.resolve(ctx.cwd, flags.state);
      const perms = checkStatePermissions(resolvedState);
      const servicesFile = path.join(resolvedState, "services.json");
      let serviceCount = 0;
      if (fs.existsSync(servicesFile)) {
        const services = JSON.parse(fs.readFileSync(servicesFile, "utf8")) as readonly SupervisedServiceConfig[];
        validateServiceConfigs(services);
        serviceCount = services.length;
      }
      stateValidation = { ok: perms.ok, serviceCount, detail: perms.detail };
    }

    const ok =
      provenance.ok &&
      fixtureChecks.every((item) => item.valid) &&
      sqliteOk &&
      pgliteOk &&
      (stateValidation === null || stateValidation.ok);

    const data = {
      ok,
      provenance,
      fixtures: fixtureChecks,
      sqliteOk,
      pgliteOk,
      stateValidation,
    };
    if (!ok) {
      const failureLines = [
        `[${provenance.ok ? "ok" : "fail"}] provenance: ${provenance.detail}`,
        ...fixtureChecks.map(
          (f) => `[${f.valid ? "ok" : "fail"}] fixture(${f.direction}): ${f.valid ? `min ${f.minimumOutput}` : "invalid"}`,
        ),
        `[${sqliteOk ? "ok" : "fail"}] node:sqlite`,
        `[${pgliteOk ? "ok" : "fail"}] pglite`,
        ...(stateValidation
          ? [`[${stateValidation.ok ? "ok" : "fail"}] state: ${stateValidation.detail}`]
          : []),
      ];
      return {
        ok: false,
        message: "One or more rehearsal checks failed.",
        data,
        lines: failureLines,
        exitCode: 1,
      };
    }
    return {
      ok: true,
      data,
      lines: [
        `Rehearsal passed: ${fixtureChecks.map((f) => `${f.direction} (min ${f.minimumOutput})`).join(", ")}`,
      ],
    };
  },
});
