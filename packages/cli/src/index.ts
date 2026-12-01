import { commands } from "./commands/index.ts";
import { runCliWithCommands, type CliRunOptions } from "./runner.ts";

export { commands } from "./commands/index.ts";
export {
  custodyCommand,
  rewrapLedgerCustody,
  verifyLedgerCustody,
  type CustodyRewrapReport,
  type CustodyVerifyReport,
} from "./commands/custody.ts";
export {
  checkStatePermissions,
  doctorCommand,
  runDoctor,
  verifyFixturesProvenance,
  type DoctorCheckResult,
  type DoctorReport,
} from "./commands/doctor.ts";
export {
  createCliMarketResearchHandle,
  marketCommand,
  runMarketQuery,
  type CliMarketHandleOptions,
  type MarketQueryDeps,
  type MarketQueryOptions,
  type MarketQueryReport,
} from "./commands/market.ts";
export {
  MCP_PROTOCOL_VERSION,
  MCP_SERVER_NAME,
  OPEN_SCOUTER_MCP_TOOLS,
  describeMcpServer,
  handleMcpJsonLine,
  handleMcpJsonRpcRequest,
  mcpCommand,
  runMcpStdioLoop,
  type JsonRpcError,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpServerRuntime,
  type McpToolDefinition,
  type OpenScouterMcpToolName,
} from "./commands/mcp.ts";
export {
  REQUIRED_ENV_VAR_NAMES,
  REQUIRED_KEYCHAIN_ITEMS,
  migrateCommand,
  migrateStateDirectory,
  type ChainReplaySummary,
  type MigrateStateOptions,
  type MigrationManifest,
  type PgliteMigrationSummary,
  type SqliteMigrationSummary,
} from "./commands/migrate.ts";
export {
  parseCliNlSwapIntent,
  quoteCommand,
  runNlQuote,
  type CliNlQuoteReport,
  type CliSimulationVerificationSummary,
  type QuoteCommandDeps,
} from "./commands/quote.ts";
export {
  serveCommand,
  startComposedStack,
  type ComposedStackHandle,
  type ComposedStackOptions,
} from "./commands/serve.ts";
export {
  buildServiceEnvironment,
  probeLoopbackHealth,
  rehearseCommand,
  runSupervisor,
  statusCommand,
  upCommand,
  validateServiceConfigs,
  type RuntimeStatusSnapshot,
  type ServiceHealthProbeConfig,
  type ServiceRuntimeStatus,
  type SupervisedServiceConfig,
} from "./commands/supervisor.ts";
export {
  defineCommand,
  type CliContext,
  type CliIo,
  type CliRunOptions,
  type CommandResult,
  type CommandSpec,
  type FlagKind,
  type FlagSpec,
  type FlagSpecs,
  type FlagValues,
  type RegisteredCommand,
} from "./runner.ts";
export {
  createStewardWalletRecord,
  decodeStrictKdfSalt,
  rewrapStewardWalletRecord,
  verifyStewardWalletRecord,
  type StewardKeystoreContext,
} from "./steward-crypto.ts";

export function runCli(options: CliRunOptions): Promise<number> {
  return runCliWithCommands({
    ...options,
    commands: options.commands ?? commands,
  });
}
