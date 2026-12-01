import type { RegisteredCommand } from "../runner.ts";
import { custodyCommand } from "./custody.ts";
import { doctorCommand } from "./doctor.ts";
import { marketCommand } from "./market.ts";
import { mcpCommand } from "./mcp.ts";
import { migrateCommand } from "./migrate.ts";
import { quoteCommand } from "./quote.ts";
import { serveCommand } from "./serve.ts";
import { rehearseCommand, statusCommand, upCommand } from "./supervisor.ts";

export const commands: readonly RegisteredCommand[] = [
  doctorCommand,
  migrateCommand,
  custodyCommand,
  serveCommand,
  marketCommand,
  mcpCommand,
  quoteCommand,
  upCommand,
  statusCommand,
  rehearseCommand,
];
