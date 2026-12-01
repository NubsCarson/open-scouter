import { getAgentLink, getHermesSkillLink, type AgentId, type Platform } from "agent-deeplinks";
import { AgentIcon, AgentLink } from "agent-deeplinks/react";
import { Badge, Button, cn } from "@repo/ui";
import type { PairingCodeResponseDto } from "@open-scouter/core";
import type { WorkspaceState } from "../../gen/web.effect.vibe";
import { buildSkillPrompt } from "../workspace-actions.ts";
import type { WorkspaceNotice } from "../workspace-controller.ts";

const AGENT_TARGETS: readonly {
  readonly id: AgentId;
  readonly label: string;
  readonly platform: Platform;
  readonly mode: "prompt" | "hermes-skill";
  readonly monochromeDark?: boolean;
}[] = [
  { id: "antigravity", label: "Antigravity", platform: "desktop", mode: "prompt" },
  { id: "codex", label: "Codex", platform: "desktop", mode: "prompt", monochromeDark: true },
  { id: "claude-code", label: "Claude Code", platform: "desktop", mode: "prompt" },
  { id: "chatgpt", label: "ChatGPT", platform: "web", mode: "prompt", monochromeDark: true },
  { id: "claude", label: "Claude", platform: "desktop", mode: "prompt" },
  { id: "cursor", label: "Cursor", platform: "desktop", mode: "prompt", monochromeDark: true },
  { id: "openclaw", label: "OpenClaw", platform: "desktop", mode: "prompt" },
  { id: "hermes", label: "Hermes", platform: "desktop", mode: "hermes-skill", monochromeDark: true },
];

export interface AgentConnectHeroProps {
  readonly origin: string;
  readonly specState: WorkspaceState;
  readonly pairingCode: PairingCodeResponseDto | null;
  readonly notice: WorkspaceNotice | null;
  readonly busy: boolean;
  readonly onCopyPrompt: () => void;
  readonly onChooseAgent: (label: string) => void;
  readonly onToggleTelegram: () => void;
  readonly onGeneratePairingCode: () => void;
  readonly onCopyPairingCommand: () => void;
  readonly onConfirmTelegramPaired: () => void;
}

export function AgentConnectHero({
  origin,
  specState,
  pairingCode,
  notice,
  busy,
  onCopyPrompt,
  onChooseAgent,
  onToggleTelegram,
  onGeneratePairingCode,
  onCopyPairingCommand,
  onConfirmTelegramPaired,
}: AgentConnectHeroProps) {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const skillUrl = `${cleanOrigin}/SKILL.md`;
  const prompt = buildSkillPrompt(cleanOrigin);
  const statusText =
    notice?.message ??
    (specState.telegramPaired
      ? "Telegram connected. Ask your agent for /price, /portfolio, or /quote."
      : "Agents research markets and draft swaps. Steward signs only after browser approval.");

  return (
    <section aria-label="Connect your agent" className="flex flex-col">
      <h1 className="text-3xl leading-tight font-semibold tracking-tight text-balance text-foreground sm:text-5xl">
        Your agent trades.{" "}
        <mark className="rounded-md bg-primary px-2 py-0.5 text-primary-foreground box-decoration-clone">
          Steward
        </mark>{" "}
        holds the keys.
      </h1>

      <p className="mt-4 max-w-xl text-base leading-relaxed text-muted-foreground">
        Research markets and draft Solana swaps from your agent. Approve transactions and spending limits here.
      </p>

      <div className="mt-8 flex flex-col items-stretch gap-2.5 rounded-xl border border-border bg-card p-2.5 sm:flex-row sm:items-center sm:gap-3 sm:py-2 sm:pr-2 sm:pl-4">
        <code className="min-w-0 flex-1 px-1.5 py-1 font-mono text-xs leading-relaxed break-words text-foreground select-all sm:px-0 sm:text-sm">
          {prompt}
        </code>
        <div className="flex shrink-0 items-center justify-end gap-2">
          <a
            href="/SKILL.md"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex h-9 items-center rounded-md border border-border bg-muted/60 px-2.5 font-mono text-xs text-muted-foreground transition-colors hover:border-primary hover:text-foreground"
          >
            /SKILL.md
          </a>
          <Button
            type="button"
            size="sm"
            variant={specState.skillCopied ? "secondary" : "primary"}
            className="h-9 min-w-20 font-medium"
            onClick={onCopyPrompt}
          >
            {specState.skillCopied ? "Copied" : "Copy"}
          </Button>
        </div>
      </div>

      <div aria-label="Launch an agent" className="mt-3.5 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {AGENT_TARGETS.map((target) => {
          const tileClass =
            "flex h-11 items-center justify-center gap-2 rounded-lg border border-border bg-card/70 px-3 text-xs font-medium text-foreground transition-colors hover:border-primary hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

          if (target.mode === "hermes-skill") {
            const href = getHermesSkillLink(skillUrl) ?? getAgentLink("hermes", "desktop") ?? undefined;
            return (
              <a
                key={target.id}
                href={href}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={`Launch ${target.label} with Open Scouter skill`}
                className={tileClass}
                onClick={() => onChooseAgent(target.label)}
              >
                <AgentIcon
                  agent={target.id}
                  width={16}
                  height={16}
                  className={cn(target.monochromeDark && "dark:invert")}
                />
                <span className="truncate">{target.label}</span>
              </a>
            );
          }

          return (
            <AgentLink
              key={target.id}
              agent={target.id}
              platform={target.platform}
              options={{ prompt }}
              target="_blank"
              rel="noopener noreferrer"
              aria-label={`Launch ${target.label} with Open Scouter skill`}
              className={tileClass}
              onClick={() => onChooseAgent(target.label)}
            >
              <AgentIcon
                agent={target.id}
                width={16}
                height={16}
                className={cn(target.monochromeDark && "dark:invert")}
              />
              <span className="truncate">{target.label}</span>
            </AgentLink>
          );
        })}
      </div>

      <div className="mt-7 flex flex-wrap items-center gap-3">
        <Button
          type="button"
          variant="outline"
          className="text-foreground"
          disabled={busy || specState.approvalInFlight}
          aria-expanded={specState.telegramPanelOpen}
          onClick={onToggleTelegram}
        >
          {specState.telegramPanelOpen ? "Hide Telegram Pairing" : "Connect Telegram"}
        </Button>
        {specState.telegramPaired && (
          <Badge variant="outline" className="border-ok/40 text-ok">
            Telegram Connected
          </Badge>
        )}
      </div>

      {specState.telegramPanelOpen && (
        <div className="mt-3 rounded-xl border border-border bg-card p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="text-sm font-medium text-foreground">Telegram Bot Pairing</p>
              <p className="text-xs text-muted-foreground">
                Generate a single-use 5-minute command and send it to your Open Scouter Telegram bot.
              </p>
            </div>
            {!specState.pairingCodeActive && (
              <Button
                type="button"
                size="sm"
                disabled={busy || specState.approvalInFlight}
                onClick={onGeneratePairingCode}
              >
                Generate /link code
              </Button>
            )}
          </div>

          {specState.pairingCodeActive && pairingCode && (
            <div className="mt-3 flex flex-col gap-2.5 rounded-lg border border-border bg-background/70 p-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <code className="font-mono text-sm font-semibold text-foreground select-all">
                  {pairingCode.command}
                </code>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  Expires {new Date(pairingCode.expires_at).toLocaleTimeString()} · Single-use
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="text-foreground"
                  onClick={onCopyPairingCommand}
                >
                  Copy
                </Button>
                <Button
                  type="button"
                  size="sm"
                  disabled={busy || specState.approvalInFlight}
                  onClick={onConfirmTelegramPaired}
                >
                  Confirm linked
                </Button>
              </div>
            </div>
          )}

          {specState.telegramPaired && !specState.pairingCodeActive && (
            <p className="mt-3 text-xs text-ok">
              Paired — run <code className="font-mono">/price</code>, <code className="font-mono">/portfolio</code>,{" "}
              <code className="font-mono">/quote</code>, or <code className="font-mono">/status</code> in Telegram.
            </p>
          )}
        </div>
      )}

      <p
        role="status"
        aria-live="polite"
        className={cn(
          "mt-4 min-h-5 text-sm",
          notice?.kind === "destructive"
            ? "text-destructive"
            : notice?.kind === "warn"
              ? "text-warn"
              : notice?.kind === "ok"
                ? "text-ok"
                : "text-muted-foreground",
        )}
      >
        {statusText}
      </p>
    </section>
  );
}
