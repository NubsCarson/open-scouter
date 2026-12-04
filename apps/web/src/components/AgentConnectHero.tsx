import { getAgentLink, getHermesSkillLink, type AgentId, type Platform } from "agent-deeplinks";
import antigravityIcon from "agent-deeplinks/icons/antigravity.svg";
import chatgptIcon from "agent-deeplinks/icons/chatgpt.svg";
import claudeCodeIcon from "agent-deeplinks/icons/claude-code.svg";
import claudeIcon from "agent-deeplinks/icons/claude.svg";
import codexIcon from "agent-deeplinks/icons/codex.svg";
import cursorIcon from "agent-deeplinks/icons/cursor.svg";
import hermesIcon from "agent-deeplinks/icons/hermes.svg";
import openclawIcon from "agent-deeplinks/icons/openclaw.svg";
import { Badge, Button, cn } from "@repo/ui";
import type { PairingCodeResponseDto } from "@open-scouter/core";
import type { WorkspaceState } from "../../gen/web.effect.vibe";
import { assertSafeAgentHref } from "../storage.ts";
import { buildSkillPrompt } from "../workspace-actions.ts";
import type { WorkspaceNotice } from "../workspace-controller.ts";

const AGENT_TARGETS: readonly {
  readonly id: AgentId;
  readonly label: string;
  readonly platform: Platform;
  readonly mode: "prompt" | "hermes-skill";
  readonly icon: string;
  readonly monochromeDark?: boolean;
}[] = [
  { id: "antigravity", label: "Antigravity", platform: "desktop", mode: "prompt", icon: antigravityIcon },
  { id: "codex", label: "Codex", platform: "desktop", mode: "prompt", icon: codexIcon, monochromeDark: true },
  { id: "claude-code", label: "Claude Code", platform: "desktop", mode: "prompt", icon: claudeCodeIcon },
  { id: "chatgpt", label: "ChatGPT", platform: "web", mode: "prompt", icon: chatgptIcon, monochromeDark: true },
  { id: "claude", label: "Claude", platform: "desktop", mode: "prompt", icon: claudeIcon },
  { id: "cursor", label: "Cursor", platform: "desktop", mode: "prompt", icon: cursorIcon, monochromeDark: true },
  { id: "openclaw", label: "OpenClaw", platform: "desktop", mode: "prompt", icon: openclawIcon },
  {
    id: "hermes",
    label: "Hermes",
    platform: "desktop",
    mode: "hermes-skill",
    icon: hermesIcon,
    monochromeDark: true,
  },
];

export interface AgentConnectHeroProps {
  readonly origin: string;
  readonly specState: WorkspaceState;
  readonly pairingCode: PairingCodeResponseDto | null;
  readonly notice: WorkspaceNotice | null;
  readonly canToggleTelegram: boolean;
  readonly canConfirmPaired: boolean;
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
  canToggleTelegram,
  canConfirmPaired,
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
  const statusText = notice?.message ?? "";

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
            className="inline-flex h-11 items-center rounded-md border border-border bg-muted/60 px-3 font-mono text-xs text-muted-foreground transition-colors motion-reduce:transition-none hover:border-primary hover:text-foreground sm:h-9 sm:px-2.5"
          >
            /SKILL.md
          </a>
          <Button
            type="button"
            size="sm"
            variant={specState.skillCopied ? "secondary" : "primary"}
            className="min-w-20 font-medium sm:h-9"
            onClick={onCopyPrompt}
          >
            {specState.skillCopied ? "Copied" : "Copy"}
          </Button>
        </div>
      </div>

      <div aria-label="Launch an agent" className="mt-3.5 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {AGENT_TARGETS.map((target) => {
          const rawHref =
            target.mode === "hermes-skill"
              ? (getHermesSkillLink(skillUrl) ?? getAgentLink("hermes", "desktop"))
              : getAgentLink(target.id, target.platform, { prompt });
          const safeHref = assertSafeAgentHref(rawHref);
          if (!safeHref) return null;

          return (
            <a
              key={target.id}
              href={safeHref}
              target="_blank"
              rel="noopener noreferrer"
              aria-label={`Launch ${target.label} with Open Scouter skill`}
              className="flex h-11 items-center justify-center gap-2 rounded-lg border border-border bg-card/70 px-3 text-xs font-medium text-foreground transition-colors motion-reduce:transition-none hover:border-primary hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              onClick={() => onChooseAgent(target.label)}
            >
              <img
                src={target.icon}
                alt=""
                width={16}
                height={16}
                loading="lazy"
                decoding="async"
                className={cn("size-4 shrink-0", target.monochromeDark && "dark:invert")}
              />
              <span className="truncate">{target.label}</span>
            </a>
          );
        })}
      </div>

      <div className="mt-7 flex flex-wrap items-center gap-3">
        <Button
          type="button"
          variant="outline"
          disabled={busy || !canToggleTelegram}
          aria-expanded={specState.telegramPanelOpen}
          onClick={onToggleTelegram}
        >
          {specState.telegramPanelOpen ? "Hide Telegram Pairing" : "Connect Telegram"}
        </Button>
        {specState.telegramPaired && (
          <Badge variant="ok">Telegram Connected</Badge>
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
                <Button type="button" size="sm" variant="outline" onClick={onCopyPairingCommand}>
                  Copy
                </Button>
                <Button
                  type="button"
                  size="sm"
                  disabled={busy || !canConfirmPaired}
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
