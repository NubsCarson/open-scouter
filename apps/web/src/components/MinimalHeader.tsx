import { Button } from "@repo/ui";
import type { AgentWalletResponseDto, WalletAddress } from "@open-scouter/core";
import type { WorkspaceState } from "../../gen/web.effect.vibe";
import { shortAddress } from "../crypto.ts";
import type { ConnectionMode } from "../workspace-controller.ts";

export interface MinimalHeaderProps {
  readonly specState: WorkspaceState;
  readonly connectionMode: ConnectionMode;
  readonly ownerWallet: WalletAddress | null;
  readonly stewardWallet: AgentWalletResponseDto | null;
  readonly canAuthenticate: boolean;
  readonly canProvision: boolean;
  readonly canToggleGuardrails: boolean;
  readonly canSignOut: boolean;
  readonly theme: "dark" | "light";
  readonly busy: boolean;
  readonly onConnect: () => void;
  readonly onOpenGuardrails: () => void;
  readonly onSignOutAccount: () => void;
  readonly onToggleTheme: () => void;
}

export function MinimalHeader({
  specState,
  connectionMode,
  ownerWallet,
  stewardWallet,
  canAuthenticate,
  canProvision,
  canToggleGuardrails,
  canSignOut,
  theme,
  busy,
  onConnect,
  onOpenGuardrails,
  onSignOutAccount,
  onToggleTheme,
}: MinimalHeaderProps) {
  const modeLabel = connectionMode === "live" ? "Live Quote" : "Offline Fixture";

  return (
    <header className="border-b border-border/80 bg-background/95">
      <div className="mx-auto flex h-16 w-full max-w-3xl items-center justify-between gap-3 px-5 sm:px-8">
        <div className="flex min-w-0 items-center gap-2.5">
          <a href="/" className="flex items-center gap-2 font-semibold tracking-tight text-foreground">
            <span aria-hidden className="inline-block size-2.5 shrink-0 rounded-sm bg-primary" />
            <span className="truncate">Open Scouter</span>
          </a>
          <output
            aria-label="Custody mode"
            className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-border bg-muted/60 px-2.5 py-0.5 font-mono text-xs text-muted-foreground"
          >
            <span>Steward-Only</span>
            <span aria-hidden className="hidden sm:inline">
              ·
            </span>
            <span className="hidden sm:inline">{modeLabel}</span>
          </output>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {specState.walletProvisioned && stewardWallet ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="font-mono text-xs"
              disabled={busy || !canToggleGuardrails}
              onClick={onOpenGuardrails}
            >
              Steward {shortAddress(stewardWallet.signer)}
            </Button>
          ) : specState.ownerAuthenticated && ownerWallet ? (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy || !canProvision}
              onClick={onConnect}
            >
              Setup Steward
            </Button>
          ) : (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy || specState.approvalInFlight || !canAuthenticate}
              onClick={onConnect}
            >
              Connect
            </Button>
          )}

          {specState.accountStatus === "AccountSignedIn" && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground hover:text-foreground"
              disabled={busy || !canSignOut}
              onClick={onSignOutAccount}
            >
              Sign out
            </Button>
          )}

          <Button
            type="button"
            variant="ghost"
            size="sm"
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            onClick={onToggleTheme}
          >
            {theme === "dark" ? "Light" : "Dark"}
          </Button>
        </div>
      </div>
    </header>
  );
}
