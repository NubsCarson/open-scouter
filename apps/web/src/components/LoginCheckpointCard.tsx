import { Badge, Button } from "@repo/ui";
import type { AccountInfoDto } from "@open-scouter/core";
import type { WorkspaceState } from "../../gen/web.effect.vibe";

export interface LoginCheckpointCardProps {
  readonly specState: WorkspaceState;
  readonly hasPendingLinkToken: boolean;
  readonly accountCode: string | null;
  readonly account: AccountInfoDto | null;
  readonly busy: boolean;
  readonly onBeginTelegramLogin: () => void;
  readonly onCheckTelegramApproval: () => void;
  readonly onSignOutAccount: () => void;
}

export function LoginCheckpointCard({
  specState,
  hasPendingLinkToken,
  accountCode,
  account,
  busy,
  onBeginTelegramLogin,
  onCheckTelegramApproval,
  onSignOutAccount,
}: LoginCheckpointCardProps) {
  const shouldShow =
    specState.activeSurface === "SurfaceLogin" ||
    hasPendingLinkToken ||
    specState.accountStatus !== "AccountSignedOut";

  if (!shouldShow) {
    return null;
  }

  if (specState.accountStatus === "AccountAwaitingApproval") {
    const displayedCode = accountCode ?? String(specState.accountCode).padStart(6, "0");
    return (
      <section aria-label="Telegram sign-in confirmation" className="mb-8 rounded-xl border border-border bg-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-foreground">Confirm Telegram Sign-In</h2>
          <Badge variant="outline">Awaiting Telegram Approval</Badge>
        </div>
        <p className="mt-2 text-sm text-muted-foreground">
          Match this 6-digit code in Telegram to finish binding this browser session. Zero auth cookies are set.
        </p>
        <div className="mt-4 inline-flex rounded-lg border border-border bg-background px-4 py-2.5">
          <output aria-label="Telegram confirmation code" className="font-mono text-3xl font-semibold tracking-widest tabular-nums text-foreground">
            {displayedCode}
          </output>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-2.5">
          <Button type="button" disabled={busy || specState.approvalInFlight} onClick={onCheckTelegramApproval}>
            Check Telegram approval
          </Button>
          <Button
            type="button"
            variant="outline"
            className="text-foreground"
            disabled={busy || specState.approvalInFlight}
            onClick={onSignOutAccount}
          >
            Cancel
          </Button>
        </div>
      </section>
    );
  }

  if (specState.accountStatus === "AccountSignedIn") {
    const displayName = account?.username ? `@${account.username}` : (account?.name ?? "Telegram user");
    return (
      <section aria-label="Signed-in Telegram session" className="mb-8 rounded-xl border border-border bg-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-medium text-foreground">Signed in as {displayName}</span>
            <Badge variant="default">Free local mode</Badge>
            <Badge variant="outline">Funding disabled</Badge>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="text-foreground"
            disabled={busy || specState.approvalInFlight}
            onClick={onSignOutAccount}
          >
            Sign out of this browser
          </Button>
        </div>
      </section>
    );
  }

  return (
    <section aria-label="Telegram login link captured" className="mb-8 rounded-xl border border-border bg-card p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold text-foreground">Telegram /login Link Ready</h2>
        <Badge variant="outline">Fragment Stripped</Badge>
      </div>
      <p className="mt-2 text-sm text-muted-foreground">
        Your single-use Telegram login token was stripped from the URL bar. Generate your 6-digit code to confirm sign-in.
      </p>
      <div className="mt-4">
        <Button type="button" disabled={busy || specState.approvalInFlight} onClick={onBeginTelegramLogin}>
          Send 6-digit code to Telegram
        </Button>
      </div>
    </section>
  );
}
