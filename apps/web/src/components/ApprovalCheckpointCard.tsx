import { Alert, AlertDescription, AlertTitle, Badge, Button, Spinner } from "@repo/ui";
import type { PlanId, SwapPlanReviewDto } from "@open-scouter/core";
import type { WorkspaceState } from "../../gen/web.effect.vibe";
import { formatAssetAmount, formatLamportsInteger, shortAddress } from "../crypto.ts";
import type { DigestVerificationState } from "../workspace-controller.ts";

export interface ApprovalCheckpointCardProps {
  readonly specState: WorkspaceState;
  readonly requestedReviewId: PlanId | null;
  readonly review: SwapPlanReviewDto | null;
  readonly digestVerification: DigestVerificationState;
  readonly lastSubmissionKey: string | null;
  readonly canApprove: boolean;
  readonly canCancel: boolean;
  readonly busy: boolean;
  readonly onConnectAndLoadReview: () => void;
  readonly onApprove: () => void;
  readonly onCancel: () => void;
}

export function ApprovalCheckpointCard({
  specState,
  requestedReviewId,
  review,
  digestVerification,
  lastSubmissionKey,
  canApprove,
  canCancel,
  busy,
  onConnectAndLoadReview,
  onApprove,
  onCancel,
}: ApprovalCheckpointCardProps) {
  if (!specState.reviewLoaded && requestedReviewId) {
    return (
      <section
        aria-label="Pending swap approval"
        className="mb-8 rounded-xl border border-primary/50 bg-card p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-foreground">Pending Swap Review</h2>
          <Badge variant="outline" className="font-mono text-xs">
            {shortAddress(requestedReviewId)}
          </Badge>
        </div>
        <p className="mt-2 text-sm text-muted-foreground">
          Connect your browser owner session to fetch this Steward swap plan and verify its SHA-256 transaction digest.
        </p>
        <div className="mt-4">
          <Button type="button" disabled={busy} onClick={onConnectAndLoadReview}>
            Connect &amp; Verify Review
          </Button>
        </div>
      </section>
    );
  }

  if (specState.activeSurface !== "SurfaceApproval" || !specState.reviewLoaded || !review) {
    return null;
  }

  const digestMatches = digestVerification.status === "verified" && specState.reviewDigestMatches;

  return (
    <section
      aria-label="Steward swap approval"
      className="mb-8 rounded-xl border border-primary/50 bg-card p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-base font-semibold text-foreground">Approve Steward Swap</h2>
          <Badge variant="default" className="font-mono text-xs">
            Steward-Only
          </Badge>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {digestMatches ? (
            <Badge variant="outline" className="border-ok/40 text-ok">
              SHA-256 Verified
            </Badge>
          ) : (
            <Badge variant="destructive">Digest Mismatch</Badge>
          )}
          {specState.reviewExpired && <Badge variant="destructive">Expired</Badge>}
          {specState.walletFrozen && <Badge variant="destructive">Vault Frozen</Badge>}
        </div>
      </div>

      <dl className="mt-4 grid grid-cols-1 gap-3 rounded-lg border border-border bg-background/70 p-3.5 sm:grid-cols-3">
        <div>
          <dt className="text-xs text-muted-foreground">Input</dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
            {formatAssetAmount(review.input_amount, review.input_asset)}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Quoted / Min Floor</dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
            {formatAssetAmount(review.quoted_output, review.output_asset)}
          </dd>
          <dd className="font-mono text-xs tabular-nums text-muted-foreground">
            Min {formatAssetAmount(review.minimum_output, review.output_asset)} ({review.slippage_bps} bps)
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">Route &amp; Fee</dt>
          <dd className="mt-0.5 text-sm font-medium text-foreground">{review.venue}</dd>
          <dd className="font-mono text-xs tabular-nums text-muted-foreground">
            {formatLamportsInteger(review.fee_lamports)}
          </dd>
        </div>
      </dl>

      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs text-muted-foreground">
        <span>Steward {shortAddress(review.signer)}</span>
        <span>Policy {review.policy_version}</span>
        <span>Expires {new Date(review.expires_at).toLocaleTimeString()}</span>
        <span>SHA-256 {shortAddress(digestVerification.computedSha256 ?? review.message_sha256)}</span>
      </div>

      {!digestMatches && (
        <Alert variant="destructive" className="mt-4">
          <AlertTitle>Message digest mismatch</AlertTitle>
          <AlertDescription>
            Client WebCrypto SHA-256 does not match the prepared review digest. Steward signing is blocked.
          </AlertDescription>
        </Alert>
      )}

      {specState.reviewExpired && (
        <Alert variant="destructive" className="mt-4">
          <AlertTitle>Review expired</AlertTitle>
          <AlertDescription>Ask your agent for a fresh swap quote before approving.</AlertDescription>
        </Alert>
      )}

      {specState.walletFrozen && (
        <Alert variant="destructive" className="mt-4">
          <AlertTitle>Steward vault frozen</AlertTitle>
          <AlertDescription>Unfreeze the vault in Steward Guardrails to re-enable approvals.</AlertDescription>
        </Alert>
      )}

      {specState.retryReady && !specState.approvalInFlight && (
        <Alert className="mt-4">
          <AlertTitle>Outcome unresolved — exact idempotent retry ready</AlertTitle>
          <AlertDescription>
            Reusing idempotency key <span className="font-mono">{lastSubmissionKey ?? review.plan_id}</span>.
          </AlertDescription>
        </Alert>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-2.5">
        <Button type="button" disabled={!canApprove || busy} onClick={onApprove}>
          {specState.approvalInFlight ? (
            <span className="inline-flex items-center gap-2">
              <Spinner />
              Signing with Steward...
            </span>
          ) : specState.retryReady ? (
            "Retry exact local approval"
          ) : (
            "Approve & Sign with Steward"
          )}
        </Button>
        <Button
          type="button"
          variant="outline"
          className="text-foreground"
          disabled={!canCancel || busy}
          onClick={onCancel}
        >
          Reject
        </Button>
      </div>
    </section>
  );
}
