import {
  Badge,
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
  Input,
  Label,
  Separator,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@repo/ui";
import {
  USDC_MINT,
  WRAPPED_SOL_MINT,
  type AgentWalletResponseDto,
  type CustodyPolicyResponseDto,
  type SwapActionDto,
} from "@open-scouter/core";
import { useState, type FormEvent } from "react";
import type { WorkspaceState } from "../../gen/web.effect.vibe";
import { formatAssetAmount, formatLamportsInteger, shortAddress } from "../crypto.ts";
import { DEFAULT_ALLOWED_PROGRAMS, type PolicyUpdateInput } from "../workspace-controller.ts";

interface GuardrailsPolicyFormProps {
  readonly policy: CustodyPolicyResponseDto;
  readonly canSave: boolean;
  readonly busy: boolean;
  readonly onSave: (input: PolicyUpdateInput) => void;
}

function GuardrailsPolicyForm({ policy, canSave, busy, onSave }: GuardrailsPolicyFormProps) {
  const [perOrderCap, setPerOrderCap] = useState(policy.caps.perOrderCapLamports);
  const [dailyCap, setDailyCap] = useState(policy.caps.dailyCapLamports);
  const [autoApproveThreshold, setAutoApproveThreshold] = useState(policy.caps.autoApproveThresholdLamports);
  const [maxSlippageBps, setMaxSlippageBps] = useState(String(policy.caps.maxSlippageBps));
  const [frozen, setFrozen] = useState(policy.caps.frozen);
  const [allowedPrograms, setAllowedPrograms] = useState<readonly string[]>(() => [...policy.caps.allowedPrograms]);

  const toggleProgram = (programId: string) => {
    setAllowedPrograms((prev) =>
      prev.includes(programId) ? prev.filter((item) => item !== programId) : [...prev, programId],
    );
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onSave({
      perOrderCapLamports: perOrderCap,
      dailyCapLamports: dailyCap,
      autoApproveThresholdLamports: autoApproveThreshold,
      maxSlippageBps: Number(maxSlippageBps),
      allowedPrograms,
      frozen,
    });
  };

  return (
    <form className="flex flex-col gap-3.5" onSubmit={handleSubmit}>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="guardrail-per-order">Per-order cap (lamports)</Label>
          <Input
            id="guardrail-per-order"
            value={perOrderCap}
            onChange={(event) => setPerOrderCap(event.target.value)}
            className="font-mono text-xs tabular-nums"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="guardrail-daily">Daily cap (lamports)</Label>
          <Input
            id="guardrail-daily"
            value={dailyCap}
            onChange={(event) => setDailyCap(event.target.value)}
            className="font-mono text-xs tabular-nums"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="guardrail-auto-approve">Auto-approve threshold (lamports)</Label>
          <Input
            id="guardrail-auto-approve"
            value={autoApproveThreshold}
            onChange={(event) => setAutoApproveThreshold(event.target.value)}
            className="font-mono text-xs tabular-nums"
          />
          <p className="text-xs text-muted-foreground">0 = always require browser approval.</p>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="guardrail-slippage">Max slippage (bps)</Label>
          <Input
            id="guardrail-slippage"
            value={maxSlippageBps}
            onChange={(event) => setMaxSlippageBps(event.target.value)}
            className="font-mono text-xs tabular-nums"
          />
        </div>
      </div>

      <div className="flex items-center justify-between rounded-lg border border-border bg-background/60 px-3 py-2.5">
        <div>
          <Label htmlFor="guardrail-freeze" className="text-sm font-medium text-foreground">
            Freeze Steward vault
          </Label>
          <p className="text-xs text-muted-foreground">Immediately blocks all Steward swap approvals.</p>
        </div>
        <Switch id="guardrail-freeze" checked={frozen} onCheckedChange={setFrozen} />
      </div>

      <div className="flex flex-col gap-2">
        <p className="text-xs font-medium text-muted-foreground">
          Allowed Solana programs ({allowedPrograms.length}/{DEFAULT_ALLOWED_PROGRAMS.length})
        </p>
        <div className="flex flex-wrap gap-1.5">
          {DEFAULT_ALLOWED_PROGRAMS.map((programId) => {
            const active = allowedPrograms.includes(programId);
            return (
              <Button
                key={programId}
                type="button"
                size="sm"
                variant={active ? "secondary" : "outline"}
                aria-pressed={active}
                className="px-2.5 font-mono text-xs"
                onClick={() => toggleProgram(programId)}
              >
                {shortAddress(programId)}
              </Button>
            );
          })}
        </div>
      </div>

      <div className="flex items-center justify-between gap-2 pt-1">
        <span className="font-mono text-xs text-muted-foreground">Policy {policy.policy_version}</span>
        <Button type="submit" size="sm" disabled={busy || !canSave}>
          Save guardrails
        </Button>
      </div>
    </form>
  );
}

function formatActionDeltas(action: SwapActionDto): string {
  const receipt = action.receipt;
  if (!receipt) return "Pending";
  const observed = receipt.observed_wallet_deltas;
  if (observed && Object.keys(observed).length > 0) {
    return Object.entries(observed)
      .map(([asset, delta]) => formatAssetAmount(delta, asset === "SOL" ? WRAPPED_SOL_MINT : asset === "USDC" ? USDC_MINT : asset))
      .join(" / ");
  }
  return `${formatAssetAmount(receipt.wallet_sol_delta, WRAPPED_SOL_MINT)} / ${formatAssetAmount(receipt.wallet_usdc_delta, USDC_MINT)}`;
}

interface ReceiptsSectionProps {
  readonly actions: readonly SwapActionDto[];
  readonly busy: boolean;
  readonly onRefresh: () => void;
}

function ReceiptsSection({ actions, busy, onRefresh }: ReceiptsSectionProps) {
  return (
    <div className="flex flex-col gap-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h3 className="text-sm font-semibold text-foreground">Recent Swap Receipts</h3>
          <Badge variant="outline" className="font-mono text-xs tabular-nums">
            {actions.length}
          </Badge>
        </div>
        <Button type="button" variant="ghost" size="sm" disabled={busy} onClick={onRefresh}>
          Refresh
        </Button>
      </div>

      {actions.length === 0 ? (
        <p className="rounded-lg border border-border bg-background/60 px-3 py-4 text-center text-xs text-muted-foreground">
          No finalized swaps yet. Draft a quote via your agent and approve it here.
        </p>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>State</TableHead>
                <TableHead>Deltas</TableHead>
                <TableHead>Fee</TableHead>
                <TableHead>Signature</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {actions.slice(0, 8).map((action) => (
                <TableRow key={action.action_id}>
                  <TableCell>
                    <Badge variant={action.state === "finalized" ? "ok" : "outline"}>{action.state}</Badge>
                  </TableCell>
                  <TableCell className="font-mono text-xs tabular-nums">{formatActionDeltas(action)}</TableCell>
                  <TableCell className="font-mono text-xs tabular-nums">
                    {action.receipt ? formatLamportsInteger(action.receipt.fee_lamports) : "-"}
                  </TableCell>
                  <TableCell className="font-mono text-xs text-muted-foreground">
                    {action.signature ? shortAddress(action.signature) : "-"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}

export interface GuardrailsDialogProps {
  readonly specState: WorkspaceState;
  readonly stewardWallet: AgentWalletResponseDto | null;
  readonly policy: CustodyPolicyResponseDto;
  readonly actions: readonly SwapActionDto[];
  readonly canProvision: boolean;
  readonly busy: boolean;
  readonly onClose: () => void;
  readonly onProvisionSteward: () => void;
  readonly onSavePolicy: (input: PolicyUpdateInput) => void;
  readonly onRefreshHistory: () => void;
}

export function GuardrailsDialog({
  specState,
  stewardWallet,
  policy,
  actions,
  canProvision,
  busy,
  onClose,
  onProvisionSteward,
  onSavePolicy,
  onRefreshHistory,
}: GuardrailsDialogProps) {
  const formKey = [
    policy.policy_version,
    policy.caps.perOrderCapLamports,
    policy.caps.dailyCapLamports,
    policy.caps.autoApproveThresholdLamports,
    String(policy.caps.maxSlippageBps),
    String(policy.caps.frozen),
    policy.caps.allowedPrograms.join(","),
  ].join("|");
  const isVaultFrozen = specState.walletFrozen || policy.caps.frozen;

  return (
    <Dialog
      open={specState.guardrailsOpen}
      onOpenChange={(nextOpen) => {
        if (!nextOpen && specState.guardrailsOpen) {
          onClose();
        }
      }}
    >
      <DialogContent className="max-h-dvh max-w-xl overflow-y-auto">
        <div className="flex flex-col gap-1 pr-8">
          <DialogTitle>Steward Guardrails &amp; Receipts</DialogTitle>
          <DialogDescription>
            Owner-only spending caps, allowed Solana programs, and local swap receipts. Agents cannot change these limits.
          </DialogDescription>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background/60 px-3.5 py-2.5">
          <div className="min-w-0">
            <p className="text-xs text-muted-foreground">Steward Custody Signer</p>
            <p className="truncate font-mono text-xs font-medium text-foreground">
              {stewardWallet ? stewardWallet.signer : "Not provisioned yet"}
            </p>
          </div>
          {specState.walletProvisioned ? (
            <Badge variant={isVaultFrozen ? "destructive" : "ok"}>{isVaultFrozen ? "Frozen" : "Provisioned"}</Badge>
          ) : (
            <Button type="button" size="sm" disabled={busy || !canProvision} onClick={onProvisionSteward}>
              Provision Steward Wallet
            </Button>
          )}
        </div>

        {specState.walletProvisioned && (
          <GuardrailsPolicyForm
            key={formKey}
            policy={policy}
            canSave={!specState.approvalInFlight && specState.guardrailsOpen}
            busy={busy}
            onSave={onSavePolicy}
          />
        )}

        <Separator />

        <ReceiptsSection actions={actions} busy={busy} onRefresh={onRefreshHistory} />
      </DialogContent>
    </Dialog>
  );
}
