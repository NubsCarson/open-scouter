import { Button } from "@repo/ui";

export interface MinimalFooterProps {
  readonly receiptCount: number;
  readonly busy: boolean;
  readonly approvalInFlight: boolean;
  readonly onOpenGuardrails: () => void;
}

export function MinimalFooter({
  receiptCount,
  busy,
  approvalInFlight,
  onOpenGuardrails,
}: MinimalFooterProps) {
  return (
    <footer className="border-t border-border/60">
      <div className="mx-auto flex w-full max-w-3xl flex-wrap items-center justify-between gap-x-6 gap-y-2 px-5 py-4 text-xs text-muted-foreground sm:px-8">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-auto px-0 text-xs font-normal text-muted-foreground hover:bg-transparent hover:text-foreground"
          disabled={busy || approvalInFlight}
          onClick={onOpenGuardrails}
        >
          {receiptCount > 0 ? `Steward Guardrails & Receipts (${receiptCount})` : "Steward Guardrails & Receipts"}
        </Button>

        <nav aria-label="Resources and legal" className="flex flex-wrap items-center gap-x-5 gap-y-1">
          <a
            href="/SKILL.md"
            target="_blank"
            rel="noopener noreferrer"
            className="font-mono transition-colors hover:text-foreground"
          >
            /SKILL.md
          </a>
          <a
            href="/LICENSE"
            target="_blank"
            rel="noopener noreferrer"
            className="transition-colors hover:text-foreground"
          >
            LICENSE
          </a>
          <a
            href="/NOTICE.md"
            target="_blank"
            rel="noopener noreferrer"
            className="transition-colors hover:text-foreground"
          >
            NOTICE
          </a>
        </nav>
      </div>
    </footer>
  );
}
