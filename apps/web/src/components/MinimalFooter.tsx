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
      <div className="mx-auto flex w-full max-w-3xl flex-wrap items-center justify-between gap-x-6 gap-y-2 px-5 py-3 text-xs text-muted-foreground sm:px-8 sm:py-4">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="px-0 text-xs font-normal text-muted-foreground hover:bg-transparent hover:text-foreground sm:h-8"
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
            className="inline-flex min-h-11 items-center font-mono transition-colors motion-reduce:transition-none hover:text-foreground sm:min-h-8"
          >
            /SKILL.md
          </a>
          <a
            href="/LICENSE"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-h-11 items-center transition-colors motion-reduce:transition-none hover:text-foreground sm:min-h-8"
          >
            LICENSE
          </a>
          <a
            href="/NOTICE.md"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-h-11 items-center transition-colors motion-reduce:transition-none hover:text-foreground sm:min-h-8"
          >
            NOTICE
          </a>
        </nav>
      </div>
    </footer>
  );
}
