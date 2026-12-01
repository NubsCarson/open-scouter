import { useState, useSyncExternalStore } from "react";
import { initial } from "../gen/web.effect.vibe";
import { useMachine } from "../gen/web.react.ts";
import { AgentConnectHero } from "./components/AgentConnectHero.tsx";
import { ApprovalCheckpointCard } from "./components/ApprovalCheckpointCard.tsx";
import { GuardrailsDialog } from "./components/GuardrailsDialog.tsx";
import { LoginCheckpointCard } from "./components/LoginCheckpointCard.tsx";
import { MinimalFooter } from "./components/MinimalFooter.tsx";
import { MinimalHeader } from "./components/MinimalHeader.tsx";
import { resolveSiteOrigin } from "./workspace-actions.ts";
import { createWorkspaceController, type WorkspaceController } from "./workspace-controller.ts";

let defaultController: WorkspaceController | null = null;

function getDefaultController(): WorkspaceController {
  if (!defaultController) {
    defaultController = createWorkspaceController();
  }
  return defaultController;
}

function readInitialTheme(): "dark" | "light" {
  if (typeof document !== "undefined" && document.documentElement.classList.contains("light")) {
    return "light";
  }
  return "dark";
}

export interface AppProps {
  readonly controller?: WorkspaceController;
}

export function App({ controller }: AppProps) {
  const activeController = controller ?? getDefaultController();
  const { state: liveSpecState, can } = useMachine(activeController.runtime);
  const specState = liveSpecState ?? initial;
  const details = useSyncExternalStore(
    activeController.subscribeDetails,
    activeController.getDetails,
    activeController.getDetails,
  );
  const [theme, setTheme] = useState<"dark" | "light">(readInitialTheme);
  const origin = resolveSiteOrigin();

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    if (typeof document !== "undefined") {
      document.documentElement.classList.toggle("dark", next === "dark");
      document.documentElement.classList.toggle("light", next === "light");
    }
  };

  return (
    <div className="flex min-h-svh flex-col bg-background font-sans text-foreground antialiased">
      <MinimalHeader
        specState={specState}
        connectionMode={details.connectionMode}
        ownerWallet={details.ownerWallet}
        stewardWallet={details.stewardWallet}
        theme={theme}
        busy={details.busy}
        onConnect={() => {
          void activeController.connectOwnerAndSteward();
        }}
        onOpenGuardrails={() => {
          void activeController.openGuardrailsDialog();
        }}
        onSignOutAccount={() => {
          void activeController.signOutAccount();
        }}
        onToggleTheme={toggleTheme}
      />

      <main id="main" className="mx-auto flex w-full max-w-3xl flex-1 flex-col justify-center px-5 py-12 sm:px-8 sm:py-20">
        <ApprovalCheckpointCard
          specState={specState}
          requestedReviewId={details.requestedReviewId}
          review={details.activeReview}
          digestVerification={details.digestVerification}
          lastSubmissionKey={details.lastSubmissionKey}
          canApprove={can({ type: "beginStewardApproval" })}
          canCancel={can({ type: "cancelReview" })}
          busy={details.busy}
          onConnectAndLoadReview={() => {
            void activeController.connectOwnerAndSteward();
          }}
          onApprove={() => {
            void activeController.approveStewardSwap();
          }}
          onCancel={() => {
            void activeController.cancelReview();
          }}
        />

        <LoginCheckpointCard
          specState={specState}
          hasPendingLinkToken={details.hasPendingLinkToken}
          accountCode={details.accountCode}
          account={details.account}
          busy={details.busy}
          onBeginTelegramLogin={() => {
            void activeController.beginTelegramLogin();
          }}
          onCheckTelegramApproval={() => {
            void activeController.checkTelegramApproval();
          }}
          onSignOutAccount={() => {
            void activeController.signOutAccount();
          }}
        />

        <AgentConnectHero
          origin={origin}
          specState={specState}
          pairingCode={details.pairingCode}
          notice={details.notice}
          busy={details.busy}
          onCopyPrompt={() => {
            void activeController.copySkillPrompt(origin);
          }}
          onChooseAgent={(label) => {
            activeController.announceStatus("info", `Opening ${label} with ${origin}/SKILL.md.`);
          }}
          onToggleTelegram={() => {
            void activeController.toggleTelegramPanel();
          }}
          onGeneratePairingCode={() => {
            void activeController.generatePairingCode();
          }}
          onCopyPairingCommand={() => {
            void activeController.copyPairingCommand();
          }}
          onConfirmTelegramPaired={() => {
            void activeController.confirmTelegramPaired();
          }}
        />
      </main>

      <MinimalFooter
        receiptCount={Math.max(specState.receiptCount, details.actions.length)}
        busy={details.busy}
        approvalInFlight={specState.approvalInFlight}
        onOpenGuardrails={() => {
          void activeController.openGuardrailsDialog();
        }}
      />

      <GuardrailsDialog
        specState={specState}
        stewardWallet={details.stewardWallet}
        policy={details.policy}
        actions={details.actions}
        busy={details.busy}
        onClose={() => {
          void activeController.toggleGuardrailsDialog();
        }}
        onProvisionSteward={() => {
          void activeController.provisionStewardWallet();
        }}
        onSavePolicy={(input) => {
          void activeController.saveStewardPolicy(input);
        }}
        onRefreshHistory={() => {
          void activeController.refreshHistory();
        }}
      />
    </div>
  );
}
