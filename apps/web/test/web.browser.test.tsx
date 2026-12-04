// spec/web/index.md, "Story: Connect an agent and enforce human-airgap Steward checkpoints in one quiet surface"; spec/web/index.md, "Airgap invariants and journeys"
import type { PlanId } from "@open-scouter/core";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, test, vi } from "vitest";
import { page, userEvent } from "vitest/browser";
import { App } from "../src/App.tsx";
import { assertSafeAgentHref } from "../src/storage.ts";
import "../src/styles.css";
import { createWorkspaceController, type WorkspaceController } from "../src/workspace-controller.ts";

function findButton(root: ParentNode, label: string): HTMLButtonElement {
  const found = Array.from(root.querySelectorAll("button")).find((button) => button.textContent?.includes(label));
  if (!found) {
    throw new Error(`Button not found: ${label}`);
  }
  return found;
}

describe('Web airgap (spec/web/index.md, "Story: Connect an agent and enforce human-airgap Steward checkpoints in one quiet surface")', () => {
  const cleanups: (() => void)[] = [];
  const pageErrors: string[] = [];

  beforeAll(() => {
    window.addEventListener("error", (event) => {
      pageErrors.push(event.message || String(event.error));
    });
    window.addEventListener("unhandledrejection", (event) => {
      pageErrors.push(String(event.reason));
    });
  });

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
    window.sessionStorage.clear();
    window.localStorage.clear();
    window.history.replaceState(null, "", "/");
    document.documentElement.classList.remove("light");
    document.documentElement.classList.add("dark");
    pageErrors.length = 0;
  });

  function mountApp(controller: WorkspaceController): { readonly container: HTMLElement; readonly root: Root } {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);
    cleanups.push(() => {
      root.unmount();
      container.remove();
      void controller.dispose();
    });
    root.render(<App controller={controller} />);
    return { container, root };
  }

  test("Chromium airgap journey", async () => {
    document.documentElement.classList.remove("light");
    document.documentElement.classList.add("dark");
    await page.viewport(1280, 800);

    const planId = "0123456789abcdef0123456789abcdef" as PlanId;
    window.history.replaceState(null, "", `/?review=${planId}`);

    const controller = createWorkspaceController({ enableLiveProbe: false, captureBrowserUrl: true });
    const { container } = mountApp(controller);

    await vi.waitFor(() => {
      expect(container.querySelector("h1")).not.toBeNull();
    });

    const darkBg = getComputedStyle(document.body).backgroundColor;
    expect(container.querySelector('[role="tablist"]')).toBeNull();
    expect(document.documentElement.scrollWidth).toBeLessThanOrEqual(window.innerWidth + 1);

    const agentLinks = Array.from(container.querySelectorAll('div[aria-label="Launch an agent"] a'));
    expect(agentLinks).toHaveLength(8);
    for (const link of agentLinks) {
      expect(assertSafeAgentHref(link.getAttribute("href"))).toBeTruthy();
      expect(link.getAttribute("rel")).toContain("noopener");
    }

    findButton(container, "Light").click();
    await vi.waitFor(() => {
      expect(document.documentElement.classList.contains("light")).toBe(true);
    });
    const lightBg = getComputedStyle(document.body).backgroundColor;
    expect(lightBg).not.toBe(darkBg);

    findButton(container, "Connect & Verify Review").click();
    await vi.waitFor(() => {
      expect(container.querySelector('section[aria-label="Steward swap approval"]')).not.toBeNull();
    });

    expect(controller.getDetails().ownerWallet).toBeTruthy();
    expect(controller.getDetails().digestVerification.status).toBe("verified");

    findButton(container, "Approve & Sign with Steward").click();
    await vi.waitFor(() => {
      expect(container.textContent).toContain("(1)");
    });
    expect((await controller.observeSpecState()).receiptCount).toBe(1);

    findButton(container, "Steward Guardrails & Receipts").click();
    await vi.waitFor(() => {
      expect(document.querySelector('[role="dialog"]')).not.toBeNull();
    });

    const dialog = document.querySelector('[role="dialog"]');
    expect(dialog).not.toBeNull();
    expect(dialog?.contains(document.activeElement)).toBe(true);

    const topCenter = document.elementsFromPoint(Math.floor(window.innerWidth / 2), Math.floor(window.innerHeight / 2));
    expect(topCenter.some((el) => el === dialog || dialog?.contains(el))).toBe(true);

    await userEvent.keyboard("{Escape}");
    await vi.waitFor(() => {
      expect(document.querySelector('[role="dialog"]')).toBeNull();
    });
    expect((await controller.observeSpecState()).guardrailsOpen).toBe(false);

    const token = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE";
    window.location.hash = `#login=${token}`;
    await vi.waitFor(() => {
      expect(window.location.hash).toBe("");
      expect(container.querySelector('section[aria-label="Telegram login link captured"]')).not.toBeNull();
    });
    expect(document.body.innerText).not.toContain(token);

    await page.viewport(390, 844);
    await vi.waitFor(() => {
      expect(document.documentElement.scrollWidth).toBeLessThanOrEqual(window.innerWidth + 1);
    });

    expect(document.cookie).toBe("");
    expect(window.localStorage.length).toBe(0);
    expect(pageErrors).toEqual([]);
  });
});
