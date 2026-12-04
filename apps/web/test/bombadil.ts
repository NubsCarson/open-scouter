// spec/web/index.md, "Story: Connect an agent and enforce human-airgap Steward checkpoints in one quiet surface"; spec/web/index.md, "Airgap invariants and journeys"
import { always } from "@antithesishq/bombadil";
import { extract } from "@antithesishq/bombadil/browser";

export * from "@antithesishq/bombadil/browser/defaults";

const custodyOutput = extract((state) => {
  const el = state.document.querySelector('output[aria-label="Custody mode"]');
  return el?.textContent ?? "";
});

const documentCookies = extract((state) => state.document.cookie ?? "");

const bodyText = extract((state) => state.document.body?.innerText ?? "");

const urlHash = extract((state) => state.window.location.hash ?? "");

const hasTablist = extract((state) => state.document.querySelector('[role="tablist"]') !== null);

const hasHorizontalOverflow = extract(
  (state) => state.document.documentElement.scrollWidth > state.window.innerWidth + 1,
);

const localStorageLength = extract((state) => {
  try {
    return state.window.localStorage.length;
  } catch {
    return 0;
  }
});

const unsafeAgentLinks = extract((state) => {
  const allowed = new Set([
    "https:",
    "antigravity:",
    "codex:",
    "claude:",
    "cursor:",
    "openclaw:",
    "hermes:",
  ]);
  const anchors = Array.from(state.document.querySelectorAll('div[aria-label="Launch an agent"] a'));
  let bad = 0;
  for (const anchor of anchors) {
    const href = anchor.getAttribute("href") ?? "";
    const target = anchor.getAttribute("target") ?? "";
    const rel = anchor.getAttribute("rel") ?? "";
    if (target === "_blank" && !rel.split(/\s+/).includes("noopener")) {
      bad += 1;
      continue;
    }
    try {
      const protocol = new URL(href).protocol;
      if (!allowed.has(protocol)) bad += 1;
    } catch {
      bad += 1;
    }
  }
  return bad;
});

export const alwaysStewardOnlyCustody = always(
  () =>
    custodyOutput.current.includes("Steward-Only") &&
    !bodyText.current.includes("Browser wallet") &&
    !bodyText.current.includes("UnsupportedCustody"),
);

export const alwaysMinimalNoDashboardTabs = always(() => !hasTablist.current);

export const alwaysNoAuthCookies = always(() => documentCookies.current === "");

export const alwaysNoLocalStorageSecrets = always(() => localStorageLength.current === 0);

export const alwaysSafeAgentLinks = always(() => unsafeAgentLinks.current === 0);

export const alwaysNoSecretsInDom = always(
  () =>
    !bodyText.current.includes("local-owner-") &&
    !bodyText.current.includes("local-account-") &&
    !bodyText.current.includes("OPEN_SCOUTER_STEWARD_PASSWORD") &&
    !bodyText.current.includes("OPEN_SCOUTER_BRIDGE_KEY") &&
    !bodyText.current.includes("BIRDEYE_API_KEY") &&
    !bodyText.current.includes("browserSecret") &&
    urlHash.current === "",
);

export const alwaysNoHorizontalOverflow = always(() => !hasHorizontalOverflow.current);
