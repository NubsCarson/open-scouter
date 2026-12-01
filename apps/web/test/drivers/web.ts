// spec/web/index.md, "Story: Connect an agent and enforce human-airgap Steward checkpoints in one quiet surface"
import type { Driver, Options } from "../../gen/web.conformance.ts";
import { createWorkspaceController, type WorkspaceController } from "../../src/workspace-controller.ts";

const controllers = new Map<string, WorkspaceController>();

function controllerFor(key: string): WorkspaceController {
  let controller = controllers.get(key);
  if (!controller) {
    controller = createWorkspaceController({
      enableLiveProbe: false,
      captureBrowserUrl: false,
    });
    controllers.set(key, controller);
  }
  return controller;
}

export const options: Options = {
  keys: ["session-a", "session-b"],
  walks: 8,
  steps: 30,
};

export const driver: Driver = {
  async reset() {
    const active = [...controllers.values()];
    controllers.clear();
    await Promise.all(active.map((controller) => controller.dispose()));
  },
  dispatch(key, event) {
    return controllerFor(key).dispatchSpecEvent(event);
  },
  observe(key) {
    return controllerFor(key).observeSpecState();
  },
  receive(key, raw) {
    return controllerFor(key).receiveUntrustedEvent(raw);
  },
};
