/**
 * Internal EventEmitter hub for real-time Server-Sent Events (SSE) push.
 */

import { EventEmitter } from "node:events";

export interface CmcEvent {
  type: "pending_added" | "pending_resolved" | "command_logged" | "telemetry";
  data: unknown;
}

class CmcEventBus extends EventEmitter {
  emitCmc(type: CmcEvent["type"], data: unknown): void {
    this.emit("cmc", { type, data } satisfies CmcEvent);
  }
}

export const cmcEvents = new CmcEventBus();
cmcEvents.setMaxListeners(100);
