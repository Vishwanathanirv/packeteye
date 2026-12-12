import type { LabId } from "@packeteye/core";
import type { Followed, FrameView, Progress, Refusal, Summary } from "./types";

/**
 * The page's side of the capture worker. One worker holds one capture. Cancel ends the worker, so
 * a stuck or oversized read can always be stopped, and a fresh one starts for the next file.
 */
export class Capture {
  private worker: Worker;
  private seq = 0;
  private pending = new Map<number, { ok: (v: never) => void; fail: (e: Error) => void }>();
  onProgress: (p: Progress) => void = () => undefined;

  constructor() {
    this.worker = new Worker(new URL("./capture.worker.ts", import.meta.url), { type: "module" });
    this.worker.onmessage = (e: MessageEvent<{ id?: number; result?: unknown; error?: string; progress?: Progress }>) => {
      const m = e.data;
      if (m.progress) return this.onProgress(m.progress);
      const p = this.pending.get(m.id!);
      if (!p) return;
      this.pending.delete(m.id!);
      if (m.error !== undefined) p.fail(new Error(m.error));
      else p.ok(m.result as never);
    };
    this.worker.onerror = (e) => {
      for (const p of this.pending.values()) p.fail(new Error(e.message || "The capture worker stopped."));
      this.pending.clear();
    };
  }

  private call<T>(msg: Record<string, unknown>): Promise<T> {
    const id = ++this.seq;
    return new Promise<T>((ok, fail) => {
      this.pending.set(id, { ok: ok as (v: never) => void, fail });
      this.worker.postMessage({ ...msg, id });
    });
  }

  warm() {
    return this.call<boolean>({ op: "warm" }).catch(() => false);
  }
  open(file: File, config: string) {
    return this.call<Summary | Refusal>({ op: "open", file, config });
  }
  lab(lab: LabId, config: string) {
    return this.call<Summary | Refusal>({ op: "lab", lab, config });
  }
  frame(no: number, mask: boolean) {
    return this.call<FrameView | null>({ op: "frame", no, mask });
  }
  follow(no: number, reveal: boolean) {
    return this.call<Followed | null>({ op: "follow", no, reveal });
  }
  bytes() {
    return this.call<ArrayBuffer>({ op: "bytes" });
  }
  /** Stops whatever is running. The object cannot be used afterwards. */
  cancel() {
    this.worker.terminate();
    this.onProgress = () => undefined;
    for (const p of this.pending.values()) p.fail(new Error("Cancelled."));
    this.pending.clear();
  }
}

export const isRefusal = (r: Summary | Refusal): r is Refusal => (r as Refusal).refused === true;
