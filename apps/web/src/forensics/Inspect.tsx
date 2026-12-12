import { useEffect, useState } from "react";
import type { Capture } from "./capture";
import type { Followed, FrameView } from "./types";

function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: React.ReactNode; wide?: boolean }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 flex items-end justify-center bg-black/60 p-0 sm:items-center sm:p-6" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()} className={`flex max-h-[88vh] w-full flex-col overflow-hidden rounded-t-[16px] border border-line bg-panel-solid sm:rounded-[16px] ${wide ? "sm:max-w-4xl" : "sm:max-w-2xl"}`}>
        <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          <h2 className="text-[0.95rem] font-semibold">{title}</h2>
          <button className="btn" onClick={onClose}>
            Close
          </button>
        </div>
        <div className="overflow-auto p-4">{children}</div>
      </div>
    </div>
  );
}

export function HexDialog({ cap, no, onClose, onJump, frames }: { cap: Capture; no: number; onClose: () => void; onJump: (no: number) => void; frames: number[] }) {
  const [raw, setRaw] = useState(false);
  const [v, setV] = useState<FrameView | null | undefined>(undefined);
  useEffect(() => {
    let live = true;
    setV(undefined);
    cap.frame(no, !raw).then((r) => live && setV(r)).catch(() => live && setV(null));
    return () => {
      live = false;
    };
  }, [cap, no, raw]);
  const at = frames.indexOf(no);
  return (
    <Dialog title={`Frame ${no}`} onClose={onClose} wide>
      {v === undefined && <p className="text-sm text-muted">Reading…</p>}
      {v === null && <p className="text-sm text-muted">This frame could not be read back.</p>}
      {v && (
        <div className="space-y-3">
          <p className="lcd text-[12px] text-muted">
            {Number.isFinite(v.ts) && Math.abs(v.ts) <= 8.64e15 ? new Date(v.ts).toISOString().replace("T", " ").slice(0, 23) : "time not readable"} · {v.proto.toUpperCase()} · {v.src}
            {v.sport ? `:${v.sport}` : ""} → {v.dst}
            {v.dport ? `:${v.dport}` : ""} · {v.captured} of {v.length} bytes captured
          </p>
          <pre className="mono overflow-x-auto rounded-sm border border-line bg-surface-2 p-3 text-[12px] leading-[1.7]" tabIndex={0} aria-label="Packet bytes in hex and text">
            {v.rows.map((r) => (
              <div key={r.offset} className="whitespace-pre">
                <span className="text-faint">{r.offset.toString(16).padStart(4, "0")}</span>
                {"  "}
                {r.hex.map((h, i) => (
                  <span key={i} className={v.payloadAt !== null && r.offset + i >= v.payloadAt ? "text-accent" : "text-ink"}>
                    {h}
                    {i === 7 ? "  " : " "}
                  </span>
                ))}
                {"   ".repeat(16 - r.hex.length)}
                {" "}
                <span className="text-muted">{r.ascii}</span>
              </div>
            ))}
          </pre>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="flex items-center gap-2 text-[12.5px] text-muted">
              <input type="checkbox" checked={raw} onChange={(e) => setRaw(e.target.checked)} />
              Show logins and cookies as captured
            </label>
            {frames.length > 1 && (
              <span className="flex gap-1.5">
                <button className="chip" disabled={at <= 0} onClick={() => onJump(frames[at - 1])}>
                  Earlier frame
                </button>
                <button className="chip" disabled={at < 0 || at >= frames.length - 1} onClick={() => onJump(frames[at + 1])}>
                  Later frame
                </button>
              </span>
            )}
          </div>
          <p className="text-[11.5px] text-faint">Blue bytes are the data above TCP or UDP. Logins and cookies are hidden until you ask.</p>
        </div>
      )}
    </Dialog>
  );
}

export function StreamDialog({ cap, no, onClose }: { cap: Capture; no: number; onClose: () => void }) {
  const [raw, setRaw] = useState(false);
  const [f, setF] = useState<Followed | null | undefined>(undefined);
  useEffect(() => {
    let live = true;
    setF(undefined);
    cap.follow(no, raw).then((r) => live && setF(r)).catch(() => live && setF(null));
    return () => {
      live = false;
    };
  }, [cap, no, raw]);
  return (
    <Dialog title="Follow stream" onClose={onClose} wide>
      {f === undefined && <p className="text-sm text-muted">Putting the stream back together…</p>}
      {f === null && <p className="text-sm text-muted">No stream found for that frame.</p>}
      {f && (
        <div className="space-y-3">
          <p className="lcd text-[12px] text-muted">
            {f.proto.toUpperCase()} · {f.client} → {f.server} · {f.packets} packets
            {f.duplicates ? ` · ${f.duplicates} repeated` : ""}
            {f.gaps ? ` · ${f.gaps} gaps` : ""}
          </p>
          {f.chunks.length === 0 ? (
            <p className="text-sm text-muted">No data was carried in this conversation. It is encrypted, or only handshakes were captured.</p>
          ) : (
            <div className="space-y-1.5" role="log" aria-label="Conversation">
              {f.chunks.map((c, i) => (
                <pre key={i} className={`mono overflow-x-auto whitespace-pre-wrap break-all rounded-sm border px-3 py-2 text-[12px] leading-relaxed ${c.dir === "client" ? "border-line bg-surface-2 text-ink" : "border-accent/30 bg-accent-soft text-ink"}`}>
                  <span className="mb-1 block text-[10.5px] font-semibold uppercase tracking-wide text-faint">{c.dir === "client" ? `→ ${f.client}` : `← ${f.server}`}</span>
                  {c.text}
                </pre>
              ))}
            </div>
          )}
          {f.truncated && <p className="text-[12px] text-warn">Cut at 64 KB for each side to keep the page light.</p>}
          <label className="flex items-center gap-2 text-[12.5px] text-muted">
            <input type="checkbox" checked={raw} onChange={(e) => setRaw(e.target.checked)} />
            Show logins and cookies as captured
          </label>
        </div>
      )}
    </Dialog>
  );
}

export function HelpDialog({ onClose }: { onClose: () => void }) {
  const keys: [string, string][] = [
    ["J / K", "Next / previous alert"],
    ["F", "Follow the stream of the alert"],
    ["P", "Packet bytes of the alert (press again for the next frame)"],
    ["R", "Copy the Suricata rule"],
    ["?", "This list"],
    ["Esc", "Close a window"],
  ];
  return (
    <Dialog title="Keys" onClose={onClose}>
      <dl className="grid grid-cols-[6rem_1fr] gap-y-2 text-sm">
        {keys.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="lcd text-accent">{k}</dt>
            <dd className="text-muted">{v}</dd>
          </div>
        ))}
      </dl>
    </Dialog>
  );
}
