import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LAB_IDS, alertsToCsv, alertsToNft, alertsToSarif, alertsToSuricata, alertsToWireshark, remediation, type Alert, type LabId } from "@packeteye/core";
import { bytes, num } from "../lib";
import { Kpi, Panel, SevBadge } from "../ui";
import { Capture, isRefusal } from "./capture";
import { AlertCard } from "./Card";
import { HelpDialog, HexDialog, StreamDialog } from "./Inspect";
import { Timeline } from "./Timeline";
import { Story } from "./Story";
import { buildStory } from "./storyline";
import { KillChain, Topology } from "./Topology";
import type { Progress, Summary } from "./types";

const PHASE: Record<Progress["phase"], string> = { reading: "Reading the file", training: "Preparing the detectors", dissecting: "Reading packets", scoring: "Scoring flows" };
const SEV = { low: 0, medium: 1, high: 2, critical: 3 } as const;

const LAB_TITLES: Record<LabId, string> = {
  "c2-exfil": "Beacon and DNS exfiltration",
  lateral: "Recon, ARP spoof and logins in the clear",
  clean: "Clean office and cloud traffic",
};

function save(name: string, type: string, text: string | ArrayBuffer) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const typing = (t: EventTarget | null) => {
  const el = t as HTMLElement | null;
  return !!el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable);
};

export function Workbench() {
  const cap = useRef<Capture | null>(null);
  const [, bump] = useState(0);
  const [busy, setBusy] = useState<Progress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<Summary | null>(null);
  const [sel, setSel] = useState(0);
  const [range, setRange] = useState<[number, number] | null>(null);
  const [hex, setHex] = useState<number | null>(null);
  const [follow, setFollow] = useState<number | null>(null);
  const [help, setHelp] = useState(false);
  const [drag, setDrag] = useState(false);
  const [config, setConfig] = useState("");
  const [copied, setCopied] = useState(false);

  const fresh = useCallback(() => {
    cap.current?.cancel();
    const c = new Capture();
    c.onProgress = (p) => setBusy(p);
    void c.warm();
    cap.current = c;
    bump((n) => n + 1);
    return c;
  }, []);
  useEffect(() => {
    fresh();
    return () => cap.current?.cancel();
  }, [fresh]);

  async function run(job: (c: Capture) => Promise<Summary | { refused: true; reason: string }>) {
    // A new worker for every capture: the old one holds the old file's bytes, and cancel must always work.
    const c = cap.current!;
    setError(null);
    setData(null);
    setSel(0);
    setRange(null);
    setBusy({ phase: "reading", packetsParsed: 0, flowsBuilt: 0 });
    try {
      const r = await job(c);
      if (isRefusal(r)) setError(r.reason);
      else setData(r);
    } catch (e) {
      if ((e as Error).message !== "Cancelled.") setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }
  const openFile = (f: File) => void run((c) => c.open(f, config));
  const openLab = (id: LabId) => void run((c) => c.lab(id, config));
  const cancel = () => {
    fresh();
    setBusy(null);
  };

  const alerts = useMemo(() => {
    if (!data) return [];
    const list = range ? data.alerts.filter((a) => a.firstSeen >= range[0] && a.firstSeen <= range[1]) : data.alerts;
    return [...list].sort((a, b) => SEV[b.severity] - SEV[a.severity] || a.firstSeen - b.firstSeen);
  }, [data, range]);
  const current: Alert | null = alerts[Math.min(sel, alerts.length - 1)] ?? null;
  const story = useMemo(() => (data ? buildStory(data.alerts, data.start) : []), [data]);
  const pickAlert = (a: Alert) => {
    if (!data) return;
    const all = [...data.alerts].sort((x, y) => SEV[y.severity] - SEV[x.severity] || x.firstSeen - y.firstSeen);
    setRange(null);
    setSel(Math.max(0, all.findIndex((x) => x.id === a.id)));
  };
  const frames = current?.frames ?? [];

  // Keys are ignored while typing in a field, and when a window is open (it has its own Escape).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (typing(e.target) || e.ctrlKey || e.metaKey || e.altKey || e.repeat) return;
      const k = e.key.toLowerCase();
      if (k === "?") return hex === null && follow === null ? setHelp((h) => !h) : undefined;
      if (hex !== null || follow !== null || help || !current) return;
      if (k === "j") setSel((s) => Math.min(alerts.length - 1, s + 1));
      else if (k === "k") setSel((s) => Math.max(0, s - 1));
      else if (k === "f" && frames[0]) setFollow(frames[0]);
      else if (k === "p" && frames[0]) setHex(frames[0]);
      else if (k === "r") {
        const rule = remediation(current).suricata || remediation(current).wireshark;
        void navigator.clipboard
          ?.writeText(rule)
          .then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          })
          .catch(() => undefined);
      } else return;
      e.preventDefault();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [alerts.length, current, frames, hex, follow, help]);

  const listRef = useRef<HTMLUListElement>(null);
  useEffect(() => {
    listRef.current?.querySelector<HTMLElement>('[aria-current="true"]')?.scrollIntoView({ block: "nearest" });
  }, [sel, data]);

  const stem = data ? (data.lab ? "simulated-" : "") + data.file.replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9_-]+/g, "-").slice(0, 40) || "capture" : "capture";

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <h1 className="display text-[1.6rem] font-bold leading-tight">Analyse a capture</h1>
        <button className="chip" onClick={() => setHelp(true)} aria-label="Show keys">
          Keys <span className="lcd text-faint">?</span>
        </button>
      </div>

      {!busy && (
        <>
          <label
            onDragOver={(e) => {
              e.preventDefault();
              setDrag(true);
            }}
            onDragLeave={() => setDrag(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDrag(false);
              if (e.dataTransfer.files[0]) openFile(e.dataTransfer.files[0]);
            }}
            className={`panel flex cursor-pointer flex-col items-center justify-center gap-1.5 border-dashed px-6 ${data ? "py-5" : "py-12"} text-center transition ${drag ? "border-accent" : ""}`}
          >
            <input type="file" accept=".pcap,.pcapng,.cap,application/vnd.tcpdump.pcap" className="hidden" onChange={(e) => e.target.files?.[0] && openFile(e.target.files[0])} />
            <span className="text-base font-medium">Drop a .pcap or .pcapng here, or click to choose</span>
            <span className="text-xs text-faint">Stays in this tab. Up to 120 MB and 300,000 packets. Wi-Fi captures and .gz are not read.</span>
          </label>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[12px] text-faint">Simulated lab captures</span>
            {LAB_IDS.map((id) => (
              <button key={id} className="btn" onClick={() => openLab(id)}>
                {LAB_TITLES[id]}
              </button>
            ))}
          </div>
          <details className="text-sm">
            <summary className="cursor-pointer text-muted">Ignore list (.packeteye.yaml)</summary>
            <textarea
              value={config}
              onChange={(e) => setConfig(e.target.value)}
              spellCheck={false}
              rows={6}
              aria-label="Contents of .packeteye.yaml"
              placeholder={"suppress:\n  domains:\n    - updates.corp.example\n  types:\n    - lateral_sweep"}
              className="mono mt-2 w-full max-w-xl rounded-sm border border-line bg-surface-2 p-2.5 text-[12px] text-ink"
            />
            <p className="mt-1 text-[11.5px] text-faint">Applies to the next capture you open.</p>
          </details>
        </>
      )}

      {busy && (
        <Panel>
          <div className="space-y-3 p-5" role="status" aria-live="polite">
            <div className="flex items-center justify-between gap-3">
              <span className="text-sm font-medium">{PHASE[busy.phase]}</span>
              <button className="btn btn-warn" onClick={cancel}>
                Cancel
              </button>
            </div>
            <div className="h-1.5 overflow-hidden rounded-full bg-surface-2">
              <div className="h-full rounded-full bg-accent transition-[width]" style={{ width: busy.total ? `${Math.min(100, (busy.packetsParsed / busy.total) * 100)}%` : busy.phase === "reading" ? "8%" : "30%" }} />
            </div>
            <p className="lcd text-[12px] text-faint">
              {num(busy.packetsParsed)}
              {busy.total ? ` of ${num(busy.total)}` : ""} packets · {num(busy.flowsBuilt)} flows
            </p>
          </div>
        </Panel>
      )}

      {error && (
        <p role="alert" className="rounded-sm bg-bad-soft px-3 py-2 text-sm text-bad">
          {error}
        </p>
      )}

      {data && !busy && (
        <>
          {data.lab && <p className="text-[12px] font-semibold uppercase tracking-wide text-warn">Simulated lab capture</p>}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
            <Kpi label="Packets" value={num(data.packets)} sub={data.skipped ? `${num(data.skipped)} not read` : data.format} />
            <Kpi label="Duration" value={`${data.durationSec}s`} />
            <Kpi label="Flows" value={num(data.flows)} />
            <Kpi label="Data" value={bytes(data.bytes)} />
            <Kpi label="Alerts" value={data.alerts.length} tone={data.alerts.length ? "bad" : undefined} />
            <Kpi label="Left out" value={num(data.suppressed.beaconing + data.suppressed.byType)} sub="by the ignore list" />
          </div>
          {data.warn && <p className="rounded-sm bg-surface-2 px-3 py-2 text-sm text-warn">{data.warn}</p>}
          {data.configErrors.length > 0 && (
            <ul className="rounded-sm bg-bad-soft px-3 py-2 text-sm text-bad">
              {data.configErrors.map((e) => (
                <li key={e}>{e}</li>
              ))}
            </ul>
          )}

          {story.length > 0 && (
            <Panel title="The capture in order">
              <div className="px-4 pb-4">
                <Story steps={story} onPick={pickAlert} />
                <p className="mt-2 text-[11.5px] text-faint">Each stage is placed where its first alert begins. These are the alerts below, rearranged by time.</p>
              </div>
            </Panel>
          )}

          <Panel title="Timeline">
            <div className="px-4 pb-4">
              <Timeline data={data} range={range} onRange={(r) => { setRange(r); setSel(0); }} />
            </div>
          </Panel>

          {data.alerts.length === 0 ? (
            <Panel>
              <p className="px-4 py-10 text-center text-sm text-muted">No alerts. This is not proof of safety.</p>
            </Panel>
          ) : (
            <div className="grid gap-5 lg:grid-cols-[minmax(0,20rem)_1fr]">
              <Panel title={`Alerts (${alerts.length})`}>
                <ul ref={listRef} className="max-h-[34rem] overflow-y-auto" aria-label="Alerts">
                  {alerts.map((a, i) => (
                    <li key={a.id}>
                      <button onClick={() => setSel(i)} aria-current={i === sel ? "true" : undefined} className={`flex w-full flex-col gap-0.5 border-t border-line px-4 py-2.5 text-left ${i === sel ? "bg-accent-soft" : "hover:bg-surface-2"}`}>
                        <SevBadge s={a.severity} />
                        <span className="text-[13px] font-medium leading-snug">{a.title}</span>
                        <span className="lcd truncate text-[11px] text-faint">
                          {a.src} → {a.dst}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
                {alerts.length === 0 && <p className="px-4 pb-4 text-sm text-muted">No alerts start in this stretch.</p>}
              </Panel>
              <Panel>
                <div className="space-y-5 p-5">
                  <KillChain alerts={data.alerts} current={current} />
                  {current && <AlertCard alert={current} onFrame={setHex} onFollow={setFollow} />}
                  {copied && <p role="status" className="text-[12px] text-ok">Rule copied.</p>}
                </div>
              </Panel>
            </div>
          )}

          <Panel title="Who talked to whom">
            <div className="px-3 pb-3">
              <Topology data={data} current={current} />
            </div>
          </Panel>

          {data.alerts.length > 0 && (
            <Panel title="Export">
              <div className="flex flex-wrap gap-2 px-4 pb-4">
                <button className="btn" onClick={() => save(`${stem}.wireshark.txt`, "text/plain", alertsToWireshark(data.alerts))}>
                  Wireshark filters
                </button>
                <button className="btn" onClick={() => save(`${stem}.rules`, "text/plain", alertsToSuricata(data.alerts))}>
                  Suricata rules
                </button>
                <button className="btn" onClick={() => save(`${stem}.nft.sh`, "text/x-shellscript", alertsToNft(data.alerts))}>
                  nftables script
                </button>
                <button className="btn" onClick={() => save(`${stem}.sarif.json`, "application/json", JSON.stringify(alertsToSarif(data.alerts, `${stem}.pcap`), null, 2))}>
                  SARIF
                </button>
                <button className="btn" onClick={() => save(`${stem}.csv`, "text/csv", alertsToCsv(data.alerts))}>
                  CSV
                </button>
                {data.lab && (
                  <button
                    className="btn"
                    onClick={async () => {
                      const b = await cap.current!.bytes();
                      save(`${stem}.pcap`, "application/vnd.tcpdump.pcap", b);
                    }}
                  >
                    Download the .pcap
                  </button>
                )}
              </div>
              <p className="px-4 pb-4 text-[11.5px] text-faint">Logins, cookies and tokens are hidden in every export.</p>
            </Panel>
          )}
        </>
      )}

      {hex !== null && cap.current && <HexDialog cap={cap.current} no={hex} frames={frames} onJump={setHex} onClose={() => setHex(null)} />}
      {follow !== null && cap.current && <StreamDialog cap={cap.current} no={follow} onClose={() => setFollow(null)} />}
      {help && <HelpDialog onClose={() => setHelp(false)} />}
    </div>
  );
}

