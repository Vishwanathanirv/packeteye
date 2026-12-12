import rigor from "../../../../reports/rigor.json";
import { num } from "../lib";
import { Kpi, Panel } from "../ui";

const pct = (v: number | null) => (v === null ? "–" : `${v}%`);

function Table({ head, rows, label }: { head: string[]; rows: (string | number)[][]; label: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[28rem] text-left text-[13px]" aria-label={label}>
        <thead>
          <tr className="text-[11.5px] uppercase tracking-wide text-faint">
            {head.map((h, i) => (
              <th key={h} className={`px-4 py-2 font-semibold ${i ? "text-right" : ""}`}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-t border-line">
              {r.map((c, j) => (
                <td key={j} className={`px-4 py-2 ${j ? "lcd text-right" : ""}`}>
                  {c}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const realScore = (rows: { expected: string | null; result: string }[]) => {
  const attacks = rows.filter((c) => c.expected);
  const clean = rows.filter((c) => !c.expected);
  return `${attacks.filter((c) => c.result === "found").length} of ${attacks.length} described attacks found, ${clean.filter((c) => c.result === "clean").length} of ${clean.length} ordinary captures left clean.`;
};

export function Rigor() {
  const r = rigor;
  const dns = r.dns;
  return (
    <div className="space-y-5">
      <div>
        <h1 className="display text-[1.6rem] font-bold leading-tight">Measured</h1>
        <p className="mt-2 max-w-2xl text-[0.95rem] text-muted">Every number here comes from one measured run.</p>
        <p className="lcd mt-2 text-[12px] text-faint">
          {new Date(r.generatedAt).toISOString().slice(0, 16).replace("T", " ")} UTC
        </p>
        <p className="mt-2 max-w-2xl text-[13px] text-warn">{r.inputs}</p>
        <p className="mt-1 max-w-2xl text-[13px] text-warn">{r.realCaptures ? "Real public captures are measured below, in their own table. All other figures use synthetic inputs." : "No capture from real traffic has been run through these checks."}</p>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Kpi label="Read and detect" value={`${num(r.throughput[0].withDetectionPacketsPerSec)}/s`} sub="packets, Node, synthetic" />
        <Kpi label="Beacons found, 20% jitter" value={pct(r.beacon.rows[2].recallPct)} sub="synthetic, 10% lost" />
        <Kpi label="False alerts, generated office" value={r.benign.totalAlerts} sub={`synthetic, ${r.benign.runs.length} captures`} tone={r.benign.totalAlerts ? "bad" : undefined} />
        <Kpi label="Planted logins in exports" value={r.masking.appearances} sub={`of ${r.masking.planted} planted, ${r.masking.exports} exports`} tone={r.masking.appearances ? "bad" : undefined} />
      </div>

      <Panel title="Reading speed">
        <Table label="Reading speed" head={["Format", "Packets", "MB", "Packets/s", "MB/s", "With detection, packets/s"]} rows={r.throughput.map((t) => [t.format, num(t.packets), t.megabytes, num(t.packetsPerSec), t.megabytesPerSec, num(t.withDetectionPacketsPerSec)])} />
        <p className="px-4 py-3 text-[11.5px] text-faint">Best of three runs in Node, one thread. A browser tab is slower. The packets/s columns are Node figures.</p>
      </Panel>

      <Panel title="Beacons found, by jitter">
        <Table label="Beacon recall" head={["Jitter", "Trials", "Found", "Share"]} rows={r.beacon.rows.map((b) => [`${b.jitterPct}%`, b.trials, b.detected, pct(b.recallPct)])} />
        <p className="px-4 py-3 text-[11.5px] text-faint">
          Periods of 30, 60 and 300 seconds, 30 to 60 callbacks, {r.beacon.lossPct}% of callbacks dropped. Control: {num(r.beacon.randomTiming.trials)} runs of random timing, {r.beacon.randomTiming.flagged} called a beacon ({pct(r.beacon.randomTiming.falsePositivePct)}).
        </p>
      </Panel>

      <Panel title="DNS">
        <Table label="Generated names" head={["Names", "Flagged"]} rows={[["Random letters and digits (2,000)", pct(dns.dga.random)], ["Two dictionary words joined (1,000)", pct(dns.dga.dictionary)], [`Well-known site names (${dns.wordCount})`, pct(dns.dga.knownNamesFlagged)]]} />
        <p className="px-4 pb-3 text-[11.5px] text-faint">Dictionary names are not caught: they read like words. This is a known gap, not a rounding error.</p>
        <Table label="Tunnel bursts" head={["Queries in the burst", "Runs", "Found", "Share"]} rows={dns.tunnel.map((t) => [t.queries, t.runs, t.detected, pct(t.recallPct)])} />
        <p className="px-4 py-3 text-[11.5px] text-faint">
          {dns.cdnLookalikes.queries} long CDN-style names in one burst raised {dns.cdnLookalikes.falseTunnelAlerts} tunnel alerts. The names are made up in the pattern of Akamai, CloudFront, Google Video and Fastly hosts.
        </p>
      </Panel>

      <Panel title="Clean office captures">
        {r.realCaptures && (
          <>
            <p className="mb-2 max-w-2xl text-[13px] text-muted">
              Public files from the Wireshark sample-captures wiki, not kept in this repository because their licence is not stated. What each one is, and the alert expected, comes from the wiki's own description of the file. The expectations were written after a first look at what the engine raised, so they are not blind. {realScore(r.realCaptures.rows)}
            </p>
            <Table
              label="Real public captures"
              head={["Capture", "Packets", "Source says", "Expected", "Raised", "Result"]}
              rows={r.realCaptures.rows.map((c) => [c.file, num(c.packets), c.says, c.expected ?? "nothing", c.raised.length ? c.raised.join(", ") : "nothing", c.result])}
            />
            <p className="mt-2 max-w-2xl text-[13px] text-muted">A tiny set, picked by the author, not a benchmark of real-world accuracy. The two one-port nmap scans and the idle scan are missed because the scan detector needs several ports. A Telnet login typed one key at a time is not put back together. The remote shell on the DNS port is not recognised. The OS scan that also raised a flood alert counts as found.</p>
          </>
        )}
        <Table label="Clean captures" head={["Seed", "Packets", "Alerts"]} rows={r.benign.runs.map((c) => [c.seed, num(c.packets), c.alerts ? `${c.alerts}: ${c.types.join(", ")}` : 0])} />
        <p className="px-4 py-3 text-[11.5px] text-faint">HTTPS and QUIC from CDNs, video, mDNS, ping, and push keep-alives to Apple, Google and Microsoft. Any alert here is a false alarm.</p>
      </Panel>

      <Panel title="Attack captures (built from the expected list, so this checks wiring, not detection rate)">
        <Table label="Attack captures" head={["Capture", "Expected", "Found"]} rows={r.attacks.map((a) => [a.capture, a.expected.length, `${a.found.length}${a.framesPresent ? " · frames cited" : " · frames missing"}`])} />
      </Panel>

      <Panel title="Hostile files">
        <Table label="Hostile files" head={["File", "Refused with", "ms"]} rows={r.hostile.rows.map((h) => [h.name, h.code ?? "not refused", h.ms])} />
        <p className="px-4 py-3 text-[11.5px] text-faint">Best of seven. The limit is 5 ms.</p>
      </Panel>

      <Panel title="Known limits">
        <ul className="divide-y divide-line">
          {r.limits.map((l) => (
            <li key={l.id} className="px-4 py-3">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h3 className="text-sm font-semibold">{l.title}</h3>
                <span className={`text-[11.5px] font-semibold ${l.checked ? "text-ok" : "text-faint"}`}>{l.checked ? "Checked on this run" : "Stated"}</span>
              </div>
              <p className="mt-1 text-[13px] leading-relaxed text-muted">{l.detail}</p>
              <p className="lcd mt-1.5 text-[11.5px] text-faint">{l.result}</p>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  );
}
