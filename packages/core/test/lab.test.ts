import { describe, expect, it } from "vitest";
import { LAB_IDS, LAB_SNAP, Sensor, labCapture, readCapture, trainBaseline, writeCapture, type Alert } from "../src";

const run = (id: (typeof LAB_IDS)[number], format: "pcap" | "pcapng" = "pcap") => {
  const lab = labCapture(id);
  // Written the way the page writes them: frames cut to the snap length.
  const bytes = writeCapture(lab.packets, { format, snap: LAB_SNAP });
  expect(bytes.length, "a one-click lab capture must stay small").toBeLessThan(25 * 1024 * 1024);
  const cap = readCapture(bytes);
  expect(cap.error).toBeUndefined();
  const alerts: Alert[] = [];
  const sensor = new Sensor({ model: trainBaseline({ seed: 99, minutes: 8 }), onAlert: (a, isNew) => isNew && alerts.push(a) });
  for (const p of cap.packets) sensor.ingest(p);
  sensor.flows.flush();
  return { lab, cap, alerts, sensor };
};

describe("lab captures", () => {
  it("are the same every time", () => {
    const a = writeCapture(labCapture("c2-exfil").packets);
    const b = writeCapture(labCapture("c2-exfil").packets);
    expect(a).toEqual(b);
  });

  for (const id of LAB_IDS) {
    it(`${id}: reports what it contains and nothing it forbids`, () => {
      const { lab, alerts, cap } = run(id);
      const types = new Set(alerts.map((a) => a.type));
      for (const t of lab.expect) expect(types.has(t as never), `${id} should raise ${t}; got ${[...types].join(", ")}`).toBe(true);
      for (const t of lab.forbid) expect(types.has(t as never), `${id} must not raise ${t}`).toBe(false);
      for (const a of alerts) expect(a.frames?.length ?? 0, `${a.type} has no frames`).toBeGreaterThanOrEqual(1);
      expect(cap.packets.length).toBeGreaterThan(500);
      expect(cap.packets.length, "stay under the warning size").toBeLessThan(100_000);
    });
  }

  it("the clean office raises no alerts at all", () => {
    const { alerts } = run("clean");
    expect(alerts.map((a) => `${a.type}: ${a.title}`)).toEqual([]);
  });

  it("other seeds of the clean office raise nothing either", () => {
    for (const seed of [101, 102, 103]) {
      const cap = readCapture(writeCapture(labCapture("clean", seed).packets, { snap: LAB_SNAP }));
      const alerts: Alert[] = [];
      const sensor = new Sensor({ model: trainBaseline({ seed: 99, minutes: 8 }), onAlert: (a, isNew) => isNew && alerts.push(a) });
      for (const p of cap.packets) sensor.ingest(p);
      sensor.flows.flush();
      expect(alerts.map((a) => `seed ${seed}: ${a.title}`)).toEqual([]);
    }
  });

  it("works through pcapng too", () => {
    const { alerts } = run("lateral", "pcapng");
    expect(alerts.some((a) => a.type === "arp_spoof")).toBe(true);
  });
});
