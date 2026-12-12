import { describe, expect, it } from "vitest";
import type { Alert } from "@packeteye/core";
import { buildStory, clock } from "../src/forensics/storyline";

const alert = (type: Alert["type"], at: number, id = `${type}${at}`): Alert => ({ id, type, severity: "medium", title: type, description: "", src: "10.0.0.5", dst: "203.0.113.9", firstSeen: at, lastSeen: at, count: 1, mitre: { id: "-", name: "-", tactic: "-" }, evidence: {} });

describe("the capture in time order", () => {
  it("puts each stage where its first alert begins, in time order", () => {
    const steps = buildStory([alert("dns_tunnel", 150_000), alert("port_scan", 12_000), alert("beaconing", 70_000), alert("cleartext_creds", 45_000), alert("port_scan", 20_000, "again")], 0);
    expect(steps.map((s) => s.stage)).toEqual(["Recon", "Initial access", "Command and control", "Exfiltration"]);
    expect(steps.map((s) => s.offsetMs)).toEqual([12_000, 45_000, 70_000, 150_000]);
    expect(steps[0].others).toBe(1);
  });
  it("is honest when the order is odd, and empty when there is nothing", () => {
    expect(buildStory([alert("dns_tunnel", 1000), alert("port_scan", 9000)], 0).map((s) => s.stage)).toEqual(["Exfiltration", "Recon"]);
    expect(buildStory([], 0)).toEqual([]);
  });
  it("counts from the start of the capture", () => {
    expect(buildStory([alert("port_scan", 5000)], 3000)[0].offsetMs).toBe(2000);
    expect(clock(75_000)).toBe("01:15");
    expect(clock(3_725_000)).toBe("1:02:05");
  });
});
