import type { Alert, Suppress } from "@packeteye/core";

/** Limits, in one place, so the page and the worker agree. */
export const LIMITS = { warnPackets: 100_000, warnBytes: 40 * 1024 * 1024, hardPackets: 300_000, hardBytes: 120 * 1024 * 1024, timelineBins: 480 };

/** One alert for each kind of finding between two hosts across the whole capture, counted, rather than a new alert every minute. */
export const CAPTURE_DEDUP_MS = 7 * 24 * 3_600_000;

export type Progress = { phase: "reading" | "training" | "dissecting" | "scoring"; packetsParsed: number; flowsBuilt: number; total?: number };

export type Edge = { src: string; dst: string; bytes: number; packets: number; ports: number[]; first: number; last: number };
export type Node = { ip: string; bytes: number; internal: boolean; role: "host" | "gateway" | "external" };

export type Summary = {
  file: string;
  lab: boolean;
  format: "pcap" | "pcapng";
  packets: number;
  skipped: number;
  flows: number;
  bytes: number;
  start: number;
  end: number;
  durationSec: number;
  protocols: Record<string, number>;
  topPorts: { port: number; packets: number }[];
  alerts: Alert[];
  nodes: Node[];
  edges: Edge[];
  /** Packets and alerts per time bin, for the timeline. `downsampled` is true when the capture was big. */
  timeline: { t0: number; t1: number; packets: number; alerts: number }[];
  downsampled: boolean;
  warn: string | null;
  suppressed: { beaconing: number; byType: number };
  configErrors: string[];
  suppress: Suppress;
  /** Alerts the flow engine and detectors would have raised, per type. */
  tls: { ja4: string; hosts: number; snis: string[]; connections: number }[];
};

export type Refusal = { refused: true; reason: string };

export type FrameView = {
  no: number;
  ts: number;
  proto: string;
  src: string;
  dst: string;
  sport: number;
  dport: number;
  length: number;
  captured: number;
  rows: { offset: number; hex: string[]; ascii: string }[];
  /** Offset inside the frame where the data above TCP or UDP starts. */
  payloadAt: number | null;
};

export type { Followed } from "@packeteye/core";
