import type { Alert } from "../types";
import { remediation, type Remediation } from "./rules";

export type Narrative = {
  /** One sentence: who did what. */
  what: string;
  /** Frame numbers that are the proof, and a short note on how to read them. */
  receipts: { frames: number[]; note: string };
  /** Commands and steps. */
  next: Remediation;
};

const ev = (a: Alert, k: string) => a.evidence[k];

/** One sentence, built from the numbers in the alert itself. */
export function sentence(a: Alert): string {
  switch (a.type) {
    case "beaconing":
      return `${a.src} called ${a.dst} ${ev(a, "connections")} times, about every ${ev(a, "intervalSec")} seconds, with ${ev(a, "jitterPct")}% jitter${Number(ev(a, "missedCallbacks")) ? ` and ${ev(a, "missedCallbacks")} missed` : ""}. That rhythm is typical of malware checking in, and also of update checkers and sync clients.`;
    case "dns_tunnel":
      return `${a.src} sent a burst of lookups with random-looking names to ${a.dst}. This looks like data sent out through DNS. Some CDN and telemetry names look similar.`;
    case "dga":
      return `${a.src} asked for ${ev(a, "distinctDomains")} names that do not exist and look machine-made. That looks like malware searching for its controller. Only names made of random characters are caught.`;
    case "fast_flux":
      return `${a.src} keeps changing address: ${ev(a, "addresses")} different ones in ten minutes, each valid for seconds.`;
    case "port_scan":
    case "host_sweep":
    case "lateral_sweep":
      return a.description;
    case "arp_spoof":
      return a.description;
    case "name_poisoning":
      return a.description;
    case "cleartext_creds":
      return `${a.src} sent a login (${ev(a, "kind")}, user ${ev(a, "user")}) in the clear to ${a.dst}, where anyone on the path can read it.`;
    case "icmp_tunnel":
      return `${a.src} is sending data to ${a.dst} inside ping packets.`;
    case "http_covert":
      return `${a.src} is sending data to ${a.dst} inside web cookies.`;
    case "fragment_evasion":
      return `${a.src} is splitting packets to ${a.dst} into fragments, a way to dodge tools that inspect whole packets.`;
    case "anomaly":
      return `A flow from ${a.src} to ${a.dst} looks unlike the rest of this network${ev(a, "drivers") ? `, mostly because of ${String(ev(a, "drivers")).split(",")[0]}` : ""}.`;
    case "tls_fingerprint":
      return `${a.src} made an encrypted connection with a handshake that little else on this network uses. A one-off tool can do that too.`;
    default:
      return a.description;
  }
}

/** The three parts of an alert card: what happened, the packets that prove it, and what to do. */
export function narrate(a: Alert): Narrative {
  const frames = a.frames ?? [];
  return {
    what: sentence(a),
    receipts: { frames, note: frames.length ? `Open frame ${frames[0]} in Wireshark and compare with the filter below.` : "No frame numbers were recorded for this alert." },
    next: remediation(a),
  };
}
