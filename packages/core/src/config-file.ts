import { MITRE, type AlertType } from "./types";

export type Suppress = { domains: string[]; types: AlertType[] };

/** Names that are periodic on purpose: phone and OS push services, update checks, time sync. Beacon alerts to these are not raised. */
export const BENIGN_NAMES = [
  "push.apple.com",
  "courier.push.apple.com",
  "mtalk.google.com",
  "fcm.googleapis.com",
  "android.clients.google.com",
  "settings-win.data.microsoft.com",
  "windowsupdate.com",
  "update.microsoft.com",
  "delivery.mp.microsoft.com",
  "time.windows.com",
  "ocsp.apple.com",
  "gsp-ssl.ls.apple.com",
  "connectivitycheck.gstatic.com",
  "detectportal.firefox.com",
  "push.services.mozilla.com",
];

export const matchesName = (name: string | undefined, list: string[]): boolean => {
  if (!name) return false;
  const n = name.toLowerCase().replace(/\.$/, "");
  return list.some((d) => n === d || n.endsWith("." + d));
};

const DOMAIN = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$/i;

/**
 * Reads `.packeteye.yaml`: which names and alert types to leave out.
 *
 *     suppress:
 *       domains:
 *         - updates.corp.example
 *       types:
 *         - lateral_sweep
 */
export function parseConfigFile(text: string): { suppress: Suppress; errors: string[] } {
  const out: Suppress = { domains: [], types: [] };
  const errors: string[] = [];
  let section: "domains" | "types" | null = null;
  let inSuppress = false;
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.replace(/#.*$/, "").trimEnd();
    if (!line.trim()) return;
    const n = i + 1;
    if (/^suppress:\s*$/.test(line)) {
      inSuppress = true;
      section = null;
      return;
    }
    if (!/^\s/.test(line)) {
      inSuppress = false;
      section = null;
      errors.push(`Line ${n}: unknown key "${line.trim()}".`);
      return;
    }
    const key = /^\s+(domains|types):\s*$/.exec(line);
    if (key) {
      if (!inSuppress) errors.push(`Line ${n}: "${key[1]}" must sit under suppress.`);
      section = key[1] as "domains" | "types";
      return;
    }
    const item = /^\s+-\s*(\S+)\s*$/.exec(line);
    if (!item || !section) {
      errors.push(`Line ${n}: expected a list item under domains or types.`);
      return;
    }
    const v = item[1].replace(/^["']|["']$/g, "");
    if (section === "domains") {
      if (!DOMAIN.test(v)) errors.push(`Line ${n}: "${v}" is not a domain name.`);
      else out.domains.push(v.toLowerCase());
    } else if (!(v in MITRE)) errors.push(`Line ${n}: "${v}" is not an alert type (${Object.keys(MITRE).join(", ")}).`);
    else out.types.push(v as AlertType);
  });
  return { suppress: out, errors };
}
