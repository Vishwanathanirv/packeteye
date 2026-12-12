/** Hides credentials in raw bytes before they are shown or exported. The bytes keep their length, so offsets still line up. */
export function maskPayload(bytes: Uint8Array): Uint8Array {
  const out = bytes.slice();
  const text = Array.from(out, (b) => String.fromCharCode(b)).join("");
  const hide = (re: RegExp) => {
    for (const m of text.matchAll(re)) {
      const start = (m.index ?? 0) + m[0].length - m[1].length;
      for (let i = start; i < start + m[1].length; i++) out[i] = 0x2a;
    }
  };
  hide(/(?:proxy-)?authorization:\s*([^\r\n]+)/gi);
  hide(/x-[a-z-]*(?:key|token|auth|secret)[a-z-]*:\s*([^\r\n]+)/gi);
  hide(/(?:^|\r\n)cookie:\s*([^\r\n]+)/gi);
  hide(/set-cookie:\s*([^\r\n]+)/gi);
  hide(/(?:^|\r?\n)PASS\s+([^\r\n]+)/gi);
  hide(/(?:password|passwd|pwd|secret|token|api[_-]?key)=([^&\s\r\n]+)/gi);
  return out;
}

/** The same for text that will be shown or exported. */
export function maskText(s: string): string {
  return s
    .replace(/((?:proxy-)?authorization:\s*)[^\r\n]+/gi, "$1****")
    .replace(/((?:set-)?cookie:\s*)[^\r\n]+/gi, "$1****")
    .replace(/((?:password|passwd|pwd|secret|token|api[_-]?key)=)[^&\s]+/gi, "$1****");
}
