import { useRef, useState } from "react";
import type { Summary } from "./types";

/** Packets over time with a red tick where alerts begin. Drag across it to look at one stretch. */
export function Timeline({ data, range, onRange }: { data: Summary; range: [number, number] | null; onRange: (r: [number, number] | null) => void }) {
  const bins = data.timeline;
  const ref = useRef<SVGSVGElement>(null);
  const [drag, setDrag] = useState<[number, number] | null>(null);
  const max = Math.max(1, ...bins.map((b) => b.packets));
  const W = 960;
  const H = 96;
  const bw = W / Math.max(1, bins.length);
  const span = Math.max(1, data.end - data.start);
  const at = (clientX: number) => {
    const r = ref.current!.getBoundingClientRect();
    return Math.min(1, Math.max(0, (clientX - r.left) / r.width));
  };
  const shown = drag ?? (range ? [(range[0] - data.start) / span, (range[1] - data.start) / span] : null);
  const label = (t: number) => new Date(t).toISOString().slice(11, 19);
  return (
    <div>
      <svg
        ref={ref}
        viewBox={`0 0 ${W} ${H}`}
        className="w-full cursor-crosshair touch-none select-none"
        role="img"
        aria-label={`Traffic over time, ${label(data.start)} to ${label(data.end)}. Drag to pick a stretch.`}
        onPointerDown={(e) => {
          (e.target as Element).setPointerCapture?.(e.pointerId);
          const x = at(e.clientX);
          setDrag([x, x]);
        }}
        onPointerMove={(e) => drag && setDrag([drag[0], at(e.clientX)])}
        onPointerUp={() => {
          if (!drag) return;
          const [a, b] = [Math.min(...drag), Math.max(...drag)];
          setDrag(null);
          onRange(b - a < 0.01 ? null : [data.start + a * span, data.start + b * span]);
        }}
      >
        {bins.map((b, i) => (
          <rect key={i} x={i * bw} width={Math.max(1, bw - 0.5)} y={H - 14 - (b.packets / max) * (H - 24)} height={(b.packets / max) * (H - 24)} fill="var(--node-ext)" />
        ))}
        {bins.map((b, i) => (b.alerts ? <rect key={`a${i}`} x={i * bw} width={Math.max(2, bw)} y={0} height={8} fill="var(--bad)" /> : null))}
        {shown && <rect x={Math.min(...shown) * W} width={Math.abs(shown[1] - shown[0]) * W} y={0} height={H - 14} fill="var(--accent)" opacity={0.18} />}
        <text x={0} y={H - 2} fontSize={10} fill="var(--faint)" fontFamily="var(--font-mono)">
          {label(data.start)}
        </text>
        <text x={W} y={H - 2} fontSize={10} fill="var(--faint)" textAnchor="end" fontFamily="var(--font-mono)">
          {label(data.end)}
        </text>
      </svg>
      <div className="mt-1 flex items-center justify-between text-[11.5px] text-faint">
        <span>{data.downsampled ? "Thinned out for speed. Alerts use every packet." : "Drag to look at one stretch."}</span>
        {range && (
          <button className="chip" onClick={() => onRange(null)}>
            Whole capture
          </button>
        )}
      </div>
    </div>
  );
}
