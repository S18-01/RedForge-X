"use client";

type Props = {
  onZoomIn: () => void;
  onZoomOut: () => void;
  onReset: () => void;
  spinning: boolean;
  onToggleSpin: () => void;
};

const square =
  "grid h-9 w-9 place-items-center rounded-md border border-slate-600 bg-slate-900/90 text-lg font-semibold text-slate-100 hover:bg-slate-800";
const wide =
  "rounded-md border border-slate-600 bg-slate-900/90 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-800";

export default function GraphControls({ onZoomIn, onZoomOut, onReset, spinning, onToggleSpin }: Props) {
  return (
    <div className="absolute bottom-3 right-3 flex flex-col items-end gap-1.5">
      <button type="button" onClick={onZoomIn} aria-label="Zoom in" className={square}>
        +
      </button>
      <button type="button" onClick={onZoomOut} aria-label="Zoom out" className={square}>
        −
      </button>
      <button type="button" onClick={onReset} className={wide}>
        Reset view
      </button>
      <button type="button" onClick={onToggleSpin} className={wide}>
        {spinning ? "Pause rotation" : "Rotate"}
      </button>
    </div>
  );
}
