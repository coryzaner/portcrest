export const PORTCREST_NAME = "PortCrest";
export const PORTCREST_VENDOR = "USB Control";

export function PortCrestMark({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" className={className} aria-hidden="true" focusable="false">
      <rect x="1" y="1" width="62" height="62" rx="14" fill="#13161C"/>
      <path d="M32 7 53 15v15c0 14-8.8 23-21 27C19.8 53 11 44 11 30V15L32 7Z" fill="#1A1E27" stroke="#E5B84B" strokeWidth="2.5"/>
      <path d="M32 45V21m0 15-10-8v-4m10 16 10-9v-3" fill="none" stroke="#E5B84B" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"/>
      <path d="m32 16-5 7h10l-5-7Z" fill="#E5B84B"/>
      <circle cx="22" cy="23" r="3" fill="#E5B84B"/>
      <rect x="39" y="22.5" width="6" height="6" rx="1" fill="#E5B84B"/>
      <circle cx="32" cy="46" r="4" fill="#E5B84B"/>
    </svg>
  );
}

export function PortCrestBrand({ large = false, version }: { large?: boolean; version?: string }) {
  return (
    <div className={large ? "flex items-center gap-4" : "flex items-center gap-3"}>
      <PortCrestMark className={large ? "h-16 w-16 shrink-0" : "h-11 w-11 shrink-0"} />
      <div className="min-w-0">
        <strong className={large ? "block text-2xl font-bold tracking-tight text-foreground" : "block text-lg font-bold leading-tight tracking-tight text-foreground"}>{PORTCREST_NAME}</strong>
        <span className="flex items-center gap-2">
          <span className="block text-[10px] font-semibold uppercase tracking-[0.16em] text-primary">{PORTCREST_VENDOR}</span>
          {version ? <span className="rounded-full border border-primary bg-primary px-1.5 py-0.5 text-[10px] font-semibold text-primary-foreground">{version}</span> : null}
        </span>
      </div>
    </div>
  );
}
