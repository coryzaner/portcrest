import type { ReactNode } from "react";

type IconProps = { className?: string; title?: string };

function Svg({ className, title, children }: IconProps & { children: ReactNode }) {
  return (
    <svg className={className} viewBox="0 0 32 32" width="32" height="32" role="img" aria-hidden={title ? undefined : true} aria-label={title} fill="none">
      {title ? <title>{title}</title> : null}
      {children}
    </svg>
  );
}

export function PlugIcon({ className, title }: IconProps) {
  return (
    <Svg className={className} title={title}>
      <path d="M11 4v7M21 4v7" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      <path d="M8 11h16v4a8 8 0 0 1-8 8 8 8 0 0 1-8-8v-4Z" stroke="currentColor" strokeWidth="2" />
      <path d="M16 23v5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </Svg>
  );
}

export function MicrosoftIcon({ className, title }: IconProps) {
  return (
    <Svg className={className} title={title}>
      <rect x="4" y="4" width="11" height="11" rx="1.5" fill="#e4be68" />
      <rect x="17" y="4" width="11" height="11" rx="1.5" fill="#7eb6d9" />
      <rect x="4" y="17" width="11" height="11" rx="1.5" fill="#7dcea0" />
      <rect x="17" y="17" width="11" height="11" rx="1.5" fill="#d98b7e" />
    </Svg>
  );
}

export function PurviewIcon({ className, title }: IconProps) {
  return (
    <Svg className={className} title={title}>
      <path d="M16 3.5 27 8v8.2c0 6.1-4.4 10.4-11 12.3C9.4 26.6 5 22.3 5 16.2V8L16 3.5Z" stroke="#e4be68" strokeWidth="2" />
      <path d="M11 16.2 14.4 19.5 21.2 12.4" stroke="#7dcea0" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </Svg>
  );
}

export function SiemIcon({ className, title }: IconProps) {
  return (
    <Svg className={className} title={title}>
      <circle cx="16" cy="16" r="3" fill="#e4be68" />
      <path d="M16 6a10 10 0 0 1 10 10" stroke="#7eb6d9" strokeWidth="2" strokeLinecap="round" />
      <path d="M16 10a6 6 0 0 1 6 6" stroke="#7dcea0" strokeWidth="2" strokeLinecap="round" />
      <path d="M6 16a10 10 0 0 1 4.2-8.1" stroke="#d98b7e" strokeWidth="2" strokeLinecap="round" />
      <path d="M8.8 22.5A10 10 0 0 0 16 26" stroke="#e4be68" strokeWidth="2" strokeLinecap="round" />
    </Svg>
  );
}

export function ActiveDirectoryIcon({ className, title }: IconProps) {
  return (
    <Svg className={className} title={title}>
      <circle cx="16" cy="6.5" r="2.5" stroke="#e4be68" strokeWidth="2" />
      <circle cx="8" cy="24" r="2.5" stroke="#7eb6d9" strokeWidth="2" />
      <circle cx="24" cy="24" r="2.5" stroke="#7dcea0" strokeWidth="2" />
      <path d="M16 9v6.5M16 15.5 8 21.5M16 15.5 24 21.5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </Svg>
  );
}

export function ClamavIcon({ className, title }: IconProps) {
  return (
    <Svg className={className} title={title}>
      <path d="M16 3.5 27 8v8.2c0 6.1-4.4 10.4-11 12.3C9.4 26.6 5 22.3 5 16.2V8L16 3.5Z" stroke="#7dcea0" strokeWidth="2" />
      <circle cx="16" cy="15" r="3.2" stroke="#e4be68" strokeWidth="2" />
      <path d="M16 11.2V9.5M16 20.5v1.8M12.2 15H10.4M21.6 15h-1.8M13.2 12.2l-1.2-1.2M20 19l1.2 1.2M18.8 12.2 20 11M12 19l1.2-1.2" stroke="#e4be68" strokeWidth="1.6" strokeLinecap="round" />
    </Svg>
  );
}

export function IntuneIcon({ className, title }: IconProps) {
  return (
    <Svg className={className} title={title}>
      <rect x="6" y="5" width="20" height="16" rx="2" stroke="#7eb6d9" strokeWidth="2" />
      <path d="M12 25h8M16 21v4" stroke="#7eb6d9" strokeWidth="2" strokeLinecap="round" />
      <path d="M11 13.5 14.2 16.6 21 10.5" stroke="#e4be68" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </Svg>
  );
}

export function DefenderIcon({ className, title }: IconProps) {
  return (
    <Svg className={className} title={title}>
      <path d="M16 3.5 27 8v8.2c0 6.1-4.4 10.4-11 12.3C9.4 26.6 5 22.3 5 16.2V8L16 3.5Z" stroke="#7eb6d9" strokeWidth="2" />
      <path d="M16 10v8M12 14h8" stroke="#e4be68" strokeWidth="2" strokeLinecap="round" />
    </Svg>
  );
}

export function WebhookIcon({ className, title }: IconProps) {
  return (
    <Svg className={className} title={title}>
      <circle cx="10" cy="20" r="3" stroke="#e4be68" strokeWidth="2" />
      <circle cx="22" cy="20" r="3" stroke="#7eb6d9" strokeWidth="2" />
      <circle cx="16" cy="10" r="3" stroke="#7dcea0" strokeWidth="2" />
      <path d="M13.4 12.2 11.2 17.2M18.6 12.2 20.8 17.2M13 20h6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </Svg>
  );
}
