import type * as React from "react";

type IconProps = React.SVGProps<SVGSVGElement>;

const base: IconProps = {
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 1.8,
  strokeLinecap: "round",
  strokeLinejoin: "round",
  "aria-hidden": true,
};

export function BrandMark({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path
        d="M16 3L27.26 9.5V22.5L16 29L4.74 22.5V9.5L16 3Z"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="9.5" r="2.2" fill="currentColor" />
      <circle cx="10.2" cy="19.5" r="2.2" fill="currentColor" />
      <circle cx="21.8" cy="19.5" r="2.2" fill="currentColor" />
      <path
        d="M16 11.7L11.5 17.6M16 11.7L20.5 17.6M12.4 19.5H19.6"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
    </svg>
  );
}

export const IconZap = (p: IconProps) => (
  <svg {...base} {...p}><path d="M13 2L3 14h7l-1 8 10-12h-7l1-8z" /></svg>
);
export const IconGlobe = (p: IconProps) => (
  <svg {...base} {...p}><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18" /></svg>
);
export const IconMap = (p: IconProps) => (
  <svg {...base} {...p}><path d="M9 18l-6 3V6l6-3 6 3 6-3v15l-6 3-6-3z" /><path d="M9 3v15M15 6v15" /></svg>
);
export const IconCrosshair = (p: IconProps) => (
  <svg {...base} {...p}><circle cx="12" cy="12" r="8" /><path d="M12 2v4M12 18v4M2 12h4M18 12h4" /><circle cx="12" cy="12" r="2" /></svg>
);
export const IconDatabase = (p: IconProps) => (
  <svg {...base} {...p}><ellipse cx="12" cy="5" rx="8" ry="3" /><path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6" /></svg>
);
export const IconHardDrive = (p: IconProps) => (
  <svg {...base} {...p}><path d="M22 12H2M5.45 5.11L2 12v6a2 2 0 002 2h16a2 2 0 002-2v-6l-3.45-6.89A2 2 0 0016.76 4H7.24a2 2 0 00-1.79 1.11z" /><path d="M6 16h.01M10 16h.01" /></svg>
);
export const IconDownload = (p: IconProps) => (
  <svg {...base} {...p}><path d="M12 3v12M7 10l5 5 5-5M5 21h14" /></svg>
);
export const IconRefresh = (p: IconProps) => (
  <svg {...base} {...p}><path d="M21 12a9 9 0 11-2.64-6.36" /><path d="M21 3v6h-6" /></svg>
);
export const IconShieldCheck = (p: IconProps) => (
  <svg {...base} {...p}><path d="M12 2l7 3v6c0 5-3.1 8.9-7 11-3.9-2.1-7-6-7-11V5l7-3z" /><path d="M9 12l2 2 4-4" /></svg>
);
export const IconAlert = (p: IconProps) => (
  <svg {...base} {...p}><path d="M12 9v4M12 17h.01M10.3 3.9L1.8 18.6A2 2 0 003.5 21.6h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z" /></svg>
);
export const IconCheck = (p: IconProps) => (
  <svg {...base} {...p}><path d="M20 6L9 17l-5-5" /></svg>
);
export const IconXCircle = (p: IconProps) => (
  <svg {...base} {...p}><circle cx="12" cy="12" r="9" /><path d="M15 9l-6 6M9 9l6 6" /></svg>
);
export const IconLock = (p: IconProps) => (
  <svg {...base} {...p}><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 018 0v4" /></svg>
);
export const IconKey = (p: IconProps) => (
  <svg {...base} {...p}><circle cx="8" cy="15" r="4" /><path d="M10.85 12.15L20 3M17 6l3 3M14 9l2 2" /></svg>
);
export const IconQr = (p: IconProps) => (
  <svg {...base} {...p}><rect x="3" y="3" width="7" height="7" rx="1" /><rect x="14" y="3" width="7" height="7" rx="1" /><rect x="3" y="14" width="7" height="7" rx="1" /><path d="M14 14h3v3h-3zM18 18h3v3h-3zM18 14h3M14 19h2" /></svg>
);
export const IconServer = (p: IconProps) => (
  <svg {...base} {...p}><rect x="2" y="3" width="20" height="7" rx="1.5" /><rect x="2" y="14" width="20" height="7" rx="1.5" /><circle cx="6" cy="6.5" r="1" /><circle cx="6" cy="17.5" r="1" /></svg>
);
export const IconTerminal = (p: IconProps) => (
  <svg {...base} {...p}><path d="M4 17l6-6-6-6M12 19h8" /></svg>
);
export const IconClock = (p: IconProps) => (
  <svg {...base} {...p}><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 3" /></svg>
);
export const IconSearch = (p: IconProps) => (
  <svg {...base} {...p}><circle cx="11" cy="11" r="7" /><path d="M21 21l-4.35-4.35" /></svg>
);
export const IconCompass = (p: IconProps) => (
  <svg {...base} {...p}><circle cx="12" cy="12" r="9" /><path d="M16.2 7.8l-2.1 6.3-6.3 2.1 2.1-6.3 6.3-2.1z" /></svg>
);
export const IconAnchor = (p: IconProps) => (
  <svg {...base} {...p}><circle cx="12" cy="5" r="2.5" /><path d="M12 7.5V21M5 13H2a10 10 0 0020 0h-3" /></svg>
);
export const IconCopy = (p: IconProps) => (
  <svg {...base} {...p}><rect x="9" y="9" width="12" height="12" rx="2" /><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1" /></svg>
);
export const IconSort = (p: IconProps) => (
  <svg {...base} {...p}><path d="M8 7l4-4 4 4M16 17l-4 4-4-4" /></svg>
);
export const IconShare = (p: IconProps) => (
  <svg {...base} {...p}><circle cx="18" cy="5" r="3" /><circle cx="6" cy="12" r="3" /><circle cx="18" cy="19" r="3" /><path d="M8.59 13.51l6.83 3.98M15.41 6.51l-6.82 3.98" /></svg>
);
export const IconUpload = (p: IconProps) => (
  <svg {...base} {...p}><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M17 8l-5-5-5 5M12 3v12" /></svg>
);
export const IconLink = (p: IconProps) => (
  <svg {...base} {...p}><path d="M10 13a5 5 0 007.54.54l3-3a5 5 0 00-7.07-7.07l-1.72 1.71" /><path d="M14 11a5 5 0 00-7.54-.54l-3 3a5 5 0 007.07 7.07l1.71-1.71" /></svg>
);
