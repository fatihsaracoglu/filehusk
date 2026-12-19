/** A deliberately small icon set: 16 px, 1.5 px stroke, currentColor. */
import type { ReactNode } from 'react';

function Svg({ children, className }: { children: ReactNode; className?: string | undefined }) {
  return (
    <svg
      className={className ? `icon ${className}` : 'icon'}
      width="16"
      height="16"
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {children}
    </svg>
  );
}

type P = { className?: string };

export const ChevronIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="M6 3.5 10.5 8 6 12.5" />
  </Svg>
);
export const CloseIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="m4 4 8 8M12 4l-8 8" />
  </Svg>
);
export const CheckIcon = ({ className }: P) => (
  <Svg className={className}>
    <path className="draw" pathLength="1" d="m3.5 8.5 3 3 6-7" />
  </Svg>
);
export const AlertIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="M8 2.25 14.25 13.5H1.75Z" />
    <path d="M8 6.5v3M8 11.75v.01" />
  </Svg>
);
export const InfoIcon = ({ className }: P) => (
  <Svg className={className}>
    <circle cx="8" cy="8" r="6.25" />
    <path d="M8 7.25V11M8 5v.01" />
  </Svg>
);
export const EyeIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8Z" />
    <circle cx="8" cy="8" r="2" />
  </Svg>
);
export const EyeOffIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8Z" />
    <circle cx="8" cy="8" r="2" />
    <path d="m2.5 2.5 11 11" />
  </Svg>
);
export const FolderIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="M1.75 4.25a1 1 0 0 1 1-1h3.4l1.5 1.5h5.6a1 1 0 0 1 1 1v6.5a1 1 0 0 1-1 1H2.75a1 1 0 0 1-1-1Z" />
  </Svg>
);
export const FileIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="M4 1.75h5l3 3v9.5H4Z" />
    <path d="M9 1.75v3h3" />
  </Svg>
);
export const PlusIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="M8 3v10M3 8h10" />
  </Svg>
);
export const SunIcon = ({ className }: P) => (
  <Svg className={className}>
    <circle cx="8" cy="8" r="2.75" />
    <path d="M8 1.5v1.25M8 13.25v1.25M1.5 8h1.25M13.25 8h1.25M3.4 3.4l.9.9M11.7 11.7l.9.9M3.4 12.6l.9-.9M11.7 4.3l.9-.9" />
  </Svg>
);
export const MoonIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="M13.25 9.6A5.5 5.5 0 1 1 6.4 2.75a4.5 4.5 0 0 0 6.85 6.85Z" />
  </Svg>
);
export const MonitorIcon = ({ className }: P) => (
  <Svg className={className}>
    <rect x="1.75" y="2.75" width="12.5" height="8.5" rx="1.25" />
    <path d="M5.5 14h5M8 11.25V14" />
  </Svg>
);
export const HelpIcon = ({ className }: P) => (
  <Svg className={className}>
    <circle cx="8" cy="8" r="6.25" />
    <path d="M6.25 6.25a1.85 1.85 0 0 1 3.6.6c0 1.25-1.85 1.6-1.85 2.65M8 11.5v.01" />
  </Svg>
);
export const TrayIcon = ({ className }: P) => (
  <Svg className={className}>
    <path className="tray-arrow" d="M8 1.75v7M5.25 6.25 8 9l2.75-2.75" />
    <path d="M1.75 9.75h3l1 1.75h4.5l1-1.75h3v3.5a1 1 0 0 1-1 1H2.75a1 1 0 0 1-1-1Z" />
  </Svg>
);
export const SlidersIcon = ({ className }: P) => (
  <Svg className={className}>
    <path d="M2 4.5h7M12 4.5h2M2 11.5h2M7 11.5h7" />
    <circle cx="10.5" cy="4.5" r="1.5" />
    <circle cx="5.5" cy="11.5" r="1.5" />
  </Svg>
);

/** The brand mark: a file whose folded corner is a husk leaf. Same drawing as public/icons/icon.svg. */
const PAGE = 'M152 88h116c0 104 52 162 132 164v140a32 32 0 0 1-32 32H152a32 32 0 0 1-32-32V120a32 32 0 0 1 32-32z';
const LEAF = 'M292 88c72 8 106 62 108 140-68-6-108-56-108-140z';

export const Mark = () => (
  <svg className="mark" width="24" height="24" viewBox="0 0 512 512" aria-hidden="true" focusable="false">
    <rect width="512" height="512" rx="112" fill="currentColor" />
    <path d={PAGE} fill="var(--mark-paper)" />
    <path className="leaf" d={LEAF} fill="var(--mark-leaf)" />
  </svg>
);

/**
 * The mark acting out a running job: encrypting clears the writing off the
 * page and closes the leaf over its corner, decrypting plays that backwards,
 * and verifying sends an outline of the leaf outwards. At rest it is the mark.
 */
export const JobMark = ({ kind }: { kind: 'encrypt' | 'decrypt' | 'verify' }) => (
  <svg className={`mark job-mark job-${kind}`} width="40" height="40" viewBox="0 0 512 512" aria-hidden="true" focusable="false">
    <rect width="512" height="512" rx="112" fill="currentColor" />
    <path d={PAGE} fill="var(--mark-paper)" />
    <path className="line line-1" d="M160 196h92v30h-92z" fill="var(--mark-line)" />
    <path className="line line-2" d="M160 268h196v30H160z" fill="var(--mark-line)" />
    <path className="line line-3" d="M160 340h196v30H160z" fill="var(--mark-line)" />
    <path className="echo" d={LEAF} fill="none" stroke="var(--mark-leaf)" strokeWidth="14" />
    <path className="leaf" d={LEAF} fill="var(--mark-leaf)" />
  </svg>
);
