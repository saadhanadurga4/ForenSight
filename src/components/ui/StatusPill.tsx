import type { ReactNode } from "react";

export type PillTone = "success" | "warning" | "danger" | "info" | "neutral";

const TONE_STYLES: Record<PillTone, string> = {
  success: "bg-[#ECFDF5] text-[#065F46] border-[#A7F3D0]",
  warning: "bg-[#FFFBEB] text-[#92400E] border-[#FDE68A]",
  danger: "bg-[#FEF2F2] text-[#991B1B] border-[#FECACA]",
  info: "bg-[#EFF6FF] text-[#1E40AF] border-[#BFDBFE]",
  neutral: "bg-[#F1F5F9] text-[#475569] border-[#CBD5E1]",
};

interface StatusPillProps {
  tone?: PillTone;
  children: ReactNode;
  className?: string;
}

export function StatusPill({
  tone = "neutral",
  children,
  className = "",
}: StatusPillProps) {
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-medium border whitespace-nowrap ${TONE_STYLES[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

