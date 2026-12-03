import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import type { ReactNode } from "react";

export type AlertTone = "error" | "success" | "warning" | "info";

const ALERT_STYLES: Record<AlertTone, string> = {
  error: "bg-[#FEF2F2] border-[#FECACA] text-[#991B1B]",
  success: "bg-[#ECFDF5] border-[#A7F3D0] text-[#065F46]",
  warning: "bg-[#FFFBEB] border-[#FDE68A] text-[#92400E]",
  info: "bg-[#EFF6FF] border-[#BFDBFE] text-[#1E40AF]",
};

interface InlineAlertProps {
  tone: AlertTone;
  title?: string;
  children: ReactNode;
  className?: string;
}

export function InlineAlert({
  tone,
  title,
  children,
  className = "",
}: InlineAlertProps) {
  const Icon =
    tone === "error"
      ? ShieldAlert
      : tone === "success"
      ? CheckCircle2
      : tone === "warning"
      ? AlertTriangle
      : Info;

  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={`rounded-md border px-3.5 py-2.5 text-xs flex items-start gap-2.5 ${ALERT_STYLES[tone]} ${className}`}
    >
      <Icon className="w-4 h-4 shrink-0 mt-0.5" />
      <div className="space-y-0.5 flex-1">
        {title && <div className="font-semibold">{title}</div>}
        <div className="leading-relaxed">{children}</div>
      </div>
    </div>
  );
}

