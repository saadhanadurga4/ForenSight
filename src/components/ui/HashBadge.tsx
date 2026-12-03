import { useState } from "react";
import { Check, Copy } from "lucide-react";

interface HashBadgeProps {
  hash: string | null | undefined;
  prefixChars?: number;
  full?: boolean;
  className?: string;
}

export function HashBadge({
  hash,
  prefixChars = 14,
  full = false,
  className = "",
}: HashBadgeProps) {
  const [copied, setCopied] = useState(false);

  if (!hash) {
    return <span className="font-mono text-xs text-[#64748B]">—</span>;
  }

  const display = full || hash.length <= prefixChars ? hash : `${hash.slice(0, prefixChars)}...`;

  async function handleCopy(e: React.MouseEvent) {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(hash ?? "");
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 font-mono text-[11px] text-[#0F172A] bg-[#F1F5F9] border border-[#E2E8F0] rounded px-1.5 py-0.5 ${
        full ? "break-all" : ""
      } ${className}`}
      title={hash}
    >
      <span>{display}</span>
      <button
        type="button"
        onClick={handleCopy}
        aria-label="Copy SHA-256 hash"
        className="text-[#64748B] hover:text-[#1D4ED8] transition shrink-0"
      >
        {copied ? (
          <Check className="w-3 h-3 text-[#065F46]" />
        ) : (
          <Copy className="w-3 h-3" />
        )}
      </button>
    </span>
  );
}

