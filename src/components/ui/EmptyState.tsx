import type { ReactNode } from "react";

interface EmptyStateProps {
  title: string;
  description?: string;
  action?: ReactNode;
}

export function EmptyState({ title, description, action }: EmptyStateProps) {
  return (
    <div className="rounded-md border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-6 py-8 text-center space-y-2">
      <div className="text-sm font-medium text-[#0F172A]">{title}</div>
      {description && (
        <p className="text-xs text-[#64748B] max-w-md mx-auto">{description}</p>
      )}
      {action && <div className="pt-2">{action}</div>}
    </div>
  );
}

