import type { ReactNode } from "react";

export interface TableColumn<T> {
  key: string;
  header: string;
  align?: "left" | "right";
  widthClass?: string;
  render: (row: T) => ReactNode;
}

interface DataTableProps<T> {
  columns: TableColumn<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  selectedKey?: string | null;
  onRowClick?: (row: T) => void;
  loading?: boolean;
  emptyMessage?: string;
  maxHeightClass?: string;
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  selectedKey,
  onRowClick,
  loading = false,
  emptyMessage = "No records found.",
  maxHeightClass = "max-h-[420px]",
}: DataTableProps<T>) {
  return (
    <div
      className={`overflow-auto rounded-md border border-[#E2E8F0] bg-white ${maxHeightClass}`}
    >
      <table className="w-full text-left text-xs border-collapse">
        <thead className="sticky top-0 z-10 bg-[#F8FAFC] border-b border-[#E2E8F0]">
          <tr>
            {columns.map((col) => (
              <th
                key={col.key}
                className={`py-2 px-3 text-[11px] font-semibold uppercase tracking-wider text-[#64748B] whitespace-nowrap ${
                  col.align === "right" ? "text-right" : "text-left"
                } ${col.widthClass ?? ""}`}
              >
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-[#E2E8F0]">
          {loading && rows.length === 0 ? (
            <tr>
              <td
                colSpan={columns.length}
                className="py-8 text-center text-xs text-[#64748B]"
              >
                Loading records...
              </td>
            </tr>
          ) : rows.length === 0 ? (
            <tr>
              <td
                colSpan={columns.length}
                className="py-8 text-center text-xs text-[#64748B]"
              >
                {emptyMessage}
              </td>
            </tr>
          ) : (
            rows.map((row) => {
              const key = rowKey(row);
              const isSelected = selectedKey === key;
              return (
                <tr
                  key={key}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  className={`transition ${
                    onRowClick ? "cursor-pointer" : ""
                  } ${
                    isSelected
                      ? "bg-[#EFF6FF]"
                      : "hover:bg-[#F8FAFC]"
                  }`}
                >
                  {columns.map((col) => (
                    <td
                      key={col.key}
                      className={`py-2 px-3 text-[#334155] align-top ${
                        col.align === "right" ? "text-right" : "text-left"
                      }`}
                    >
                      {col.render(row)}
                    </td>
                  ))}
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}

