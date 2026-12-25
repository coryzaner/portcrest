"use client";

import { type ColumnDef, flexRender, getCoreRowModel, getPaginationRowModel, getSortedRowModel, type SortingState, useReactTable } from "@tanstack/react-table";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Button } from "../ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "../ui/dropdown-menu";
import { Input } from "../ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../ui/table";

export type OpsFacet<T> = {
  id: string;
  label: string;
  options: { value: string; label: string }[];
  value: (row: T) => string;
};

const NO_FACETS: OpsFacet<never>[] = [];

export function OpsTable<T>({
  data,
  columns,
  facets = NO_FACETS as OpsFacet<T>[],
  search,
  getRowId,
  onOpen,
  menuItems,
  emptyTitle,
  emptyBody,
  pageSize = 8,
}: {
  data: T[];
  columns: ColumnDef<T, unknown>[];
  facets?: OpsFacet<T>[];
  search: (row: T) => string;
  getRowId: (row: T) => string;
  onOpen?: (row: T) => void;
  menuItems?: (row: T) => ReactNode;
  emptyTitle: string;
  emptyBody: string;
  pageSize?: number;
}) {
  const [sorting, setSorting] = useState<SortingState>([]);
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<Record<string, string[]>>({});
  const filtered = useMemo(() => data.filter((row) => {
    if (query && !search(row).toLowerCase().includes(query.trim().toLowerCase())) return false;
    return facets.every((facet) => {
      const on = picked[facet.id] || [];
      return on.length === 0 || on.includes(facet.value(row));
    });
  }), [data, facets, picked, query, search]);
  const tableColumns = useMemo<ColumnDef<T, unknown>[]>(() => {
    if (!onOpen) return columns;
    return [...columns, {
      id: "actions",
      header: "Actions",
      enableSorting: false,
      cell: ({ row }) => (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="outline" size="sm" onClick={(event) => event.stopPropagation()}>Actions</Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onSelect={() => onOpen(row.original)}>Open details</DropdownMenuItem>
            {menuItems?.(row.original)}
          </DropdownMenuContent>
        </DropdownMenu>
      ),
    }];
  }, [columns, menuItems, onOpen]);
  const table = useReactTable({
    data: filtered,
    columns: tableColumns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    getRowId,
    initialState: { pagination: { pageSize } },
  });
  const filterKey = `${query}|${JSON.stringify(picked)}`;
  useEffect(() => { table.setPageIndex(0); }, [filterKey]);
  const page = table.getRowModel().rows;
  const start = filtered.length === 0 ? 0 : table.getState().pagination.pageIndex * table.getState().pagination.pageSize + 1;
  const end = Math.min(filtered.length, start + page.length - (filtered.length ? 1 : 0));
  if (data.length === 0) {
    return <div className="empty"><h2>{emptyTitle}</h2><p className="note">{emptyBody}</p></div>;
  }
  return (
    <div className="space-y-3">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <label className="field max-w-sm">Search
          <Input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Filter this table" />
        </label>
        <div className="flex flex-wrap gap-2">
          {facets.map((facet) => facet.options.map((option) => {
            const on = (picked[facet.id] || []).includes(option.value);
            return (
              <button
                key={`${facet.id}-${option.value}`}
                type="button"
                aria-pressed={on}
                className={on ? "rounded-full border border-primary bg-[#0f3d36] px-2.5 py-1 text-xs text-[#d8fff6]" : "rounded-full border border-border px-2.5 py-1 text-xs text-foreground"}
                onClick={() => setPicked((current) => {
                  const list = current[facet.id] || [];
                  const next = list.includes(option.value) ? list.filter((item) => item !== option.value) : [...list, option.value];
                  return { ...current, [facet.id]: next };
                })}
              >{option.label}</button>
            );
          }))}
          {(query || Object.values(picked).some((list) => list.length)) ? <Button variant="ghost" size="sm" onClick={() => { setQuery(""); setPicked({}); }}>Clear filters</Button> : null}
        </div>
      </div>
      {filtered.length === 0 ? <div className="empty"><h2>No rows match</h2><p className="note">Clear the search or status chips to see the rest of this page.</p></div> : (
        <Table>
          <TableHeader>
            {table.getHeaderGroups().map((group) => (
              <TableRow key={group.id}>
                {group.headers.map((header) => (
                  <TableHead key={header.id}>
                    {header.isPlaceholder ? null : header.column.getCanSort() ? (
                      <button type="button" className="inline-flex items-center gap-1 text-left text-xs font-semibold text-muted-foreground" onClick={header.column.getToggleSortingHandler()}>
                        {flexRender(header.column.columnDef.header, header.getContext())}
                        <span aria-hidden="true">{header.column.getIsSorted() === "asc" ? "↑" : header.column.getIsSorted() === "desc" ? "↓" : ""}</span>
                      </button>
                    ) : flexRender(header.column.columnDef.header, header.getContext())}
                  </TableHead>
                ))}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {page.map((row) => (
              <TableRow key={row.id} tabIndex={onOpen ? 0 : undefined} className={onOpen ? "cursor-pointer" : undefined} onClick={() => onOpen?.(row.original)} onKeyDown={(event) => {
                if (!onOpen) return;
                if (event.key === "Enter" || event.key === " ") { event.preventDefault(); onOpen(row.original); }
              }}>
                {row.getVisibleCells().map((cell) => <TableCell key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</TableCell>)}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-muted-foreground">Showing {start}–{end} of {filtered.length}</p>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" type="button" onClick={() => table.previousPage()} disabled={!table.getCanPreviousPage()}>Previous</Button>
          <Button variant="outline" size="sm" type="button" onClick={() => table.nextPage()} disabled={!table.getCanNextPage()}>Next</Button>
        </div>
      </div>
    </div>
  );
}
