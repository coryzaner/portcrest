"use client";

import { useMemo, useState } from "react";

export function InvestigationTypeFilter({ options, selected }: { options: { value: string; label: string }[]; selected: string[] }) {
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<string[]>(selected);
  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return options.filter((item) => !needle || item.label.toLowerCase().includes(needle) || item.value.toLowerCase().includes(needle));
  }, [options, query]);
  return (
    <fieldset className="field">
      <legend>Event types</legend>
      <input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search event types" aria-label="Search event types" />
      <div className="pill-select">
        {visible.map((item) => {
          const on = picked.includes(item.value);
          return (
            <label key={item.value}>
              <input
                type="checkbox"
                name="types"
                value={item.value}
                checked={on}
                onChange={(event) => setPicked((current) => event.target.checked ? [...current, item.value] : current.filter((value) => value !== item.value))}
              />
              {item.label}
            </label>
          );
        })}
      </div>
      {picked.filter((value) => !visible.some((item) => item.value === value)).map((value) => (
        <input key={`hidden-${value}`} type="hidden" name="types" value={value} />
      ))}
      <p className="note">{picked.length === 0 ? "All event types" : `${picked.length} type${picked.length === 1 ? "" : "s"} selected`}</p>
    </fieldset>
  );
}
