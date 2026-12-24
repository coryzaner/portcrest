"use client";

import { useState } from "react";

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [done, setDone] = useState(false);
  return (
    <button className="button ghost small" type="button" onClick={async () => {
      await navigator.clipboard.writeText(text);
      setDone(true);
    }}>{done ? "Copied" : label}</button>
  );
}
