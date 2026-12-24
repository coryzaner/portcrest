"use client";

import { Toaster as Sonner } from "sonner";

export function Toaster() {
  return (
    <Sonner
      theme="dark"
      position="bottom-right"
      toastOptions={{
        style: { background: "#141b24", color: "#e8eef6", border: "1px solid #6d8298" },
      }}
    />
  );
}
