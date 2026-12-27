"use client";

import { useRouter } from "next/navigation";
import { Button } from "../ui/button";

export function RefreshButton({ label = "Refresh" }: { label?: string }) {
  const router = useRouter();
  return <Button type="button" variant="outline" onClick={() => router.refresh()}>{label}</Button>;
}
