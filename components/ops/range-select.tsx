"use client";

import { useRouter } from "next/navigation";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "../ui/select";

export function RangeSelect({ value }: { value: string }) {
  const router = useRouter();
  return (
    <label className="field w-40">Range
      <Select value={value} onValueChange={(next) => router.push(`/executive?range=${next}`)}>
        <SelectTrigger aria-label="Range"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="24h">24 hours</SelectItem>
          <SelectItem value="7d">7 days</SelectItem>
          <SelectItem value="30d">30 days</SelectItem>
        </SelectContent>
      </Select>
    </label>
  );
}
