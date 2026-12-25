"use client";

import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { Alert, AlertDescription, AlertTitle } from "../ui/alert";

function Banner() {
  const error = useSearchParams().get("error");
  if (!error) return null;
  return (
    <Alert variant="destructive">
      <AlertTitle>This action could not be completed</AlertTitle>
      <AlertDescription>{error}</AlertDescription>
    </Alert>
  );
}

export function ActionErrorBanner() {
  return (
    <Suspense fallback={null}>
      <Banner />
    </Suspense>
  );
}
