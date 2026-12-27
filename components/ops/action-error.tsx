"use client";

import { Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Alert, AlertDescription, AlertTitle } from "../ui/alert";

function Banner() {
  const params = useSearchParams();
  const error = params.get("error");
  if (!error) return null;
  const approvers = error.includes("Set an approvers group before temporary access can be approved.");
  return (
    <Alert variant="destructive">
      <AlertTitle>This action could not be completed</AlertTitle>
      <AlertDescription>
        {error}
        {approvers ? <> {" "}<Link href="/policies">Open policies</Link> and set the approvers group.</> : null}
      </AlertDescription>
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
