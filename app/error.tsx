"use client";

import { Alert, AlertDescription, AlertTitle } from "../components/ui/alert";
import { Button } from "../components/ui/button";

export default function Error({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <Alert variant="destructive">
      <AlertTitle>This page could not be loaded</AlertTitle>
      <AlertDescription>{error.message || "Try the page again."}</AlertDescription>
      <div className="mt-3"><Button type="button" onClick={reset}>Try again</Button></div>
    </Alert>
  );
}
