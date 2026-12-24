import { redirect } from "next/navigation";

export default function InsightsPage() {
  redirect("/usage?view=insights");
}
