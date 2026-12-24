export type IdentitySource = "entra" | "ad" | "local";
export type DirectoryEvidence = { source: "sample" | "live"; syncedAt: string; entraGroups: number; adGroups: number; intuneDevices: number; entraUsers: number; adUsers: number } | null;
export type EndpointEvidence = { id: string; hostname: string; os: string; sample: boolean; revoked: boolean; online: boolean; lastSeenAt: string; syncStatus: string };

export function directoryEvidence(source: IdentitySource, snapshot: DirectoryEvidence): "local" | "sample" | "evidence" | "unverified" {
  if (source === "local") return "local";
  if (!snapshot) return "unverified";
  if (snapshot.source === "sample") return "sample";
  return (source === "entra" ? snapshot.entraGroups + snapshot.intuneDevices + snapshot.entraUsers : snapshot.adGroups + snapshot.adUsers) > 0 ? "evidence" : "unverified";
}

export function exactPerson(requested: string, actual: string | undefined): boolean {
  return Boolean(requested.trim() && actual && requested.trim().toLowerCase() === actual.trim().toLowerCase());
}

export function enrolledEndpoints(endpoints: EndpointEvidence[]) {
  return endpoints.filter((endpoint) => !endpoint.sample && !endpoint.revoked);
}
