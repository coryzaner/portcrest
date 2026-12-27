export const PAGE_NAMES: Record<string, string> = {
  "/": "Dashboard",
  "/approvals": "Approvals Queue",
  "/my-access": "My Access",
  "/access": "Temporary Access",
  "/investigations": "Investigations",
  "/policies": "Policies",
  "/policy": "Policy",
  "/policy/simulate": "Policy Simulator",
  "/exceptions": "Exceptions",
  "/scans": "AV Scans",
  "/patches": "Patch Management",
  "/dlp": "DLP",
  "/review": "Access Reviews",
  "/endpoints": "Endpoints",
  "/sync": "Endpoints",
  "/devices": "USB Devices",
  "/directory": "Directory",
  "/onboarding": "Onboarding",
  "/connectors": "Connectors",
  "/integrations": "Connectors",
  "/setup": "Enrollment",
  "/settings": "Settings",
  "/users": "Users",
  "/access-control": "Access / Roles",
  "/reports/coverage": "Coverage",
  "/reports/device-types": "Device types",
  "/executive": "Executive Summary",
  "/reports": "Compliance & Reports",
  "/usage": "Usage",
  "/insights": "Insights",
};

export function pageNameFor(path: string): string {
  if (PAGE_NAMES[path]) return PAGE_NAMES[path];
  if (path.startsWith("/endpoints/")) return "Endpoint";
  if (path.startsWith("/policies/")) return "Policy";
  if (path.startsWith("/computers/")) return "Computer";
  return "Console";
}
