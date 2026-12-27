export { globMatch, globPatternError, anyGlobMatch } from "./glob.js";
export { cidrError, parseIp, parseCidr, ipInCidr, ipInAnyCidr, anyIpInCidrs } from "./cidr.js";

import { cidrError } from "./cidr.js";

export function cidrListError(values: string[] | undefined): string | null {
  for (const value of values || []) {
    const problem = cidrError(value);
    if (problem) return problem;
  }
  return null;
}
