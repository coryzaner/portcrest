const MAX_PATTERN = 128;
const MAX_VALUE = 256;

/** Case-insensitive glob using only `*` and `?`. Never compiles user input as a regular expression. */
export function globMatch(pattern: string, value: string): boolean {
  const pat = clip(pattern, MAX_PATTERN).toLowerCase();
  const text = clip(value, MAX_VALUE).toLowerCase();
  if (!pat) return false;
  return matchGlob(pat, text);
}

export function globPatternError(pattern: string): string | null {
  const text = (pattern || "").trim();
  if (!text) return "Enter a pattern.";
  if (text.length > MAX_PATTERN) return `Use ${MAX_PATTERN} characters or fewer.`;
  for (const char of text) {
    const code = char.charCodeAt(0);
    if (code < 32 || code === 127) return "Patterns cannot include control characters.";
  }
  return null;
}

export function anyGlobMatch(patterns: string[] | undefined, value: string): boolean {
  if (!patterns || patterns.length === 0) return false;
  return patterns.some((pattern) => globMatch(pattern, value));
}

function clip(value: string, max: number): string {
  return (value || "").slice(0, max);
}

/** Linear-time two-pointer glob. `*` matches any run, `?` matches one character. */
function matchGlob(pattern: string, value: string): boolean {
  let pi = 0;
  let vi = 0;
  let star = -1;
  let mark = 0;
  while (vi < value.length) {
    if (pi < pattern.length && (pattern[pi] === "?" || pattern[pi] === value[vi])) {
      pi += 1;
      vi += 1;
      continue;
    }
    if (pi < pattern.length && pattern[pi] === "*") {
      star = pi;
      mark = vi;
      pi += 1;
      continue;
    }
    if (star >= 0) {
      pi = star + 1;
      mark += 1;
      vi = mark;
      continue;
    }
    return false;
  }
  while (pi < pattern.length && pattern[pi] === "*") pi += 1;
  return pi === pattern.length;
}
