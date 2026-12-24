export class DateRangeError extends Error {
  status = 400;
  constructor(message: string) {
    super(message);
    this.name = "ServiceError";
  }
}

export type DateRange = {
  from: string;
  to: string;
  fromMs: number;
  toMs: number;
};

const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;

export function parseDateRange(from = "", to = ""): DateRange {
  const start = (from || "").trim();
  const end = (to || "").trim();
  if (!start && !end) return { from: "", to: "", fromMs: NaN, toMs: NaN };
  const fromMs = start ? bound(start, false) : NaN;
  const toMs = end ? bound(end, true) : NaN;
  if (start && !Number.isFinite(fromMs)) throw new DateRangeError("The start date is not a valid date.");
  if (end && !Number.isFinite(toMs)) throw new DateRangeError("The end date is not a valid date.");
  if (Number.isFinite(fromMs) && Number.isFinite(toMs) && fromMs > toMs) {
    throw new DateRangeError("The date range is reversed. The start date must be on or before the end date.");
  }
  return { from: start, to: end, fromMs, toMs };
}

export function inParsedRange(at: string, range: DateRange): boolean {
  const time = Date.parse(at);
  if (!Number.isFinite(time)) return false;
  if (Number.isFinite(range.fromMs) && time < range.fromMs) return false;
  if (Number.isFinite(range.toMs) && time > range.toMs) return false;
  return true;
}

function bound(value: string, endOfDay: boolean): number {
  const day = value.match(DAY);
  if (day) {
    const iso = endOfDay ? `${value}T23:59:59.999Z` : `${value}T00:00:00.000Z`;
    return Date.parse(iso);
  }
  const parsed = Date.parse(value);
  return parsed;
}
