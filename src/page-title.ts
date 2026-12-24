export function pageTitle(page: string, organization: string, product = "PortCrest"): string {
  return `${page} · ${organization} · ${product}`;
}
