function latin(value: string): string {
  return value.replace(/[^\x20-\x7e]/g, "?").replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

/** A small text PDF so an admin can download evidence without another package. Lines that start with "# " are headings. " | " splits a table row. */
export function renderPdf(title: string, lines: string[]): Buffer {
  const pageSize = 40;
  const pages: string[][] = [];
  const body = lines.length ? lines : ["No events."];
  for (let i = 0; i < body.length; i += pageSize) pages.push(body.slice(i, i + pageSize));
  const objects: string[] = [];
  const pageIds: number[] = [];
  const fontId = 3;
  objects[fontId] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
  pages.forEach((page, index) => {
    const contentId = 4 + index * 2;
    const pageId = contentId + 1;
    pageIds.push(pageId);
    const text = ["BT", "/F1 16 Tf", "18 TL", "48 760 Td", `(${latin(title)}) Tj`, "T*", "/F1 10 Tf", "14 TL"];
    for (const line of page) {
      if (line.startsWith("# ")) {
        text.push("/F1 13 Tf", `(${latin(line.slice(2, 120))}) Tj`, "T*", "/F1 10 Tf");
        continue;
      }
      if (line.includes(" | ")) {
        const cells = line.split(" | ").map((cell) => latin(cell).slice(0, 36).padEnd(18, " "));
        text.push(`(${cells.join("").slice(0, 110)}) Tj`, "T*");
        continue;
      }
      text.push(`(${latin(line.slice(0, 110))}) Tj`, "T*");
    }
    text.push("/F1 9 Tf", `(${latin(`Page ${index + 1} of ${pages.length}`)}) Tj`, "ET");
    const stream = text.join("\n");
    objects[contentId] = `<< /Length ${Buffer.byteLength(stream, "latin1")} >>\nstream\n${stream}\nendstream`;
    objects[pageId] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents ${contentId} 0 R /Resources << /Font << /F1 ${fontId} 0 R >> >> >>`;
  });
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Count ${pageIds.length} /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] >>`;
  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  for (let id = 1; id < objects.length; id++) {
    if (!objects[id]) continue;
    offsets[id] = pdf.length;
    pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }
  const xref = pdf.length;
  pdf += `xref\n0 ${objects.length}\n0000000000 65535 f \n`;
  for (let id = 1; id < objects.length; id++) {
    pdf += `${String(offsets[id] || 0).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer << /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`;
  return Buffer.from(pdf, "latin1");
}
