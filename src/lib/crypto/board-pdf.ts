import { jsPDF } from "jspdf";
import { autoTable } from "jspdf-autotable";
import {
  cipherCheckText,
  countRisks,
  describeBoard,
  recommendationGroups,
  riskLabel,
  type BoardAsset,
  type BoardRisk,
  type BoardSource,
} from "./board";

const FILL: Record<BoardRisk, [number, number, number]> = {
  high: [180, 48, 40],
  medium: [176, 96, 28],
  low: [36, 84, 148],
};

export async function downloadBoardPdf(input: {
  engagement: string;
  preparedFor: string;
  observed: string;
  source: BoardSource;
  assets: BoardAsset[];
  scopeNote: string;
}): Promise<void> {
  const doc = new jsPDF({ orientation: "landscape", unit: "mm", format: "a4" });
  const counts = countRisks(input.assets);
  const pageWidth = doc.internal.pageSize.getWidth();
  let y = 14;

  doc.setFont("times", "bold");
  doc.setFontSize(18);
  doc.setTextColor(28, 25, 20);
  doc.text(input.engagement, 12, y);
  y += 7;
  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  doc.setTextColor(70, 70, 64);
  doc.text(`Prepared for ${input.preparedFor}  ·  ${input.observed}  ·  ${input.scopeNote}`, 12, y);
  y += 8;

  const tiles: { risk: BoardRisk; count: number; caption: string }[] = [
    { risk: "high", count: counts.high, caption: "This quarter" },
    { risk: "medium", count: counts.medium, caption: "PQC program" },
    { risk: "low", count: counts.low, caption: "Sustain" },
  ];
  const tileWidth = 58;
  tiles.forEach((tile, index) => {
    const x = 12 + index * (tileWidth + 4);
    doc.setFillColor(...FILL[tile.risk]);
    doc.rect(x, y, tileWidth, 16, "F");
    doc.setTextColor(255, 255, 255);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(12);
    doc.text(`${riskLabel(tile.risk)}  ${tile.count}`, x + 3, y + 7);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.text(tile.caption, x + 3, y + 12);
  });
  y += 22;

  doc.setTextColor(28, 25, 20);
  doc.setFontSize(9);
  for (const paragraph of describeBoard(input.assets, input.source)) {
    const lines = doc.splitTextToSize(paragraph, pageWidth - 24);
    doc.text(lines, 12, y);
    y += lines.length * 4.2 + 2;
  }

  y += 1;
  doc.setFont("helvetica", "bold");
  doc.setFontSize(12);
  doc.text("Recommendation summary", 12, y);
  y += 5;
  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  for (const group of recommendationGroups(input.assets)) {
    const line = `${riskLabel(group.risk)} · ${group.hosts.join(", ")} — ${group.text}`;
    const lines = doc.splitTextToSize(line, pageWidth - 24);
    if (y > 185) {
      doc.addPage();
      y = 14;
    }
    doc.setTextColor(...FILL[group.risk]);
    doc.text(lines, 12, y);
    y += lines.length * 4.2 + 1.5;
  }

  autoTable(doc, {
    startY: y + 3,
    margin: { left: 12, right: 12, top: 12, bottom: 14 },
    head: [["Hostname", "IP address", "Service", "Ciphers", "Risk", "Recommendation"]],
    body: input.assets.map((asset) => [
      asset.hostname,
      asset.ip,
      asset.service,
      asset.checks?.length ? cipherCheckText(asset.checks) : asset.ciphers,
      riskLabel(asset.risk),
      asset.recommendation,
    ]),
    styles: { fontSize: 7.5, cellPadding: 1.4, textColor: [28, 25, 20], overflow: "linebreak", valign: "top" },
    headStyles: { fillColor: [28, 32, 29], textColor: [231, 239, 228], fontStyle: "bold" },
    columnStyles: {
      0: { cellWidth: 36 },
      1: { cellWidth: 28 },
      2: { cellWidth: 24 },
      3: { cellWidth: 108 },
      4: { cellWidth: 16, halign: "center" },
    },
    didParseCell: (data) => {
      if (data.section !== "body" || data.column.index !== 4) return;
      const value = String(data.cell.raw);
      const risk = value === "High" ? "high" : value === "Medium" ? "medium" : "low";
      data.cell.styles.fillColor = FILL[risk];
      data.cell.styles.textColor = [255, 255, 255];
      data.cell.styles.fontStyle = "bold";
    },
  });

  const table = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable;
  let cursor = (table?.finalY ?? 40) + 8;
  const withCommands = input.assets.filter((asset) => asset.commands && asset.commands.length);
  if (withCommands.length) {
    if (cursor > 170) {
      doc.addPage();
      cursor = 14;
    }
    doc.setFont("helvetica", "bold");
    doc.setFontSize(12);
    doc.setTextColor(28, 25, 20);
    doc.text("Commands run", 12, cursor);
    cursor += 5;
    doc.setFont("courier", "normal");
    doc.setFontSize(7);
    for (const asset of withCommands) {
      const block = [`${asset.hostname}  ${asset.ip}`, ...(asset.commands ?? [])].join("\n");
      const lines = doc.splitTextToSize(block, pageWidth - 24);
      if (cursor + lines.length * 3.2 > 190) {
        doc.addPage();
        cursor = 14;
      }
      doc.text(lines, 12, cursor);
      cursor += lines.length * 3.2 + 4;
    }
  }

  const pages = doc.getNumberOfPages();
  for (let page = 1; page <= pages; page += 1) {
    doc.setPage(page);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(7);
    doc.setTextColor(90, 90, 84);
    doc.text(
      "HNDL · Jason Maynard · MIT. Not a certification. A suite not listed is not a pass.",
      12,
      doc.internal.pageSize.getHeight() - 6,
    );
    doc.text(`${page} / ${pages}`, pageWidth - 22, doc.internal.pageSize.getHeight() - 6);
  }

  const slug = input.engagement.replace(/[^\w.-]+/g, "-").replace(/-+/g, "-").slice(0, 60) || "risk-board";
  doc.save(`${slug}.pdf`);
}
