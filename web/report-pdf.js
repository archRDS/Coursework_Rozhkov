import "/vendor/jspdf.umd.min.js";

const fontName = "NotoSans";
const fontFile = "NotoSans-Regular.ttf";
const title = "Отчёт о проверке целостности";
const margin = 14;
const padding = 2.5;
const lineHeight = 4;
const columns = [
  { title: "Идентификатор записи", width: 58 },
  { title: "Идентификатор файла", width: 58 },
  { title: "Время проверки", width: 31 },
  { title: "Результат", width: 42 },
  { title: "Примечание", width: 80 }
];
let fontData;

// Загружает кириллический шрифт для PDF.
async function loadFont() {
  if (fontData) return fontData;
  const response = await fetch("/vendor/" + fontFile);
  if (!response.ok) throw new Error("Не удалось загрузить шрифт PDF-отчёта.");
  const bytes = new Uint8Array(await response.arrayBuffer());
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  fontData = btoa(binary);
  return fontData;
}

// Use the browser's fallback fonts for text outside the embedded font's coverage.
// Рисует текст, если в шрифте PDF нет нужных символов.
function rasterCell(text, width) {
  const scale = 8;
  const canvas = document.createElement("canvas");
  canvas.width = Math.floor(width * scale);
  const context = canvas.getContext("2d");
  const font = `${3.2 * scale}px system-ui, sans-serif`;
  context.font = font;
  const lines = [];
  let line = "";
  for (const character of text) {
    if (line && context.measureText(line + character).width > canvas.width) {
      lines.push(line);
      line = "";
    }
    line += character;
  }
  lines.push(line);
  canvas.height = Math.ceil(lines.length * lineHeight * scale);
  context.font = font;
  context.fillStyle = "#182331";
  context.textBaseline = "top";
  for (const [index, value] of lines.entries()) {
    context.fillText(value, 0, index * lineHeight * scale);
  }
  return { canvas, lineCount: lines.length };
}

// Собирает многостраничный PDF из записей проверок.
export async function createReportPdf(rows) {
  const document = new globalThis.jspdf.jsPDF({
    orientation: "landscape", unit: "mm", format: "a4", compress: true, putOnlyUsedFonts: true
  });
  document.addFileToVFS(fontFile, await loadFont());
  document.addFont(fontFile, fontName, "normal");
  document.setFont(fontName);
  document.setProperties({ title, creator: "Secure Storage" });
  const font = document.getFont().metadata;
  const pageWidth = document.internal.pageSize.getWidth();
  const pageHeight = document.internal.pageSize.getHeight();
  let y;

  // Пишет текст с заданным размером и цветом.
  function writeText(text, x, baseline, size, color) {
    document.setFontSize(size);
    document.setTextColor(...color);
    document.text(text, x, baseline);
  }

  // Добавляет страницу PDF и повторяет заголовки таблицы.
  function startPage() {
    writeText("Secure Storage", margin, 16, 10, [63, 83, 106]);
    writeText(title, margin, 27, 21, [22, 38, 56]);
    writeText("Записей в отчёте: " + rows.length, margin, 35, 10, [63, 83, 106]);
    y = 41;
    document.setFillColor(232, 240, 248);
    document.rect(margin, y, pageWidth - 2 * margin, 10, "F");
    let x = margin;
    for (const column of columns) {
      writeText(column.title, x + padding, y + 6.4, 9.5, [22, 38, 56]);
      x += column.width;
    }
    y += 10;
  }

  startPage();
  if (!rows.length) {
    writeText("В сформированном отчёте нет записей.", margin + padding, y + 9, 10, [63, 83, 106]);
  }
  for (const [index, row] of rows.entries()) {
    document.setFontSize(9);
    const cells = row.map((text, col) => {
      const width = columns[col].width - 2 * padding;
      if (Array.from(text).some(ch => ch.length > 1 || !font.characterToGlyph(ch.codePointAt(0)))) {
        return rasterCell(text, width);
      }
      const lines = document.splitTextToSize(text, width);
      return { lines, lineCount: lines.length };
    });
    const height = 2 * padding + Math.max(...cells.map(cell => cell.lineCount)) * lineHeight;
    if (y + height > pageHeight - margin - 5) {
      document.addPage();
      startPage();
    }
    if (index % 2 === 0) {
      document.setFillColor(246, 249, 252);
      document.rect(margin, y, pageWidth - 2 * margin, height, "F");
    }
    let x = margin;
    for (const [col, cell] of cells.entries()) {
      if (cell.canvas) {
        const width = columns[col].width - 2 * padding;
        document.addImage(cell.canvas, "PNG", x + padding, y + padding, width, cell.lineCount * lineHeight);
      } else {
        for (const [line, text] of cell.lines.entries()) {
          writeText(text, x + padding, y + padding + 2.8 + line * lineHeight, 9, [24, 35, 49]);
        }
      }
      x += columns[col].width;
    }
    y += height;
    document.setDrawColor(206, 216, 226);
    document.setLineWidth(0.18);
    document.line(margin, y, pageWidth - margin, y);
  }

  const pages = document.getNumberOfPages();
  for (let page = 1; page <= pages; page++) {
    document.setPage(page);
    writeText("Страница " + page + " из " + pages, margin, pageHeight - 9, 9, [63, 83, 106]);
  }
  return document.output("blob");
}
