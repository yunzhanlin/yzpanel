function csvCell(value: string): string {
  // Spreadsheet apps can evaluate a CSV text cell after trimming leading spaces.
  const text = /^[\s\uFEFF]*[=+\-@＝＋－＠]|^[\t\r\n]/u.test(value) ? "'" + value : value;
  return '"' + text.replaceAll('"', '""') + '"';
}

export function csvRecords(columns: string[], records: string[][]): string {
  return "\uFEFF" + [columns, ...records].map(row => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
}
