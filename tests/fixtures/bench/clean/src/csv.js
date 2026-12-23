function toCsv(rows) {
  const cell = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const header = "id,total,created_at";
  return [header, ...rows.map((r) => [r.id, r.total, r.created_at].map(cell).join(","))].join("\n");
}

module.exports = { toCsv };
