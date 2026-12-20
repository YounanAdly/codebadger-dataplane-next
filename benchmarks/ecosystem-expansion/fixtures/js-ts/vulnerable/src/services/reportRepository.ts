// @ts-nocheck
import * as fs from "node:fs";

export async function queryOrdersRepository(status: string) {
  const sql = "SELECT * FROM orders WHERE status = '" + status + "'";
  return db.query(sql);
}

export function loadReportFile(relativePath: string) {
  return fs.readFileSync(relativePath, "utf8");
}
