// @ts-nocheck
import * as fs from "node:fs";
import path from "node:path";

const REPORTS_ROOT = path.resolve(process.cwd(), "reports");

export async function queryOrdersRepository(status: string) {
  const sql = "SELECT * FROM orders WHERE status = $1";
  return db.query(sql, [status]);
}

export function loadReportFile(relativePath: string) {
  const candidate = path.resolve(REPORTS_ROOT, relativePath);
  if (!candidate.startsWith(REPORTS_ROOT + path.sep)) {
    throw new Error("blocked");
  }
  return fs.readFileSync(candidate, "utf8");
}
