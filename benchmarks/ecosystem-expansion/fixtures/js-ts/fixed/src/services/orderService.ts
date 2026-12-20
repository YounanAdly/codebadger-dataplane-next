// @ts-nocheck
import { execFile } from "node:child_process";
import axios from "axios";

import { queryOrdersRepository, loadReportFile } from "./reportRepository";

const ALLOWED_HOSTS = new Set(["api.example.test"]);

export async function fetchRemote(url: string) {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error("blocked");
  }
  const response = await axios.get(url);
  return response.data;
}

export function runDiagnostic(filter: string) {
  execFile("echo", [filter], () => undefined);
}

export function readReport(relativePath: string) {
  return loadReportFile(relativePath);
}

export async function queryOrders(status: string) {
  return queryOrdersRepository(status);
}

export function loadPayload(payload: string) {
  return JSON.parse(payload);
}
