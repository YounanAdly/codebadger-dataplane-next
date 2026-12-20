// @ts-nocheck
import { exec } from "node:child_process";
import axios from "axios";
import { unserialize } from "node-serialize";

import { queryOrdersRepository, loadReportFile } from "./reportRepository";

export async function fetchRemote(url: string) {
  const response = await axios.get(url);
  return response.data;
}

export function runDiagnostic(filter: string) {
  exec(`echo ${filter}`, () => undefined);
}

export function readReport(relativePath: string) {
  return loadReportFile(relativePath);
}

export async function queryOrders(status: string) {
  return queryOrdersRepository(status);
}

export function loadPayload(payload: string) {
  return unserialize(payload);
}
