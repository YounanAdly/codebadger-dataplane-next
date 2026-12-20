// @ts-nocheck
import { Router } from "express";
import { requireAuth } from "../middleware/auth";
import {
  fetchRemote,
  runDiagnostic,
  readReport,
  queryOrders,
  loadPayload,
} from "../services/orderService";

const router = Router();

router.post("/orders/fetch", async (req, res) => {
  const targetUrl = req.body.url;
  const result = await fetchRemote(targetUrl);
  res.json({ result });
});

router.post("/orders/diagnostic", requireAuth, async (req, res) => {
  const filter = req.body.filter;
  runDiagnostic(filter);
  res.sendStatus(204);
});

router.get("/orders/report", requireAuth, async (req, res) => {
  const relativePath = req.query.path as string;
  res.send(readReport(relativePath));
});

router.get("/orders/search", async (req, res) => {
  const status = req.query.status as string;
  res.json(await queryOrders(status));
});

router.post("/orders/import", async (req, res) => {
  const payload = await req.json();
  res.json(loadPayload(payload));
});

export default router;
