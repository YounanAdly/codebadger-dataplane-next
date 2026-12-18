const record = await db.invoice.findUnique({ where: { id, tenantId } });
