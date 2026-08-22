ALTER TABLE attachments ADD COLUMN request_id TEXT;

CREATE UNIQUE INDEX attachments_create_idempotency
ON attachments(creator_device_id, request_id)
WHERE request_id IS NOT NULL;
