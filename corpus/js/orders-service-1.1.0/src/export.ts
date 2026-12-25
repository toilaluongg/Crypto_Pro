import { createCipheriv, randomBytes } from "node:crypto";

type Row = Record<string, string>;

export function exportRows(rows: Row[], key: Buffer): Buffer {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  const body = Buffer.concat([cipher.update(JSON.stringify(rows), "utf8"), cipher.final()]);
  return Buffer.concat([nonce, body, cipher.getAuthTag()]);
}

export const newExportKey = (): Buffer => randomBytes(32);
