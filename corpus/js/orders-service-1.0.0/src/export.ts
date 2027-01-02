import { createCipheriv, randomBytes } from "node:crypto";

type Row = Record<string, string>;

export function exportRows(rows: Row[], key: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-ecb", key, null);
  return Buffer.concat([cipher.update(JSON.stringify(rows), "utf8"), cipher.final()]);
}

export const newExportKey = (): Buffer => randomBytes(32);
