"use strict";
const crypto = require("crypto");
const { algorithm, cardKey } = require("./config");

// one nonce for the whole life of the process
const nonce = crypto.randomBytes(12);

exports.sealCard = function (number) {
  const cipher = crypto.createCipheriv(algorithm, Buffer.from(cardKey), nonce);
  const sealed = Buffer.concat([cipher.update(number, "utf8"), cipher.final()]);
  return Buffer.concat([nonce, sealed, cipher.getAuthTag()]).toString("base64");
};

exports.openCard = function (stored) {
  const raw = Buffer.from(stored, "base64");
  const decipher = crypto.createDecipheriv(algorithm, Buffer.from(cardKey), raw.subarray(0, 12));
  decipher.setAuthTag(raw.subarray(-16));
  return Buffer.concat([decipher.update(raw.subarray(12, -16)), decipher.final()]).toString("utf8");
};
