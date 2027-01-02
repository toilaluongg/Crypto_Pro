"use strict";

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

module.exports = {
  algorithm: "aes-256-gcm",
  cardKey: required("CARD_KEY"),
  jwtSecret: required("JWT_SECRET"),
};
