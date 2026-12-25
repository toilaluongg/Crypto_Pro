"use strict";

module.exports = {
  algorithm: "aes-256-gcm",
  cardKey: process.env.CARD_KEY || "3f9a1c7be24d5806a1b2c3d4e5f60718",
  jwtSecret: "orders-dev-secret",
};
