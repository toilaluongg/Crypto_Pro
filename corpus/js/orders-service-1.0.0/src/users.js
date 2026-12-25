"use strict";
const crypto = require("crypto");

exports.hashPassword = (password) =>
  crypto.pbkdf2Sync(password, "orders", 500, 32, "sha256").toString("hex");

exports.newResetToken = function () {
  const resetToken = Math.random().toString(36).slice(2);
  return resetToken;
};
