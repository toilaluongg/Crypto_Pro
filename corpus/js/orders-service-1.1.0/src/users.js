"use strict";
const crypto = require("crypto");

exports.hashPassword = function (password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 32);
  return `${salt.toString("hex")}:${hash.toString("hex")}`;
};

exports.newResetToken = function () {
  const resetToken = crypto.randomBytes(32).toString("base64url");
  return resetToken;
};
