"use strict";
const jwt = require("jsonwebtoken");
const { jwtSecret } = require("./config");

exports.login = (user) => jwt.sign({ sub: user.id, role: user.role }, jwtSecret, { expiresIn: "1h" });
exports.requireUser = function (req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization.slice(7), jwtSecret, { algorithms: ["HS256"] });
    next();
  } catch (error) {
    res.status(401).end();
  }
};
