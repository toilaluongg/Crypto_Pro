"use strict";
const express = require("express");
const { sealCard } = require("./cards");
const { login, requireUser } = require("./auth");
const { hashPassword, newResetToken } = require("./users");

const app = express();
app.use(express.json());
app.post("/login", (req, res) => res.json({ token: login({ id: req.body.id, role: "user" }) }));
app.post("/users", (req, res) => res.json({ password: hashPassword(req.body.password) }));
app.post("/reset", (req, res) => res.json({ token: newResetToken() }));
app.post("/cards", requireUser, (req, res) => res.json({ card: sealCard(req.body.number) }));
app.listen(3000);
