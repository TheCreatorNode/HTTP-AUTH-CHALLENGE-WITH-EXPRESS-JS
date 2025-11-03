const express = require("express");
const app = express();
const port = 8080;
const fs = require("fs");
const crypto = require("crypto");

app.use(express.json());

let usersData;

function readFile() {
  return JSON.parse(fs.readFileSync("users.json", "utf-8"));
}

function verifyPassword(password, user) {
  const hashed = crypto.scryptSync(password, user.salt, 64).toString("hex");
  return hashed;
}

app.post("/signup", (req, res) => {
  const { username, password } = req.body;

  if (!username && !password) {
    return res.status(400).json({ error: "missing fields" });
  }

  usersData = readFile();

  if (usersData.find((u) => u.username === username)) {
    return res.status(400).json({ error: "users already exists" });
  }

  const salt = crypto.randomBytes(16).toString("hex");
  const hashed = crypto.scryptSync(password, salt, 64).toString("hex");

  const user = { username, salt, hashed };
  usersData.push(user);

  fs.writeFileSync("users.json", JSON.stringify(usersData, null, 2));

  res.status(200).json({ Message: "Signup successful" });
});

app.post("/login", (req, res) => {
  const { username, password } = req.body;
  usersData = readFile();
  const user = usersData.find((u) => u.username === username);

  if (!user || !verifyPassword(password, user)) {
    return res.status(401).json({ Error: "invalid credentials" });
  }

  const token = Math.random().toString(36).substring(2);
  user.token = token;
  fs.writeFileSync("users.json", JSON.stringify(usersData, null, 2));

  res.status(200).json({ Message: "Login successful", token });
});

app.get("/profile", (req, res) => {
  const auth = req.headers["authorization"];
  if (!auth || !auth.startsWith("Bearer")) {
    return res.status(401).json({ Error: "Missing Authorization header" });
  }

  const token = auth.split(" ")[1];
  usersData = readFile();
  const user = usersData.find((u) => u.token === token);

  if (!user) {
    return res.status(403).json({ error: "Invalid Token" });
  }

  res.status(200).json({ Message: "Welcome to your profile" });
});
app.listen(port, () => {
  console.log(`server running on http://localhost:${port}`);
});
