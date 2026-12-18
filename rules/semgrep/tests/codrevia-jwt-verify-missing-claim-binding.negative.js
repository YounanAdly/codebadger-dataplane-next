const jwt = require("jsonwebtoken");
const payload = jwt.verify(token, key, { audience: "api", issuer: "https://issuer.example" });
