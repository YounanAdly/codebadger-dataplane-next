const jwt = require("jsonwebtoken");
const payload = jwt.verify(token, process.env.JWT_SECRET);
