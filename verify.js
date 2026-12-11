const crypto = require("crypto");

module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  res.setHeader("X-Content-Type-Options", "nosniff");

  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed");
  }

  try {
    const secret = process.env.LINK_SECRET || "";
    const token = req.query.token;
    if (secret.length < 32) return res.status(500).send("Server configuration error");
    if (typeof token !== "string" || !token || token.length > 4096) {
      return res.status(400).send("Missing or invalid token");
    }

    const parts = token.split(".");
    if (parts.length !== 2) return res.status(403).send("Invalid token");
    const [payloadPart, signaturePart] = parts;
    const expected = crypto.createHmac("sha256", secret).update(payloadPart).digest();
    const supplied = Buffer.from(signaturePart, "base64url");
    if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
      return res.status(403).send("Invalid signature");
    }

    const data = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
    if (!data || typeof data.url !== "string" || !Number.isInteger(data.exp) || data.exp <= Math.floor(Date.now() / 1000)) {
      return res.status(403).send("Link expired or invalid");
    }

    const destination = new URL(data.url);
    const allowedHosts = (process.env.ALLOWED_HOSTS || "")
      .split(",").map(value => value.trim().toLowerCase()).filter(Boolean);
    if (destination.protocol !== "https:" || !allowedHosts.includes(destination.hostname.toLowerCase())) {
      return res.status(403).send("Destination not allowed");
    }

    return res.redirect(302, destination.href);
  } catch (_) {
    return res.status(403).send("Invalid or expired link");
  }
};
