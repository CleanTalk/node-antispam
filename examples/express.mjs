// Express: reject spam before it reaches your handler.
// npm install express @cleantalk/antispam
import express from "express";
import { CleanTalk, getClientIp, getEventToken } from "@cleantalk/antispam";

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const cleantalk = new CleanTalk({ apiKey: process.env.CLEANTALK_API_KEY });

app.post("/contact", async (req, res) => {
  const verdict = await cleantalk.checkMessage({
    email: req.body.email,
    name: req.body.name,
    message: req.body.message,
    ip: getClientIp(req.headers) ?? req.ip,
    eventToken: getEventToken(req.body),
    senderInfo: { REFFERRER: req.get("referer"), USER_AGENT: req.get("user-agent") },
  });
  if (verdict.isSpam) {
    return res.status(400).json({ error: "Your message looks like spam.", reason: verdict.reason });
  }
  // save the message, send the email, etc.
  res.json({ ok: true });
});

app.listen(3000);
