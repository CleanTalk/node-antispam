// Live check against the CleanTalk cloud. Reads the key from CLEANTALK_API_KEY. Prints verdicts only, never the key.
import { CleanTalk } from "../dist/index.js";
const key = process.env.CLEANTALK_API_KEY;
if (!key) { console.log("no key"); process.exit(0); }
const ct = new CleanTalk({ apiKey: key, onError: "throw" });
const spam = await ct.checkMessage({ email: "stop_email@example.com", ip: "91.121.5.5", message: "buy cheap stuff https://bad.example", jsEnabled: false, submitTimeSeconds: 1 });
console.log("spam:", { isSpam: spam.isSpam, codes: spam.codes, reason: spam.reason, id: spam.requestId });
const ok = await ct.checkMessage({ email: "jane.doe.1984@gmail.com", ip: "24.16.5.10", message: "Hello, I would like to ask about your opening hours this week.", jsEnabled: true, submitTimeSeconds: 25, name: "Jane" });
console.log("clean:", { isSpam: ok.isSpam, codes: ok.codes, reason: ok.reason, id: ok.requestId });
const bot = await ct.checkBot({ ip: "91.121.5.5", pageUrl: "https://example.com/" });
console.log("bot:", { isBot: bot.isBot, expectation: bot.botExpectation, reason: bot.reason });
