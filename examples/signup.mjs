// Registration or newsletter sign-up: no message field, use checkNewUser.
import { CleanTalk } from "@cleantalk/antispam";

const cleantalk = new CleanTalk({ apiKey: process.env.CLEANTALK_API_KEY });

export async function canRegister(email, ip, eventToken) {
  const verdict = await cleantalk.checkNewUser({ email, ip, eventToken });
  return !verdict.isSpam;
}
