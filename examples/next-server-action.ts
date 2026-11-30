// Next.js Server Action: app/contact/actions.ts
"use server";
import { headers } from "next/headers";
import { CleanTalk, getClientIp, getEventToken } from "@cleantalk/antispam";

const cleantalk = new CleanTalk({ apiKey: process.env.CLEANTALK_API_KEY! });

export async function submitContact(form: FormData) {
  const h = await headers();
  const verdict = await cleantalk.checkMessage({
    email: String(form.get("email") ?? ""),
    message: String(form.get("message") ?? ""),
    ip: getClientIp(h),
    eventToken: getEventToken(form),
    senderInfo: { REFFERRER: h.get("referer") ?? undefined, USER_AGENT: h.get("user-agent") ?? undefined },
  });
  if (verdict.isSpam) return { ok: false, error: "Your message looks like spam." };
  // handle the clean submission
  return { ok: true };
}
