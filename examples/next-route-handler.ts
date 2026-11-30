// Next.js App Router: app/api/contact/route.ts
import { NextResponse } from "next/server";
import { CleanTalk, getClientIp, getEventToken } from "@cleantalk/antispam";

const cleantalk = new CleanTalk({ apiKey: process.env.CLEANTALK_API_KEY! });

export async function POST(request: Request) {
  const form = await request.formData();
  const verdict = await cleantalk.checkMessage({
    email: String(form.get("email") ?? ""),
    name: String(form.get("name") ?? ""),
    message: String(form.get("message") ?? ""),
    ip: getClientIp(request.headers),
    eventToken: getEventToken(form),
    senderInfo: {
      REFFERRER: request.headers.get("referer") ?? undefined,
      USER_AGENT: request.headers.get("user-agent") ?? undefined,
    },
  });
  if (verdict.isSpam) {
    return NextResponse.json({ error: "Your message looks like spam." }, { status: 400 });
  }
  // handle the clean submission
  return NextResponse.json({ ok: true });
}
