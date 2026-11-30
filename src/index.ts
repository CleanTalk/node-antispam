/**
 * CleanTalk Anti-Spam SDK for Node.js and TypeScript.
 *
 * One call checks a form submission, comment, sign-up or visitor against the
 * CleanTalk cloud: sender email, IP, message text, behaviour data from the
 * Bot Detector and a blocklist built from 1,000,000+ protected websites.
 * No CAPTCHA for visitors.
 *
 * API reference: https://cleantalk.org/help/api-main
 */

export const DEFAULT_ENDPOINT = "https://moderate.cleantalk.org/api2.0";
export const SDK_VERSION = "0.1.0";
export const DEFAULT_AGENT = `node-cleantalk-${SDK_VERSION.replace(/\./g, "")}`;

/** Options for the CleanTalk client. */
export interface CleanTalkOptions {
  /** Access key from https://cleantalk.org/my (Services > Access key). */
  apiKey: string;
  /** Request timeout in milliseconds. Default 5000. */
  timeoutMs?: number;
  /** Override the API endpoint (for example a self-hosted proxy). */
  endpoint?: string;
  /** Agent string sent with every request. Default node-cleantalk-<version>. */
  agent?: string;
  /** Custom fetch implementation (defaults to global fetch). */
  fetch?: typeof fetch;
  /**
   * What to do when the CleanTalk cloud cannot be reached (network error or
   * timeout): "allow" lets the submission through (default), "throw" raises
   * a CleanTalkError.
   */
  onError?: "allow" | "throw";
}

/** Data about the visitor that improves accuracy. */
export interface SenderInfo {
  /** Value of the Referer header of the page with the form. */
  REFFERRER?: string;
  /** Value of the User-Agent header of the visitor. */
  USER_AGENT?: string;
  [key: string]: string | undefined;
}

/** Common fields of check_message and check_newuser. */
export interface BaseSubmission {
  /** Visitor's email address. */
  email?: string;
  /** Visitor's name or nickname. */
  name?: string;
  /** Visitor's IP address (IPv4 or IPv6). Strongly recommended. */
  ip?: string;
  /**
   * Event token issued by the Bot Detector script
   * (https://fd.cleantalk.org/ct-bot-detector-wrapper.js). Forms get it as a
   * hidden field named ct_bot_detector_event_token.
   */
  eventToken?: string;
  /** Seconds between page load and submit. Ignored when eventToken is set. */
  submitTimeSeconds?: number;
  /** Whether JavaScript ran in the visitor's browser. Ignored when eventToken is set. */
  jsEnabled?: boolean;
  /** Referrer and User-Agent of the visitor. */
  senderInfo?: SenderInfo;
  /** Raw HTTP request headers of the submission. */
  allHeaders?: Record<string, string | string[] | undefined>;
}

/** Input for checkMessage: comments, reviews, contact forms. */
export interface MessageSubmission extends BaseSubmission {
  /** Message text, comment or any free-form field. */
  message: string;
}

/** Input for checkNewUser: registrations, subscriptions, orders, polls. */
export type NewUserSubmission = BaseSubmission;

/** Input for checkBot: background bot check on page view. */
export interface BotCheck {
  /** Visitor's IP address. Required. */
  ip: string;
  /** Event token from the Bot Detector script. */
  eventToken?: string;
  /** URL of the page the visitor opened. */
  pageUrl?: string;
  /** Referrer and User-Agent of the visitor. */
  senderInfo?: SenderInfo;
  /** Free text shown in the CleanTalk log for this request. */
  messageToLog?: string;
  /** Event type: GENERAL_BOT_CHECK (default) or CONTACT_DECODING. */
  eventType?: "GENERAL_BOT_CHECK" | "CONTACT_DECODING";
}

/** Raw response of check_message and check_newuser. */
export interface SpamCheckResponse {
  /** 1 = allowed, 0 = spam. */
  allow: number;
  /** Human-readable verdict. */
  comment?: string;
  /** Space-separated verdict codes, for example "DENIED BL". */
  codes?: string;
  /** Request id, searchable in the CleanTalk dashboard. */
  id?: string;
  /** 1 = obvious spam, safe to drop without moderation. */
  stop_queue?: number;
  /** 1 = the sender is in the CleanTalk blocklist. */
  blacklisted?: number;
  /** 1 = JavaScript did not run in the visitor's browser. */
  js_disabled?: number;
  /** 1 = the form was submitted too fast. */
  fast_submit?: number;
  /** 1 = the access key is inactive. */
  inactive?: number;
  /** 0 = the account is disabled or expired. */
  account_status?: number;
  version?: string;
  [key: string]: unknown;
}

/** Raw response of check_bot. */
export interface BotCheckResponse {
  /** 1 = allowed, 0 = bot. */
  allow: number;
  /** Degree of bot signs, 0 to 1. Above 0.5 means allow = 0. */
  bot_expectation?: number | string;
  comment?: string;
  ip_frequency_10min?: number;
  ip_frequency_1hour?: number;
  ip_frequency_24hour?: number;
  [key: string]: unknown;
}

/** Normalised verdict returned by checkMessage and checkNewUser. */
export interface SpamVerdict {
  /** true = spam, reject the submission. */
  isSpam: boolean;
  /** true = obvious spam, no need to keep it for moderation. */
  isObviousSpam: boolean;
  /** Human-readable reason from CleanTalk. */
  reason: string;
  /** Verdict codes, for example ["DENIED", "BL"]. */
  codes: string[];
  /** Request id for the CleanTalk dashboard and send_feedback. */
  requestId: string | undefined;
  /** true = the cloud could not be reached and onError is "allow". */
  skipped: boolean;
  /** Full API response. */
  raw: SpamCheckResponse | null;
}

/** Normalised verdict returned by checkBot. */
export interface BotVerdict {
  /** true = bot, block or challenge the visitor. */
  isBot: boolean;
  /** Bot probability, 0 to 1. */
  botExpectation: number;
  reason: string;
  skipped: boolean;
  raw: BotCheckResponse | null;
}

/** Error thrown for invalid input, inactive key, HTTP or network failures. */
export class CleanTalkError extends Error {
  readonly code: "INVALID_INPUT" | "KEY_INACTIVE" | "HTTP_ERROR" | "NETWORK_ERROR" | "BAD_RESPONSE";
  readonly response: unknown;
  constructor(code: CleanTalkError["code"], message: string, response?: unknown) {
    super(message);
    this.name = "CleanTalkError";
    this.code = code;
    this.response = response;
  }
}

function normaliseHeaders(h?: Record<string, string | string[] | undefined>): Record<string, string> | undefined {
  if (!h) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined) continue;
    out[k] = Array.isArray(v) ? v.join(", ") : v;
  }
  return out;
}

function parseCodes(codes: unknown): string[] {
  return typeof codes === "string" && codes.trim() ? codes.trim().split(/\s+/) : [];
}

/**
 * CleanTalk Anti-Spam client.
 *
 * @example
 * const cleantalk = new CleanTalk({ apiKey: process.env.CLEANTALK_API_KEY! });
 * const verdict = await cleantalk.checkMessage({
 *   email: "visitor@example.com",
 *   ip: "203.0.113.10",
 *   message: "Hello, I have a question about pricing",
 * });
 * if (verdict.isSpam) return new Response("Spam", { status: 400 });
 */
export class CleanTalk {
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly endpoint: string;
  private readonly agent: string;
  private readonly fetchImpl: typeof fetch;
  private readonly onError: "allow" | "throw";

  constructor(options: CleanTalkOptions) {
    if (!options || typeof options.apiKey !== "string" || !options.apiKey.trim()) {
      throw new CleanTalkError("INVALID_INPUT", "CleanTalk: apiKey is required. Get one at https://cleantalk.org/register?product_name=anti-spam");
    }
    this.apiKey = options.apiKey.trim();
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.endpoint = options.endpoint ?? DEFAULT_ENDPOINT;
    this.agent = options.agent ?? DEFAULT_AGENT;
    this.onError = options.onError ?? "allow";
    const f = options.fetch ?? (globalThis as { fetch?: typeof fetch }).fetch;
    if (!f) {
      throw new CleanTalkError("INVALID_INPUT", "CleanTalk: global fetch is not available. Use Node.js 18+ or pass options.fetch");
    }
    this.fetchImpl = f;
  }

  /** Check a comment, review, contact form or any submission with a message. */
  async checkMessage(input: MessageSubmission): Promise<SpamVerdict> {
    if (!input || typeof input.message !== "string") {
      throw new CleanTalkError("INVALID_INPUT", "CleanTalk.checkMessage: message is required (use checkNewUser for forms without a message)");
    }
    const body = { method_name: "check_message", message: input.message, ...this.submissionFields(input) };
    return this.spamVerdict(await this.call<SpamCheckResponse>(body));
  }

  /** Check a registration, subscription, order or poll (no message field). */
  async checkNewUser(input: NewUserSubmission): Promise<SpamVerdict> {
    if (!input || (!input.email && !input.ip)) {
      throw new CleanTalkError("INVALID_INPUT", "CleanTalk.checkNewUser: pass at least email or ip");
    }
    const body = { method_name: "check_newuser", ...this.submissionFields(input) };
    return this.spamVerdict(await this.call<SpamCheckResponse>(body));
  }

  /** Check whether a visitor is a bot, for example on page view or before decoding contacts. */
  async checkBot(input: BotCheck): Promise<BotVerdict> {
    if (!input || typeof input.ip !== "string" || !input.ip) {
      throw new CleanTalkError("INVALID_INPUT", "CleanTalk.checkBot: ip is required");
    }
    const body: Record<string, unknown> = {
      method_name: "check_bot",
      sender_ip: input.ip,
      event_type: input.eventType ?? "GENERAL_BOT_CHECK",
    };
    if (input.eventToken) body.event_token = input.eventToken;
    if (input.pageUrl) body.page_url = input.pageUrl;
    if (input.senderInfo) body.sender_info = input.senderInfo;
    if (input.messageToLog) body.message_to_log = input.messageToLog;
    const raw = await this.call<BotCheckResponse>(body);
    if (!raw) return { isBot: false, botExpectation: 0, reason: "CleanTalk unavailable, allowed", skipped: true, raw: null };
    const expectation = Number(raw.bot_expectation ?? 0);
    return {
      isBot: Number(raw.allow) === 0,
      botExpectation: Number.isFinite(expectation) ? expectation : 0,
      reason: String(raw.comment ?? ""),
      skipped: false,
      raw,
    };
  }

  private submissionFields(input: BaseSubmission): Record<string, unknown> {
    const body: Record<string, unknown> = {};
    if (input.email) body.sender_email = input.email;
    if (input.name) body.sender_nickname = input.name;
    if (input.ip) body.sender_ip = input.ip;
    if (input.eventToken) {
      body.event_token = input.eventToken;
      body.event_token_enabled = 1;
    } else {
      if (typeof input.submitTimeSeconds === "number") body.submit_time = Math.max(0, Math.round(input.submitTimeSeconds));
      if (typeof input.jsEnabled === "boolean") body.js_on = input.jsEnabled ? 1 : 0;
    }
    if (input.senderInfo) body.sender_info = input.senderInfo;
    const headers = normaliseHeaders(input.allHeaders);
    if (headers) body.all_headers = headers;
    return body;
  }

  private spamVerdict(raw: SpamCheckResponse | null): SpamVerdict {
    if (!raw) {
      return { isSpam: false, isObviousSpam: false, reason: "CleanTalk unavailable, allowed", codes: [], requestId: undefined, skipped: true, raw: null };
    }
    if (Number(raw.inactive) === 1 || Number(raw.account_status) === 0) {
      throw new CleanTalkError("KEY_INACTIVE", `CleanTalk: the access key is inactive or the account has expired. ${raw.comment ?? ""}`.trim(), raw);
    }
    return {
      isSpam: Number(raw.allow) === 0,
      isObviousSpam: Number(raw.stop_queue) === 1,
      reason: String(raw.comment ?? ""),
      codes: parseCodes(raw.codes),
      requestId: typeof raw.id === "string" ? raw.id : undefined,
      skipped: false,
      raw,
    };
  }

  private async call<T>(body: Record<string, unknown>): Promise<T | null> {
    const payload = { ...body, auth_key: this.apiKey, agent: this.agent };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(this.endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new CleanTalkError("HTTP_ERROR", `CleanTalk: HTTP ${res.status} from ${this.endpoint}`);
      }
      const text = await res.text();
      let json: unknown;
      try {
        json = JSON.parse(text);
      } catch {
        throw new CleanTalkError("BAD_RESPONSE", "CleanTalk: response is not JSON", text.slice(0, 500));
      }
      if (!json || typeof json !== "object" || !("allow" in json)) {
        throw new CleanTalkError("BAD_RESPONSE", "CleanTalk: unexpected response", json);
      }
      return json as T;
    } catch (err) {
      if (err instanceof CleanTalkError && err.code !== "HTTP_ERROR" && err.code !== "BAD_RESPONSE") throw err;
      if (this.onError === "throw") {
        if (err instanceof CleanTalkError) throw err;
        throw new CleanTalkError("NETWORK_ERROR", `CleanTalk: request failed: ${(err as Error).message}`);
      }
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
}

/** Shortcut: one-off check without keeping a client instance. */
export async function checkMessage(apiKey: string, input: MessageSubmission, options: Omit<CleanTalkOptions, "apiKey"> = {}): Promise<SpamVerdict> {
  return new CleanTalk({ apiKey, ...options }).checkMessage(input);
}

/** Shortcut: one-off registration check. */
export async function checkNewUser(apiKey: string, input: NewUserSubmission, options: Omit<CleanTalkOptions, "apiKey"> = {}): Promise<SpamVerdict> {
  return new CleanTalk({ apiKey, ...options }).checkNewUser(input);
}

/** Read the Bot Detector event token from a parsed form body or FormData. */
export function getEventToken(form: FormData | Record<string, unknown> | null | undefined): string | undefined {
  if (!form) return undefined;
  const v = typeof (form as FormData).get === "function" ? (form as FormData).get("ct_bot_detector_event_token") : (form as Record<string, unknown>).ct_bot_detector_event_token;
  return typeof v === "string" && v ? v : undefined;
}

/** Best-effort client IP from request headers (x-forwarded-for, x-real-ip, cf-connecting-ip). */
export function getClientIp(headers: Headers | Record<string, string | string[] | undefined>): string | undefined {
  const read = (name: string): string | undefined => {
    if (typeof (headers as Headers).get === "function") return (headers as Headers).get(name) ?? undefined;
    const v = (headers as Record<string, string | string[] | undefined>)[name] ?? (headers as Record<string, string | string[] | undefined>)[name.toLowerCase()];
    return Array.isArray(v) ? v[0] : v;
  };
  const candidates = [read("cf-connecting-ip"), read("x-real-ip"), read("x-forwarded-for")?.split(",")[0]];
  return candidates.map((c) => c?.trim()).find((c) => c);
}
