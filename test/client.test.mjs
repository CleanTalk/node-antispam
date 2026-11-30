import { test } from "node:test";
import assert from "node:assert/strict";
import { CleanTalk, CleanTalkError, getEventToken, getClientIp } from "../dist/index.js";

function fakeFetch(response, status = 200) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) });
    return { ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(response) };
  };
  fn.calls = calls;
  return fn;
}

test("checkMessage: spam verdict is normalised and auth_key + agent are sent", async () => {
  const fetch = fakeFetch({ allow: 0, comment: "*** Forbidden. Sender blacklisted. ***", codes: "DENIED BL", id: "abc", stop_queue: 1, inactive: 0, account_status: 1 });
  const ct = new CleanTalk({ apiKey: "key123", fetch });
  const v = await ct.checkMessage({ email: "stop_email@example.com", ip: "127.0.0.1", message: "hi", eventToken: "tok" });
  assert.equal(v.isSpam, true);
  assert.equal(v.isObviousSpam, true);
  assert.deepEqual(v.codes, ["DENIED", "BL"]);
  assert.equal(v.requestId, "abc");
  const sent = fetch.calls[0].body;
  assert.equal(sent.method_name, "check_message");
  assert.equal(sent.auth_key, "key123");
  assert.match(sent.agent, /^node-cleantalk-/);
  assert.equal(sent.sender_email, "stop_email@example.com");
  assert.equal(sent.event_token, "tok");
  assert.equal(sent.event_token_enabled, 1);
  assert.equal("js_on" in sent, false);
});

test("checkNewUser: allowed verdict, js_on and submit_time sent without event token", async () => {
  const fetch = fakeFetch({ allow: 1, comment: "Allowed.", codes: "ALLOWED_USER", id: "def" });
  const ct = new CleanTalk({ apiKey: "k", fetch });
  const v = await ct.checkNewUser({ email: "person@example.com", ip: "203.0.113.5", jsEnabled: true, submitTimeSeconds: 12.6 });
  assert.equal(v.isSpam, false);
  assert.equal(fetch.calls[0].body.method_name, "check_newuser");
  assert.equal(fetch.calls[0].body.js_on, 1);
  assert.equal(fetch.calls[0].body.submit_time, 13);
});

test("checkBot: bot_expectation parsed", async () => {
  const fetch = fakeFetch({ allow: 0, bot_expectation: "0.8", comment: "Denied" });
  const ct = new CleanTalk({ apiKey: "k", fetch });
  const v = await ct.checkBot({ ip: "1.2.3.4", pageUrl: "https://example.com/" });
  assert.equal(v.isBot, true);
  assert.equal(v.botExpectation, 0.8);
  assert.equal(fetch.calls[0].body.method_name, "check_bot");
  assert.equal(fetch.calls[0].body.event_type, "GENERAL_BOT_CHECK");
});

test("inactive key throws KEY_INACTIVE", async () => {
  const fetch = fakeFetch({ allow: 1, inactive: 1, comment: "Key is disabled" });
  const ct = new CleanTalk({ apiKey: "k", fetch });
  await assert.rejects(() => ct.checkNewUser({ email: "a@b.c" }), (e) => e instanceof CleanTalkError && e.code === "KEY_INACTIVE");
});

test("network error: onError allow returns skipped verdict, onError throw raises", async () => {
  const failing = async () => { throw new Error("ECONNRESET"); };
  const v = await new CleanTalk({ apiKey: "k", fetch: failing }).checkMessage({ message: "x", email: "a@b.c" });
  assert.equal(v.skipped, true);
  assert.equal(v.isSpam, false);
  await assert.rejects(() => new CleanTalk({ apiKey: "k", fetch: failing, onError: "throw" }).checkMessage({ message: "x" }), (e) => e.code === "NETWORK_ERROR");
});

test("input validation", async () => {
  assert.throws(() => new CleanTalk({ apiKey: "" }), (e) => e.code === "INVALID_INPUT");
  const ct = new CleanTalk({ apiKey: "k", fetch: fakeFetch({ allow: 1 }) });
  await assert.rejects(() => ct.checkMessage({ email: "a@b.c" }), (e) => e.code === "INVALID_INPUT");
  await assert.rejects(() => ct.checkBot({}), (e) => e.code === "INVALID_INPUT");
});

test("helpers: getEventToken and getClientIp", () => {
  assert.equal(getEventToken({ ct_bot_detector_event_token: "t1" }), "t1");
  const fd = new FormData(); fd.set("ct_bot_detector_event_token", "t2");
  assert.equal(getEventToken(fd), "t2");
  assert.equal(getClientIp({ "x-forwarded-for": "9.9.9.9, 10.0.0.1" }), "9.9.9.9");
  assert.equal(getClientIp(new Headers({ "cf-connecting-ip": "8.8.8.8" })), "8.8.8.8");
});
