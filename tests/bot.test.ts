import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import {
  verifyWhatsAppSignature,
  classifyMessageIntent,
  OtpVerifier,
  formatTelegramOrderAlert,
} from "../dist/bot-engine.js";

test("verifyWhatsAppSignature validates X-Hub-Signature-256", () => {
  const secret = "wa_app_secret";
  const body = JSON.stringify({ entry: [{ id: "123" }] });
  const sig = "sha256=" + createHmac("sha256", secret).update(body).digest("hex");

  assert.equal(verifyWhatsAppSignature(body, sig, secret), true);
  assert.equal(verifyWhatsAppSignature(body + "x", sig, secret), false);
});

test("classifyMessageIntent extracts order codes and intents", () => {
  const order = classifyMessageIntent("ORD-45892 siparişim ne durumda?");
  assert.equal(order.intent, "ORDER_STATUS");
  assert.equal(order.orderCode, "ORD-45892");

  assert.equal(classifyMessageIntent("Web sitesi için fiyat teklifi alabilir miyim?").intent, "NEW_QUOTE");
  assert.equal(classifyMessageIntent("482910").intent, "OTP_VERIFY");
});

test("OtpVerifier issues, validates, and expires 6-digit codes", () => {
  const otp = new OtpVerifier();
  const code = otp.issue("+905551112233", 60_000, 1000);
  assert.equal(code.length, 6);
  assert.equal(otp.verify("+905551112233", "000000", 2000).ok, false);
  assert.equal(otp.verify("+905551112233", code, 2000).ok, true);
  // Consumed after single successful verify
  assert.equal(otp.verify("+905551112233", code, 3000).reason, "NO_OTP_ISSUED");
});

test("formatTelegramOrderAlert formats clean Markdown alert", () => {
  const msg = formatTelegramOrderAlert({
    orderId: "ORD-100",
    customerName: "Ahmet Yılmaz",
    totalTry: 1490.5,
    itemsCount: 2,
  });
  assert.ok(msg.includes("ORD-100"));
  assert.ok(msg.includes("1490.50 TRY"));
});
