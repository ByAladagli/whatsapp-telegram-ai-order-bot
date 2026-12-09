import { createHmac, randomInt, timingSafeEqual } from "node:crypto";

export type BotIntent = "ORDER_STATUS" | "NEW_QUOTE" | "SUPPORT_TICKET" | "OTP_VERIFY" | "UNKNOWN";

export function verifyWhatsAppSignature(rawBody: string, signatureHeader: string | undefined, appSecret: string): boolean {
  if (!signatureHeader || !signatureHeader.startsWith("sha256=")) return false;
  const expected = "sha256=" + createHmac("sha256", appSecret).update(rawBody).digest("hex");
  const a = Buffer.from(signatureHeader.trim(), "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function classifyMessageIntent(text: string): { intent: BotIntent; orderCode?: string } {
  const clean = text.trim();
  const orderMatch = clean.match(/\b(ORD|SIP)[-_]?\d{3,8}\b/i);
  if (/sipariş|kargo|durum|order|track/i.test(clean) || orderMatch) {
    return { intent: "ORDER_STATUS", orderCode: orderMatch?.[0]?.toUpperCase() };
  }
  if (/teklif|fiyat|maliyet|quote|price/i.test(clean)) {
    return { intent: "NEW_QUOTE" };
  }
  if (/destek|arıza|hata|support|help/i.test(clean)) {
    return { intent: "SUPPORT_TICKET" };
  }
  if (/^\d{6}$/.test(clean)) {
    return { intent: "OTP_VERIFY" };
  }
  return { intent: "UNKNOWN" };
}

export class OtpVerifier {
  private readonly codes = new Map<string, { code: string; expiresAt: number; attempts: number }>();

  public issue(phoneOrChatId: string, ttlMs = 300_000, now = Date.now()): string {
    const code = String(randomInt(100000, 999999));
    this.codes.set(phoneOrChatId, { code, expiresAt: now + ttlMs, attempts: 0 });
    return code;
  }

  public verify(phoneOrChatId: string, inputCode: string, now = Date.now()): { ok: boolean; reason?: string } {
    const entry = this.codes.get(phoneOrChatId);
    if (!entry) return { ok: false, reason: "NO_OTP_ISSUED" };
    if (now > entry.expiresAt) {
      this.codes.delete(phoneOrChatId);
      return { ok: false, reason: "EXPIRED" };
    }
    entry.attempts += 1;
    if (entry.attempts > 5) {
      this.codes.delete(phoneOrChatId);
      return { ok: false, reason: "TOO_MANY_ATTEMPTS" };
    }
    if (entry.code !== inputCode.trim()) {
      return { ok: false, reason: "MISMATCH" };
    }
    this.codes.delete(phoneOrChatId);
    return { ok: true };
  }
}

export function formatTelegramOrderAlert(params: {
  orderId: string;
  customerName: string;
  totalTry: number;
  itemsCount: number;
}): string {
  return [
    `🛒 *Yeni Sipariş: ${params.orderId}*`,
    `👤 Müşteri: ${params.customerName}`,
    `📦 Ürün Adedi: ${params.itemsCount}`,
    `💳 Tutar: ${params.totalTry.toFixed(2)} TRY`,
  ].join("\n");
}
