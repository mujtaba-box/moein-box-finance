// telegram-otp — Supabase Edge Function
// Telegram bot webhook + OTP send/verify for Moein Box Finance (تولیدی معین)
// Deploy with: verify_jwt = false (this endpoint is public; webhook is guarded by Telegram secret_token)
//
// Secrets required: TELEGRAM_BOT_TOKEN (bot token of @moein_box_otp_bot)
// Automatic env: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const BOT_USERNAME = "moein_box_otp_bot";
const BOT_URL = `https://t.me/${BOT_USERNAME}`;
const OTP_TTL_MS = 5 * 60 * 1000;

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const BOT_TOKEN = Deno.env.get("TELEGRAM_BOT_TOKEN") ?? "";

const admin = createClient(SUPABASE_URL, SERVICE_ROLE_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" },
  });
}

function toHex(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Webhook secret derived from the bot token (never stored separately)
async function webhookSecret(): Promise<string> {
  const data = new TextEncoder().encode(BOT_TOKEN);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return toHex(digest).slice(0, 40);
}

// Normalize an Iranian mobile number to 09xxxxxxxxx. Returns null when invalid.
function normalizePhone(raw: unknown): string | null {
  if (raw === null || raw === undefined) return null;
  const digitsOnly = String(raw)
    .replace(/[\u06F0-\u06F9]/g, (d) => String("۰۱۲۳۴۵۶۷۸۹".indexOf(d)))
    .replace(/[\u0660-\u0669]/g, (d) => String("٠١٢٣٤٥٦٧٨٩".indexOf(d)))
    .replace(/[^0-9]/g, "");
  let digits = digitsOnly;
  if (digits.startsWith("0098")) digits = digits.slice(4);
  else if (digits.startsWith("98") && digits.length === 12) digits = digits.slice(2);
  else if (digits.startsWith("0")) digits = digits.slice(1);
  if (!/^9\d{9}$/.test(digits)) return null;
  return "0" + digits;
}

async function tg(method: string, payload: Record<string, unknown>) {
  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  let data: any = null;
  try {
    data = await res.json();
  } catch (_) {
    data = null;
  }
  return { ok: res.ok && data?.ok === true, data };
}

function genCode(): string {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return String(100000 + (buf[0] % 900000));
}

async function storeOtp(phone: string): Promise<string> {
  const code = genCode();
  const expiresAt = new Date(Date.now() + OTP_TTL_MS).toISOString();
  // invalidate older unused codes for this phone
  await admin.from("telegram_otps").update({ used: true }).eq("phone", phone).eq("used", false);
  const { error } = await admin.from("telegram_otps").insert({ phone, code, expires_at: expiresAt });
  if (error) throw new Error("otp_store_failed: " + error.message);
  return code;
}

function contactKeyboard() {
  return {
    keyboard: [
      [{ text: "📱 ارسال شماره موبایل برای دریافت کد ورود", request_contact: true }],
    ],
    resize_keyboard: true,
    one_time_keyboard: true,
  };
}

async function sendOtpMessage(chatId: number | string, code: string) {
  return await tg("sendMessage", {
    chat_id: chatId,
    text: `کد ورود شما به تولیدی معین:\n${code}`,
  });
}

async function handleWebhook(update: any): Promise<Response> {
  const message = update?.message ?? update?.edited_message;
  if (!message || !message.chat) return json({ ok: true });
  const chatId = message.chat.id;

  if (message.contact) {
    const contact = message.contact;
    // Only accept the sender's own phone number (when Telegram provides user_id)
    if (contact.user_id && String(contact.user_id) !== String(message.from?.id)) {
      await tg("sendMessage", {
        chat_id: chatId,
        text: "لطفاً فقط شماره‌ی موبایل خودتان را با دکمه‌ی زیر ارسال کنید.",
        reply_markup: contactKeyboard(),
      });
      return json({ ok: true });
    }

    const phone = normalizePhone(contact.phone_number);
    if (!phone) {
      await tg("sendMessage", {
        chat_id: chatId,
        text: "شماره‌ی موبایل معتبر نیست. لطفاً دوباره با دکمه‌ی زیر ارسال کنید.",
        reply_markup: contactKeyboard(),
      });
      return json({ ok: true });
    }

    const { error: linkErr } = await admin.from("telegram_links").upsert(
      { phone, telegram_chat_id: chatId, updated_at: new Date().toISOString() },
      { onConflict: "phone" },
    );
    if (linkErr) {
      await tg("sendMessage", {
        chat_id: chatId,
        text: "ذخیره‌ی شماره ممکن نشد. لطفاً دوباره تلاش کنید.",
      });
      return json({ ok: true });
    }

    const code = await storeOtp(phone);
    await sendOtpMessage(chatId, code);
    return json({ ok: true });
  }

  // /start or any other text message: ask for the phone number
  if (typeof message.text === "string") {
    await tg("sendMessage", {
      chat_id: chatId,
      text: "سلام! برای ورود یا ثبت‌نام در اپ تولیدی معین، لطفاً شماره‌ی موبایل خودتان را با دکمه‌ی زیر ارسال کنید.",
      reply_markup: contactKeyboard(),
    });
  }
  return json({ ok: true });
}

async function handleAction(body: any): Promise<Response> {
  const action = body?.action;

  if (action === "send_otp") {
    const phone = normalizePhone(body?.phone);
    if (!phone) return json({ ok: false, error: "invalid_phone", message: "شماره موبایل معتبر نیست" }, 400);

    const { data: links, error } = await admin
      .from("telegram_links")
      .select("phone, telegram_chat_id")
      .eq("phone", phone)
      .limit(1);
    if (error) return json({ ok: false, error: "lookup_failed" }, 500);
    const link = links && links[0];
    if (!link) return json({ ok: true, linked: false, bot_url: `${BOT_URL}?start=${phone}` });

    const code = await storeOtp(phone);
    const sent = await sendOtpMessage(link.telegram_chat_id, code);
    if (!sent.ok) {
      return json(
        {
          ok: false,
          linked: true,
          error: "telegram_send_failed",
          message: "ارسال پیام تلگرام ممکن نشد. لطفاً ربات را باز کنید و دکمه‌ی شروع (/start) را بزنید.",
        },
        502,
      );
    }
    return json({ ok: true, linked: true });
  }

  if (action === "verify_otp") {
    const phone = normalizePhone(body?.phone);
    const code = String(body?.code ?? "").trim();
    if (!phone) return json({ ok: false, error: "invalid_phone", message: "شماره موبایل معتبر نیست" }, 400);
    if (!/^\d{6}$/.test(code)) {
      return json({ ok: false, error: "invalid_code", message: "کد ۶ رقمی را درست وارد کنید" }, 400);
    }

    const nowIso = new Date().toISOString();
    const { data: otps, error: otpErr } = await admin
      .from("telegram_otps")
      .select("id")
      .eq("phone", phone)
      .eq("code", code)
      .eq("used", false)
      .gt("expires_at", nowIso)
      .order("created_at", { ascending: false })
      .limit(1);
    if (otpErr) return json({ ok: false, error: "otp_lookup_failed" }, 500);
    const otp = otps && otps[0];
    if (!otp) {
      return json({ ok: false, error: "invalid_code", message: "کد وارد شده اشتباه یا منقضی شده است" }, 400);
    }

    const { error: markErr, count: markCount } = await admin
      .from("telegram_otps")
      .update({ used: true }, { count: "exact" })
      .eq("id", otp.id)
      .eq("used", false);
    if (markErr || markCount === 0) return json({ ok: false, error: "otp_update_failed" }, 500);

    // Find an existing profile by this phone (any stored format)
    const variants = [phone, "+98" + phone.slice(1), "98" + phone.slice(1), phone.slice(1)];
    const { data: profs, error: profErr } = await admin
      .from("profiles")
      .select("id, phone, full_name")
      .in("phone", variants)
      .limit(1);
    if (profErr) return json({ ok: false, error: "profile_lookup_failed" }, 500);
    const profile = profs && profs[0];

    let email: string | null = null;
    if (profile?.id) {
      const { data: userData, error: userErr } = await admin.auth.admin.getUserById(profile.id);
      if (userErr || !userData?.user) {
        return json({ ok: false, error: "user_lookup_failed", message: "حساب کاربری پیدا نشد" }, 500);
      }
      email = userData.user.email ?? null;
    }

    if (!email) {
      const newEmail = `${phone}@moein.ir`;
      const { error: createErr } = await admin.auth.admin.createUser({
        email: newEmail,
        email_confirm: true,
        user_metadata: {
          full_name: (typeof body?.full_name === "string" && body.full_name.trim()) ||
            profile?.full_name || phone,
          phone,
        },
      });
      if (createErr) {
        const msg = (createErr.message ?? "").toLowerCase();
        const already = msg.includes("already") || msg.includes("registered") || msg.includes("exists");
        if (!already) {
          return json({ ok: false, error: "user_create_failed", message: createErr.message }, 500);
        }
      }
      email = newEmail;
    }

    const { data: linkData, error: linkErr } = await admin.auth.admin.generateLink({
      type: "magiclink",
      email,
    });
    const hashedToken = linkData?.properties?.hashed_token;
    if (linkErr || !hashedToken) {
      return json({ ok: false, error: "link_failed", message: linkErr?.message ?? "no token" }, 500);
    }

    const verifyRes = await fetch(`${SUPABASE_URL}/auth/v1/verify`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        apikey: SERVICE_ROLE_KEY,
        Authorization: `Bearer ${SERVICE_ROLE_KEY}`,
      },
      body: JSON.stringify({ token_hash: hashedToken, type: "magiclink" }),
    });
    let session: any = null;
    try {
      session = await verifyRes.json();
    } catch (_) {
      session = null;
    }
    if (!verifyRes.ok || !session?.access_token) {
      return json(
        {
          ok: false,
          error: "verify_failed",
          message: session?.msg || session?.error_description || "verify failed",
        },
        500,
      );
    }

    return json({
      ok: true,
      session: {
        access_token: session.access_token,
        refresh_token: session.refresh_token,
        expires_in: session.expires_in,
        expires_at: session.expires_at,
        token_type: session.token_type,
        user: session.user,
      },
    });
  }

  return json({ ok: false, error: "unknown_action" }, 400);
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ ok: false, error: "method_not_allowed" }, 405);
  if (!BOT_TOKEN) return json({ ok: false, error: "bot_not_configured" }, 500);

  let body: any = null;
  try {
    body = await req.json();
  } catch (_) {
    return json({ ok: false, error: "invalid_json" }, 400);
  }

  try {
    if (body && typeof body === "object" && "update_id" in body) {
      const expected = await webhookSecret();
      const got = req.headers.get("X-Telegram-Bot-Api-Secret-Token") ?? "";
      if (got !== expected) return json({ ok: false, error: "forbidden" }, 401);
      return await handleWebhook(body);
    }
    return await handleAction(body ?? {});
  } catch (e) {
    return json({ ok: false, error: "internal_error", message: String((e as Error)?.message ?? e) }, 500);
  }
});
