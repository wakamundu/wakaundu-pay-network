/* =========================================================
   WAKAÛNDŪ PAY — SAFARICOM DARAJA INTEGRATION
   SANDBOX MODE
   STK PUSH + AUTOMATIC B2C WITHDRAWALS
========================================================= */

const MPESA_BASE = "https://sandbox.safaricom.co.ke";

async function ensureMpesaTables(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS wp_mpesa_requests (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      request_type TEXT NOT NULL,
      amount REAL NOT NULL,
      phone TEXT NOT NULL,
      reference TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL,
      checkout_request_id TEXT,
      merchant_request_id TEXT,
      originator_conversation_id TEXT,
      conversation_id TEXT,
      mpesa_receipt TEXT,
      result_code TEXT,
      result_description TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `).run();

  await db.prepare(`
    CREATE UNIQUE INDEX IF NOT EXISTS
    idx_mpesa_checkout
    ON wp_mpesa_requests(checkout_request_id)
  `).run();

  await db.prepare(`
    CREATE UNIQUE INDEX IF NOT EXISTS
    idx_mpesa_originator
    ON wp_mpesa_requests(originator_conversation_id)
  `).run();
}

function mpesaPhone(phone) {
  let p = String(phone || "").replace(/\D/g, "");

  if (p.startsWith("0")) p = "254" + p.slice(1);
  if (p.startsWith("7") || p.startsWith("1")) p = "254" + p;

  if (!/^254[17]\d{8}$/.test(p)) {
    throw new Error("Invalid Kenyan M-PESA phone number.");
  }

  return p;
}

function mpesaAmount(value) {
  const amount = Number(value);

  if (!Number.isInteger(amount) || amount < 1) {
    throw new Error("M-PESA amount must be a whole number of KSh.");
  }

  return amount;
}

function mpesaRequired(env, name) {
  const value = env[name];

  if (!value) {
    throw new Error("Missing Cloudflare Worker secret: " + name);
  }

  return value;
}

async function mpesaAccessToken(env) {
  const key = mpesaRequired(env, "MPESA_CONSUMER_KEY");
  const secret = mpesaRequired(env, "MPESA_CONSUMER_SECRET");

  const credentials = btoa(key + ":" + secret);

  const response = await fetch(
    MPESA_BASE + "/oauth/v1/generate?grant_type=client_credentials",
    {
      method: "GET",
      headers: {
        Authorization: "Basic " + credentials
      }
    }
  );

  const result = await response.json();

  if (!response.ok || !result.access_token) {
    throw new Error("Unable to authenticate with Daraja.");
  }

  return result.access_token;
}

function mpesaTimestamp() {
  const d = new Date();

  return (
    d.getUTCFullYear().toString() +
    String(d.getUTCMonth() + 1).padStart(2, "0") +
    String(d.getUTCDate()).padStart(2, "0") +
    String(d.getUTCHours()).padStart(2, "0") +
    String(d.getUTCMinutes()).padStart(2, "0") +
    String(d.getUTCSeconds()).padStart(2, "0")
  );
}

function mpesaReference(prefix) {
  return prefix + "-" + crypto.randomUUID().replace(/-/g, "")
    .substring(0, 20).toUpperCase();
}

async function mpesaPost(url, token, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body)
  });

  const result = await response.json();

  if (!response.ok || result.errorCode) {
    throw new Error(
      result.errorMessage || result.ResponseDescription ||
      "Safaricom request failed."
    );
  }

  return result;
}

/* =========================================================
   STK PUSH — MEMBER DEPOSITS
========================================================= */

async function mpesaDeposit(db, env, session, data, requestUrl) {
  await ensureMpesaTables(db);

  const memberId = session.member_id;
  if (!memberId) throw new Error("Invalid member session.");

  const amount = mpesaAmount(data.amount);
  const phone = mpesaPhone(data.phone || data.mobile);

  const shortcode = mpesaRequired(env, "MPESA_STK_SHORTCODE");
  const passkey = mpesaRequired(env, "MPESA_PASSKEY");

  const token = await mpesaAccessToken(env);
  const timestamp = mpesaTimestamp();

  const password = btoa(shortcode + passkey + timestamp);
  const reference = mpesaReference("WPD");
  const id = crypto.randomUUID();
  const now = new Date().toISOString();

  const callbackUrl =
    new URL("/api/mpesa/stk/callback", requestUrl).toString();

  await db.prepare(`
    INSERT INTO wp_mpesa_requests
    (id, member_id, request_type, amount, phone,
     reference, status, created_at, updated_at)
    VALUES (?, ?, 'DEPOSIT', ?, ?, ?, 'PENDING', ?, ?)
  `).bind(
    id, memberId, amount, phone,
    reference, now, now
  ).run();

  try {
    const result = await mpesaPost(
      MPESA_BASE + "/mpesa/stkpush/v1/processrequest",
      token,
      {
        BusinessShortCode: shortcode,
        Password: password,
        Timestamp: timestamp,
        TransactionType: "CustomerPayBillOnline",
        Amount: amount,
        PartyA: phone,
        PartyB: shortcode,
        PhoneNumber: phone,
        CallBackURL: callbackUrl,
        AccountReference: reference,
        TransactionDesc: "Wakaûndū Pay deposit"
      }
    );

    await db.prepare(`
      UPDATE wp_mpesa_requests
      SET checkout_request_id = ?,
          merchant_request_id = ?,
          updated_at = ?
      WHERE id = ? AND status = 'PENDING'
    `).bind(
      result.CheckoutRequestID,
      result.MerchantRequestID,
      new Date().toISOString(),
      id
    ).run();

    return {
      success: true,
      message: "STK Push sent. Complete payment on your phone.",
      reference,
      checkoutRequestId: result.CheckoutRequestID,
      status: "PENDING"
    };

  } catch (error) {
    await db.prepare(`
      UPDATE wp_mpesa_requests
      SET status = 'FAILED',
          result_description = ?,
          updated_at = ?
      WHERE id = ? AND status = 'PENDING'
    `).bind(
      error.message,
      new Date().toISOString(),
      id
    ).run();

    throw error;
  }
}

/* =========================================================
   AUTOMATIC B2C — MEMBER WITHDRAWALS
   No CEO approval. Available balance required.
========================================================= */

async function mpesaWithdraw(db, env, session, data, requestUrl) {
  await ensureMpesaTables(db);

  const memberId = session.member_id;
  if (!memberId) throw new Error("Invalid member session.");

  const amount = mpesaAmount(data.amount);
  const phone = mpesaPhone(data.phone || data.mobile);

  const shortcode = mpesaRequired(env, "MPESA_B2C_SHORTCODE");
  const initiator = mpesaRequired(env, "MPESA_INITIATOR_NAME");
  const credential = mpesaRequired(env, "MPESA_SECURITY_CREDENTIAL");

  const id = crypto.randomUUID();
  const reference = mpesaReference("WPW");
  const originatorId = crypto.randomUUID();
  const now = new Date().toISOString();

  // Reserve funds only when sufficient available balance exists.
  const reserve = await db.prepare(`
    UPDATE wp_wallets
    SET available = available - ?,
        locked = locked + ?
    WHERE member_id = ?
      AND available >= ?
  `).bind(amount, amount, memberId, amount).run();

  if (!reserve.meta || reserve.meta.changes !== 1) {
    throw new Error("Insufficient available wallet balance.");
  }

  try {
    await db.prepare(`
      INSERT INTO wp_mpesa_requests
      (id, member_id, request_type, amount, phone,
       reference, status, originator_conversation_id,
       created_at, updated_at)
      VALUES (?, ?, 'WITHDRAWAL', ?, ?, ?, 'PROCESSING', ?, ?, ?)
    `).bind(
      id, memberId, amount, phone,
      reference, originatorId, now, now
    ).run();

    const token = await mpesaAccessToken(env);

    const callbackBase = new URL(requestUrl).origin;

    const result = await mpesaPost(
      MPESA_BASE + "/mpesa/b2c/v3/paymentrequest",
      token,
      {
        OriginatorConversationID: originatorId,
        InitiatorName: initiator,
        SecurityCredential: credential,
        CommandID: "BusinessPayment",
        Amount: amount,
        PartyA: shortcode,
        PartyB: phone,
        Remarks: "Wakaûndū Pay withdrawal",
        QueueTimeOutURL: callbackBase + "/api/mpesa/b2c/timeout",
        ResultURL: callbackBase + "/api/mpesa/b2c/result",
        Occassion: reference
      }
    );

    await db.prepare(`
      UPDATE wp_mpesa_requests
      SET conversation_id = ?,
          result_description = ?,
          updated_at = ?
      WHERE id = ? AND status = 'PROCESSING'
    `).bind(
      result.ConversationID || null,
      result.ResponseDescription || null,
      new Date().toISOString(),
      id
    ).run();

    return {
      success: true,
      message: "Withdrawal submitted to Safaricom. Awaiting confirmation.",
      reference,
      status: "PROCESSING"
    };

  } catch (error) {
    // Release reservation if request was not accepted.
    await db.batch([
      db.prepare(`
        UPDATE wp_wallets
        SET available = available + ?,
            locked = locked - ?
        WHERE member_id = ? AND locked >= ?
      `).bind(amount, amount, memberId, amount),

      db.prepare(`
        UPDATE wp_mpesa_requests
        SET status = 'FAILED',
            result_description = ?,
            updated_at = ?
        WHERE id = ? AND status = 'PROCESSING'
      `).bind(error.message, new Date().toISOString(), id)
    ]);

    throw error;
  }
}

/* =========================================================
   STK CALLBACK — CREDIT DEPOSIT ONCE ONLY
========================================================= */

async function mpesaStkCallback(db, body) {
  await ensureMpesaTables(db);

  const stk = body?.Body?.stkCallback;
  if (!stk) throw new Error("Invalid STK callback.");

  const checkoutId = stk.CheckoutRequestID;
  const resultCode = Number(stk.ResultCode);

  const record = await db.prepare(`
    SELECT * FROM wp_mpesa_requests
    WHERE checkout_request_id = ?
      AND request_type = 'DEPOSIT'
      AND status = 'PENDING'
  `).bind(checkoutId).first();

  if (!record) {
    return { ResultCode: 0, ResultDesc: "Already processed or unknown request." };
  }

  if (resultCode !== 0) {
    await db.prepare(`
      UPDATE wp_mpesa_requests
      SET status = 'FAILED',
          result_code = ?,
          result_description = ?,
          updated_at = ?
      WHERE id = ? AND status = 'PENDING'
    `).bind(
      String(resultCode),
      stk.ResultDesc || "STK payment failed",
      new Date().toISOString(),
      record.id
    ).run();

    return { ResultCode: 0, ResultDesc: "Callback received." };
  }

  const items = stk.CallbackMetadata?.Item || [];
  const getItem = name => items.find(x => x.Name === name)?.Value;

  const paidAmount = Number(getItem("Amount"));
  const receipt = String(getItem("MpesaReceiptNumber") || "");
  const paidPhone = String(getItem("PhoneNumber") || "");

  if (
    paidAmount !== Number(record.amount) ||
    paidPhone !== record.phone ||
    !receipt
  ) {
    await db.prepare(`
      UPDATE wp_mpesa_requests
      SET status = 'REVIEW',
          result_description = 'Callback amount, phone or receipt mismatch',
          updated_at = ?
      WHERE id = ? AND status = 'PENDING'
    `).bind(new Date().toISOString(), record.id).run();

    return { ResultCode: 0, ResultDesc: "Callback received for review." };
  }

  const now = new Date().toISOString();

  // Batch is transactional. Only PENDING can become PROCESSING.
  // Repeated callbacks cannot credit the same deposit again.
  await db.batch([
    db.prepare(`
      UPDATE wp_mpesa_requests
      SET status = 'PROCESSING',
          mpesa_receipt = ?,
          result_code = '0',
          updated_at = ?
      WHERE id = ? AND status = 'PENDING'
    `).bind(receipt, now, record.id),

    db.prepare(`
      UPDATE wp_wallets
      SET available = available + ?
      WHERE member_id = ?
        AND EXISTS (
          SELECT 1 FROM wp_mpesa_requests
          WHERE id = ? AND status = 'PROCESSING'
        )
    `).bind(record.amount, record.member_id, record.id),

    db.prepare(`
      INSERT INTO wp_transactions
      (id, member_id, type, amount, description,
       reference, status, created_at)
      SELECT ?, ?, 'DEPOSIT', ?, 'M-PESA deposit',
             ?, 'SUCCESS', ?
      WHERE EXISTS (
        SELECT 1 FROM wp_mpesa_requests
        WHERE id = ? AND status = 'PROCESSING'
      )
    `).bind(
      crypto.randomUUID(), record.member_id,
      record.amount, record.reference, now, record.id
    ),

    db.prepare(`
      UPDATE wp_mpesa_requests
      SET status = 'SUCCESS', updated_at = ?
      WHERE id = ? AND status = 'PROCESSING'
    `).bind(now, record.id)
  ]);

  return { ResultCode: 0, ResultDesc: "Callback received." };
}

/* =========================================================
   B2C RESULT CALLBACK — FINAL WITHDRAWAL STATUS
========================================================= */

async function mpesaB2CResult(db, body) {
  await ensureMpesaTables(db);

  const result = body?.Result;
  if (!result) throw new Error("Invalid B2C result callback.");

  const record = await db.prepare(`
    SELECT * FROM wp_mpesa_requests
    WHERE originator_conversation_id = ?
      AND request_type = 'WITHDRAWAL'
      AND status = 'PROCESSING'
  `).bind(result.OriginatorConversationID).first();

  if (!record) {
    return { ResultCode: 0, ResultDesc: "Already processed or unknown request." };
  }

  const now = new Date().toISOString();
  const resultCode = Number(result.ResultCode);

  if (resultCode === 0) {
    const items = result.ResultParameters?.ResultParameter || [];
    const getItem = name => items.find(x => x.Key === name)?.Value;

    const receipt = String(getItem("TransactionReceipt") || "");

    if (!receipt) {
      await db.prepare(`
        UPDATE wp_mpesa_requests
        SET status = 'REVIEW',
            result_description = 'Successful B2C callback missing receipt',
            updated_at = ?
        WHERE id = ? AND status = 'PROCESSING'
      `).bind(now, record.id).run();

      return { ResultCode: 0, ResultDesc: "Callback received for review." };
    }

    await db.batch([
      db.prepare(`
        UPDATE wp_mpesa_requests
        SET status = 'SUCCESS',
            mpesa_receipt = ?,
            result_code = '0',
            result_description = ?,
            updated_at = ?
        WHERE id = ? AND status = 'PROCESSING'
      `).bind(
        receipt, result.ResultDesc || "B2C successful",
        now, record.id
      ),

      db.prepare(`
        UPDATE wp_wallets
        SET locked = locked - ?
        WHERE member_id = ? AND locked >= ?
          AND EXISTS (
            SELECT 1 FROM wp_mpesa_requests
            WHERE id = ? AND status = 'SUCCESS'
          )
      `).bind(record.amount, record.member_id, record.amount, record.id),

      db.prepare(`
        INSERT INTO wp_transactions
        (id, member_id, type, amount, description,
         reference, status, created_at)
        SELECT ?, ?, 'WITHDRAWAL', ?, 'M-PESA withdrawal',
               ?, 'SUCCESS', ?
        WHERE EXISTS (
          SELECT 1 FROM wp_mpesa_requests
          WHERE id = ? AND status = 'SUCCESS'
        )
      `).bind(
        crypto.randomUUID(), record.member_id,
        record.amount, record.reference, now, record.id
      )
    ]);

  } else {
    // Failed payout: release reserved funds exactly once.
    await db.batch([
      db.prepare(`
        UPDATE wp_mpesa_requests
        SET status = 'FAILED',
            result_code = ?,
            result_description = ?,
            updated_at = ?
        WHERE id = ? AND status = 'PROCESSING'
      `).bind(
        String(resultCode),
        result.ResultDesc || "B2C failed",
        now, record.id
      ),

      db.prepare(`
        UPDATE wp_wallets
        SET available = available + ?,
            locked = locked - ?
        WHERE member_id = ? AND locked >= ?
          AND EXISTS (
            SELECT 1 FROM wp_mpesa_requests
            WHERE id = ? AND status = 'FAILED'
              AND result_code = ?
          )
      `).bind(
        record.amount, record.amount,
        record.member_id, record.amount,
        record.id, String(resultCode)
      )
    ]);
  }

  return { ResultCode: 0, ResultDesc: "Callback received." };
}

/* =========================================================
   B2C TIMEOUT — DO NOT RELEASE OR RETRY AUTOMATICALLY
========================================================= */

async function mpesaB2CTimeout(db, body) {
  await ensureMpesaTables(db);

  const result = body?.Result || body || {};
  const originatorId = result.OriginatorConversationID;

  if (originatorId) {
    await db.prepare(`
      UPDATE wp_mpesa_requests
      SET status = 'UNKNOWN',
          result_description = 'Safaricom timeout; reconciliation required',
          updated_at = ?
      WHERE originator_conversation_id = ?
        AND status = 'PROCESSING'
    `).bind(
      new Date().toISOString(),
      originatorId
    ).run();
  }

  return { ResultCode: 0, ResultDesc: "Timeout received." };
}


/* =========================================================
   ROUTES TO ADD INSIDE YOUR EXISTING FETCH ROUTER
========================================================= */

/*
Inside your existing router, use your existing authenticated
session variable and request body variable.

1. Deposit:
   if (path === "/api/deposit" && request.method === "POST")
     return json(await mpesaDeposit(
       env.DB, env, session, data, request.url
     ));

2. Withdrawal:
   if (path === "/api/withdraw" && request.method === "POST")
     return json(await mpesaWithdraw(
       env.DB, env, session, data, request.url
     ));

3. Public STK callback:
   if (path === "/api/mpesa/stk/callback" && request.method === "POST") {
     const body = await request.json();
     return json(await mpesaStkCallback(env.DB, body));
   }

4. Public B2C result:
   if (path === "/api/mpesa/b2c/result" && request.method === "POST") {
     const body = await request.json();
     return json(await mpesaB2CResult(env.DB, body));
   }

5. Public B2C timeout:
   if (path === "/api/mpesa/b2c/timeout" && request.method === "POST") {
     const body = await request.json();
     return json(await mpesaB2CTimeout(env.DB, body));
   }

IMPORTANT:
- Keep your existing json() response helper.
- Put callback routes before member-session authentication.
- Keep deposit and withdrawal routes behind member authentication.
- Do not keep the old pending-only createPaymentRequest()
  calls for these two routes.
*/
