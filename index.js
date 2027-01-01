/* =========================================================
   WAKAÛNDŪ PAY NETWORK
   COMPLETE CLOUDFLARE WORKER
   PART 1 OF 4 — CORE, DATABASE, SECURITY, AUTHENTICATION
   ========================================================= */

const PBKDF2_ITERATIONS = 100000;
const SESSION_DAYS = 7;
const encoder = new TextEncoder();

/* -------------------- ERROR HANDLING -------------------- */
class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function fail(status, message) {
  throw new HttpError(status, message);
}

/* -------------------- GENERAL HELPERS -------------------- */

function clean(value, max = 500) {
  return String(value ?? "").trim().slice(0, max);
}

function randomHex(bytes = 32) {
  const data = new Uint8Array(bytes);
  crypto.getRandomValues(data);
  return Array.from(data, b => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(String(value))
  );
  return Array.from(new Uint8Array(digest))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function equal(a, b) {
  a = String(a ?? "");
  b = String(b ?? "");

  if (a.length !== b.length) return false;

  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

function normalizePhone(value) {
  let phone = String(value ?? "").trim();

  // Remove spaces, brackets and hyphens.
  phone = phone.replace(/[\s().-]/g, "");

  if (!phone) {
    fail(400, "Enter your phone number.");
  }

  // Convert 00 international prefix to +.
  if (phone.startsWith("00")) {
    phone = "+" + phone.slice(2);
  }

  // Kenyan local mobile formats.
  if (/^0[17]\d{8}$/.test(phone)) {
    phone = "+254" + phone.slice(1);
  } else if (/^[17]\d{8}$/.test(phone)) {
    phone = "+254" + phone;
  }

  // International format.
  else if (/^\+?[1-9]\d{7,14}$/.test(phone)) {
    if (!phone.startsWith("+")) {
      phone = "+" + phone;
    }
  } else {
    fail(400, "Enter a valid international phone number.");
  }

  const digits = phone.replace(/\D/g, "");

  if (!/^[1-9]\d{7,14}$/.test(digits)) {
    fail(400, "Invalid phone number.");
  }


  return "+" + digits;
}

function phoneLookupCandidates(value) {
  const raw = String(value ?? "").trim().replace(/[\s().-]/g, "");
  const normalized = normalizePhone(raw);
  const digits = normalized.replace(/\D/g, "");

  const candidates = [
    raw,
    raw.replace(/\D/g, ""),
    normalized,
    digits
  ];

  // Also recognize older Kenyan number formats.
  if (digits.startsWith("254")) {
    candidates.push(
      "0" + digits.slice(3),
      digits.slice(3)
    );
  }

  return [...new Set(candidates.filter(Boolean))];
}

function validAmount(value) {
  const amount = Number(value);
  if (!Number.isFinite(amount) || amount <= 0 || amount > 10000000) {
    fail(400, "Enter a valid amount.");
  }
  return Math.round(amount * 100) / 100;
}

async function readBody(request) {
  try {
    return await request.json();
  } catch {
    fail(400, "Invalid JSON request.");
  }
}

/* -------------------- JSON AND CORS -------------------- */

function json(data, status = 200, origin = "*") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers":
        "Content-Type, Authorization, X-Visitor-Token",
      "Vary": "Origin"
    }
  });
}

/* -------------------- PIN SECURITY -------------------- */

async function hashPin(pin) {
  pin = String(pin ?? "");

  if (!/^\d{4}$/.test(pin)) {
    fail(400, "PIN must contain exactly four digits.");
  }

  const salt = randomHex(16);
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(pin),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: encoder.encode(salt),
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );

  const hash = Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");

  return { salt, hash };
}
async function verifyPin(pin, salt, expectedHash) {
  pin = String(pin ?? "");

  if (!/^\d{4}$/.test(pin) || !salt || !expectedHash) {
    return false;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(pin),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: encoder.encode(String(salt)),
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );

  const actual = Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");

  return equal(actual, expectedHash);
}
/* -------------------- EXTRA DATABASE TABLES -------------------- */

async function ensureExtraTables(db) {
  const statements = [

    `CREATE TABLE IF NOT EXISTS wp_audit_logs (
      id TEXT PRIMARY KEY,
      actor_id TEXT,
      actor_role TEXT,
      action TEXT NOT NULL,
      details TEXT,
      created_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS wp_social_follows (
      id TEXT PRIMARY KEY,
      follower_id TEXT NOT NULL,
      following_id TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT NOT NULL,
      UNIQUE(follower_id, following_id)
    )`,

    `CREATE INDEX IF NOT EXISTS idx_social_follows_follower
      ON wp_social_follows(follower_id, status)`,

    `CREATE INDEX IF NOT EXISTS idx_social_follows_following
      ON wp_social_follows(following_id, status)`,
     
    `CREATE TABLE IF NOT EXISTS wp_pin_recovery_requests (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      phone TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      requested_at TEXT NOT NULL,
      decided_at TEXT,
      decided_by TEXT
    )`,

    `CREATE TABLE IF NOT EXISTS wp_customer_care_conversations (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      subject TEXT,
      status TEXT NOT NULL DEFAULT 'OPEN',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_customer_care_messages (
      id TEXT PRIMARY KEY,
      conversation_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      sender_role TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_customer_care_callbacks (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      phone TEXT NOT NULL,
      reason TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING',
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_public_care_conversations (
      id TEXT PRIMARY KEY,
      visitor_token_hash TEXT NOT NULL,
      visitor_name TEXT,
      visitor_phone TEXT,
      subject TEXT,
      status TEXT NOT NULL DEFAULT 'OPEN',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_public_care_messages (
      id TEXT PRIMARY KEY,
      conversation_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      sender_role TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_chat_conversations (
      id TEXT PRIMARY KEY,
      member_one_id TEXT NOT NULL,
      member_two_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE(member_one_id, member_two_id)
    )`,

    `CREATE TABLE IF NOT EXISTS wp_chat_messages (
      id TEXT PRIMARY KEY,
      conversation_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TEXT NOT NULL,
      read_at TEXT
    )`,

    `CREATE INDEX IF NOT EXISTS idx_care_messages_conversation
      ON wp_customer_care_messages(conversation_id, created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_public_care_messages_conversation
      ON wp_public_care_messages(conversation_id, created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_public_care_updated
      ON wp_public_care_conversations(updated_at)`,

    `CREATE INDEX IF NOT EXISTS idx_audit_created
      ON wp_audit_logs(created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_recovery_status
      ON wp_pin_recovery_requests(status, requested_at)`
  ];

  for (const statement of statements) {
    await db.prepare(statement).run();
  }
}

/* -------------------- AUDIT LOGGING -------------------- */

async function audit(db, actor, action, details = {}) {
  let actorId = null;
  let actorRole = "system";

  if (actor && typeof actor === "object") {
    actorId = actor.member_id || actor.id || null;
    actorRole = actor.role || "system";
  } else if (actor) {
    actorId = String(actor);
  }

  await db.prepare(`
    INSERT INTO wp_audit_logs
      (id, actor_id, actor_role, action, details, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).bind(
    crypto.randomUUID(),
    actorId,
    actorRole,
    clean(action, 100),
    JSON.stringify(details ?? {}),
    new Date().toISOString()
  ).run();
}

/* -------------------- MEMBER REGISTRATION -------------------- */
async function registerMember(db, data) {
  const fullName = clean(data.fullName || data.full_name, 120);
  const phone = normalizePhone(data.phone);
  const phoneCandidates = phoneLookupCandidates(data.phone);
  const idType = clean(data.idType || data.id_type, 40);
  const idNumber = clean(data.idNumber || data.id_number, 60);
  const pin = String(data.pin || "");

  if (fullName.length < 3) {
    fail(400, "Enter your full name.");
  }

  if (!["NATIONAL ID", "NATIONAL_ID", "PASSPORT"].includes(idType.toUpperCase())) {
    fail(400, "Select National ID or Passport.");
  }

  if (!idNumber) {
    fail(400, "Enter your identification number.");
  }

  if (!/^\d{4}$/.test(pin)) {
    fail(400, "PIN must contain four digits.");
  }

  const phonePlaceholders = phoneCandidates.map(() => "?").join(", ");

  const existingCustomer = await db.prepare(`
    SELECT id
    FROM wp_customers
    WHERE phone IN (${phonePlaceholders})
       OR id_number = ?
    LIMIT 1
  `).bind(...phoneCandidates, idNumber).first();

  const existingMember = await db.prepare(`
    SELECT id
    FROM wp_members
    WHERE phone IN (${phonePlaceholders})
       OR id_number = ?
    LIMIT 1
  `).bind(...phoneCandidates, idNumber).first();

  if (existingCustomer || existingMember) {
    fail(409, "This phone number or ID is already registered.");
  }

  const memberId = "MEM-" + randomHex(8).toUpperCase();
  const authId = "AUTH-" + randomHex(8).toUpperCase();
  const walletId = "WAL-" + randomHex(8).toUpperCase();

  const pinData = await hashPin(pin);
  const now = new Date().toISOString();
  const cleanIdType = idType.toUpperCase().replace("_", " ");

  await db.batch([  
     db.prepare(`
      INSERT INTO wp_members (
        id,
        full_name,
        phone,
        id_type,
        id_number,
        status,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)
    `).bind(
      memberId,
      fullName,
      phone,
      cleanIdType,
      idNumber,
      now
    ),

    db.prepare(`
      INSERT INTO wp_auth_users (
        id,
        member_id,
        role,
        pin_salt,
        pin_hash,
        created_at
      )
      VALUES (?, ?, 'member', ?, ?, ?)
    `).bind(
      authId,
      memberId,
      pinData.salt,
      pinData.hash,
      now
    ),

    db.prepare(`
      INSERT INTO wp_wallets (
        wallet_id,
        member_id,
        available,
        savings,
        locked,
        created_at
      )
      VALUES (?, ?, 0, 0, 0, ?)
    `).bind(
      walletId,
      memberId,
      now
    )
  ]);

  await audit(
    db,
    { member_id: memberId, role: "member" },
    "MEMBER_REGISTERED",
    { phone }
  );

  const session = await createSession(db, memberId);

  return {
    success: true,
    message: "Registration successful.",
    token: session.token,
    expiresAt: session.expiresAt,
    member: {
      id: memberId,
      displayName: "Member",
      phone
    }
  };
}

/* -------------------- MEMBER LOGIN -------------------- */  
async function memberLogin(db, data) {
  const phoneCandidates = phoneLookupCandidates(data.phone);

  const pin = String(data.pin || "");

  if (!/^\d{4}$/.test(pin)) {
    fail(400, "Enter your four-digit PIN.");
  }

  const placeholders = phoneCandidates.map(() => "?").join(", ");

  const member = await db.prepare(`
    SELECT m.id, m.full_name, m.phone, m.status,
           a.pin_salt, a.pin_hash
    FROM wp_members m
    INNER JOIN wp_auth_users a ON a.member_id = m.id
    WHERE m.phone IN (${placeholders})
    LIMIT 1
  `).bind(...phoneCandidates).first();

  if (!member || !await verifyPin(
    pin,
    member.pin_salt,
    member.pin_hash
  )) {
    fail(401, "Incorrect phone number or PIN.");
  }

  if (String(member.status || "ACTIVE").toUpperCase() !== "ACTIVE") {
    fail(403, "This member account is not active.");
  }

  const session = await createSession(db, member.id);

  await audit(
    db,
    { member_id: member.id, role: "member" },
    "MEMBER_LOGIN",
    { phone: member.phone }
  );

  return {
    success: true,
    message: "Login successful.",
    token: session.token,
    expiresAt: session.expiresAt,
    member: {
      id: member.id,
      displayName: "Member",
      phone: member.phone
    }
  };
}

/* =========================================================
   END OF PART 1
   PART 2 CONTINUES IN THE SAME WORKER FILE.
   DO NOT ADD ANOTHER WORKER EXPORT YET.
   ========================================================= */
/* =========================================================
   WAKAÛNDŪ PAY NETWORK
   PART 2 OF 4 — WALLET, PAYMENTS, CHAMA AND PIN RECOVERY
   ========================================================= */

/* -------------------- STAFF PERMISSIONS -------------------- */

function requireStaff(session) {
  if (!session || !["ceo", "md"].includes(session.role)) {
    fail(403, "Staff authorisation required.");
  }
  return session;
}
function requireCEO(session) {
  requireStaff(session);

  if (session.role !== "ceo") {
    fail(403, "Only the CEO can perform this action.");
  }

  return session;
}
function requireMember(session) {
  if (!session || session.role !== "member") {
    fail(403, "Member account required.");
  }
  return session;
}

/* -------------------- MEMBER LOOKUP -------------------- */

async function getMemberById(db, memberId) {
  return db.prepare(`
    SELECT id, full_name, phone, status
    FROM wp_members
    WHERE id = ?
    LIMIT 1
  `).bind(memberId).first();
}

/* -------------------- WALLET DETAILS -------------------- */

async function getMemberWallet(db, memberId) {
  const wallet = await db.prepare(`
    SELECT wallet_id, member_id, available, savings, locked
    FROM wp_wallets
    WHERE member_id = ?
    LIMIT 1
  `).bind(memberId).first();

  if (!wallet) fail(404, "Wallet not found.");

  return {
    walletId: wallet.wallet_id,
    memberId: wallet.member_id,
    available: Number(wallet.available || 0),
    savings: Number(wallet.savings || 0),
    locked: Number(wallet.locked || 0),
    total: Number(wallet.available || 0) +
      Number(wallet.savings || 0) +
      Number(wallet.locked || 0)
  };
}

/* -------------------- TRANSACTION HISTORY -------------------- */

async function getMemberTransactions(db, memberId) {
  const result = await db.prepare(`
    SELECT *
    FROM wp_transactions
    WHERE member_id = ?
    ORDER BY created_at DESC
    LIMIT 100
  `).bind(memberId).all();

  return result.results || [];
}

/* -------------------- PAYMENT REQUESTS -------------------- */

async function createPaymentRequest(db, session, data, requestType) {
  requireMember(session);

  const amount = validAmount(data.amount);
  const reference = clean(data.reference || data.phone || "", 120);
  const description = clean(data.description || data.reason || "", 250);

  const allowedTypes = [
    "DEPOSIT",
    "WITHDRAWAL",
    "TRANSFER",
    "PAYMENT"
  ];

  const type = String(requestType || "").toUpperCase();

  if (!allowedTypes.includes(type)) {
    fail(400, "Invalid payment request type.");
  }

  const id = "WKT-" + randomHex(10).toUpperCase();
  const now = new Date().toISOString();

  await db.prepare(`
    INSERT INTO wp_payment_requests
      (id, member_id, request_type, amount, reference,
       description, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?)
  `).bind(
    id,
    session.member_id,
    type,
    amount,
    reference,
    description,
    now
  ).run();

  await audit(
    db,
    session,
    "PAYMENT_REQUEST_CREATED",
    { requestId: id, type, amount }
  );

  return {
    success: true,
    message: "Your request has been submitted for review.",
    requestId: id,
    status: "PENDING",
    amount
  };
}

/* -------------------- STAFF PAYMENT MONITORING -------------------- */

async function getMonitoring(db, session) {
  requireStaff(session);

  const [memberCount, walletTotals, pendingRequests, recentRequests, transactions] =
    await Promise.all([
      db.prepare(`
        SELECT COUNT(*) AS total
        FROM wp_members
      `).first(),

      db.prepare(`
        SELECT
          COALESCE(SUM(available), 0) AS available,
          COALESCE(SUM(savings), 0) AS savings,
          COALESCE(SUM(locked), 0) AS locked
        FROM wp_wallets
      `).first(),

      db.prepare(`
        SELECT COUNT(*) AS total
        FROM wp_payment_requests
        WHERE status = 'PENDING'
      `).first(),

      db.prepare(`
        SELECT p.*, m.full_name, m.phone
        FROM wp_payment_requests p
        LEFT JOIN wp_members m ON m.id = p.member_id
        ORDER BY p.created_at DESC
        LIMIT 100
      `).all(),

      db.prepare(`
        SELECT *
        FROM wp_transactions
        ORDER BY created_at DESC
        LIMIT 100
      `).all()
    ]);

  return {
    success: true,
    members: Number(memberCount?.total || 0),
    wallets: {
      available: Number(walletTotals?.available || 0),
      savings: Number(walletTotals?.savings || 0),
      locked: Number(walletTotals?.locked || 0)
    },
    pendingPaymentRequests: Number(pendingRequests?.total || 0),
    paymentRequests: recentRequests.results || [],
    transactions: transactions.results || []
  };
}

/* -------------------- PAYMENT REQUEST DECISION -------------------- */

async function decidePaymentRequest(db, session, data) {
  requireStaff(session);

  const requestId = clean(data.requestId || data.id, 100);
  const decision = String(data.decision || data.status || "").toUpperCase();

  if (!requestId) fail(400, "Payment request ID is required.");

  if (!["APPROVED", "REJECTED"].includes(decision)) {
    fail(400, "Decision must be APPROVED or REJECTED.");
  }

  const request = await db.prepare(`
    SELECT *
    FROM wp_payment_requests
    WHERE id = ?
    LIMIT 1
  `).bind(requestId).first();

  if (!request) fail(404, "Payment request not found.");
  if (request.status !== "PENDING") {
    fail(409, "This request has already been reviewed.");
  }

  /*
   * Approval records the decision only.
   * It does not move money or create a completed transfer.
   * Actual payment integration must be configured separately.
   */

  const now = new Date().toISOString();

  await db.prepare(`
    UPDATE wp_payment_requests
    SET status = ?
    WHERE id = ? AND status = 'PENDING'
  `).bind(decision, requestId).run();

  await audit(
    db,
    session,
    "PAYMENT_REQUEST_" + decision,
    { requestId, memberId: request.member_id }
  );

  return {
    success: true,
    message: "Payment request " + decision.toLowerCase() + ".",
    requestId,
    status: decision,
    reviewedAt: now
  };
}

/* -------------------- CHAMA MEMBERSHIP LOOKUP -------------------- */

async function getChamaMembership(db, chamaId, memberId) {
  return db.prepare(`
    SELECT *
    FROM wp_chama_members
    WHERE chama_id = ?
      AND member_id = ?
    LIMIT 1
  `).bind(chamaId, memberId).first();
}

/* -------------------- CHAMA CHAIRPERSON SECURITY -------------------- */

async function requireChamaChair(db, chamaId, session) {
  if (session.role === "ceo") return true;

  requireMember(session);

  const group = await db.prepare(`
    SELECT id, created_by
    FROM wp_chamas
    WHERE id = ?
    LIMIT 1
  `).bind(chamaId).first();

  if (!group) fail(404, "Chama group not found.");

  const membership = await getChamaMembership(
    db,
    chamaId,
    session.member_id
  );

  if (!membership ||
      String(membership.status || "").toUpperCase() !== "ACTIVE") {
    fail(403, "You are not an active member of this Chama.");
  }

  const role = String(membership.role || "").toUpperCase();

  if (!["CHAIRPERSON", "CHAIR", "CHAIRMAN", "CHAIRWOMAN"].includes(role)) {
    fail(403, "Only this Chama's chairperson or the CEO can approve membership.");
  }

  return true;
}

/* -------------------- CREATE CHAMA GROUP -------------------- */

async function createChamaGroup(db, session, data) {
  requireMember(session);

  const member = await getMemberById(db, session.member_id);

  if (!member ||
      String(member.status || "ACTIVE").toUpperCase() !== "ACTIVE") {
    fail(403, "An active registered member account is required.");
  }

  const name = clean(data.name || data.chamaName, 120);
  const description = clean(data.description, 500);

  if (name.length < 3) {
    fail(400, "Enter a Chama name of at least three characters.");
  }

  const id = "CHA-" + randomHex(8).toUpperCase();
  const now = new Date().toISOString();

  await db.batch([
    db.prepare(`
      INSERT INTO wp_chamas
        (id, name, description, created_by, status, created_at)
      VALUES (?, ?, ?, ?, 'ACTIVE', ?)
    `).bind(id, name, description, session.member_id, now),

    db.prepare(`
      INSERT INTO wp_chama_members
        (id, chama_id, member_id, role, status, joined_at)
      VALUES (?, ?, ?, 'CHAIRPERSON', 'ACTIVE', ?)
    `).bind(
      "CHM-" + randomHex(8).toUpperCase(),
      id,
      session.member_id,
      now
    )
  ]);

  await audit(
    db,
    session,
    "CHAMA_CREATED",
    { chamaId: id, name }
  );

  return {
    success: true,
    message: "Chama group created successfully.",
    chamaId: id,
    name,
    role: "CHAIRPERSON"
  };
}

/* -------------------- LIST CHAMA GROUPS -------------------- */

async function listChamaGroups(db, session) {
  if (["ceo", "md"].includes(session.role)) {
    const result = await db.prepare(`
      SELECT c.*,
        (SELECT COUNT(*)
         FROM wp_chama_members cm
         WHERE cm.chama_id = c.id
           AND cm.status = 'ACTIVE') AS member_count
      FROM wp_chamas c
      ORDER BY c.created_at DESC
    `).all();

    return result.results || [];
  }

  requireMember(session);

  const result = await db.prepare(`
    SELECT DISTINCT c.*,
      (SELECT COUNT(*)
       FROM wp_chama_members cm2
       WHERE cm2.chama_id = c.id
         AND cm2.status = 'ACTIVE') AS member_count
    FROM wp_chamas c
    LEFT JOIN wp_chama_members cm
      ON cm.chama_id = c.id
    WHERE c.created_by = ?
       OR (cm.member_id = ? AND cm.status IN ('ACTIVE', 'PENDING'))
    ORDER BY c.created_at DESC
  `).bind(session.member_id, session.member_id).all();

  return result.results || [];
}

/* -------------------- REQUEST TO JOIN CHAMA -------------------- */

async function requestChamaMembership(db, session, data) {
  requireMember(session);

  const chamaId = clean(data.chamaId || data.chama_id, 100);
  if (!chamaId) fail(400, "Chama group ID is required.");

  const group = await db.prepare(`
    SELECT id, status
    FROM wp_chamas
    WHERE id = ?
    LIMIT 1
  `).bind(chamaId).first();

  if (!group) fail(404, "Chama group not found.");

  if (String(group.status || "ACTIVE").toUpperCase() !== "ACTIVE") {
    fail(403, "This Chama is not accepting membership requests.");
  }

  const existing = await getChamaMembership(
    db,
    chamaId,
    session.member_id
  );

  if (existing &&
      String(existing.status).toUpperCase() === "ACTIVE") {
    fail(409, "You are already an active member of this Chama.");
  }

  const now = new Date().toISOString();

  if (existing) {
    await db.prepare(`
      UPDATE wp_chama_members
      SET status = 'PENDING'
      WHERE chama_id = ? AND member_id = ?
    `).bind(chamaId, session.member_id).run();
  } else {
    await db.prepare(`
      INSERT INTO wp_chama_members
        (id, chama_id, member_id, role, status, joined_at)
      VALUES (?, ?, ?, 'MEMBER', 'PENDING', ?)
    `).bind(
      "CHM-" + randomHex(8).toUpperCase(),
      chamaId,
      session.member_id,
      now
    ).run();
  }

  await audit(
    db,
    session,
    "CHAMA_MEMBERSHIP_REQUESTED",
    { chamaId }
  );

  return {
    success: true,
    message: "Your membership request has been sent.",
    status: "PENDING"
  };
}

/* -------------------- LIST CHAMA MEMBERS -------------------- */

async function listChamaMembers(db, session, chamaId) {
  if (!chamaId) fail(400, "Chama group ID is required.");
     const group = await db.prepare(`
    SELECT id, created_by
    FROM wp_chamas
    WHERE id = ?
    LIMIT 1
  `).bind(chamaId).first();

  if (!group) fail(404, "Chama group not found.");

  if (session.role === "member") {
    const membership = await getChamaMembership(
      db,
      chamaId,
      session.member_id
    );

    if (!membership && group.created_by !== session.member_id) {
      fail(403, "You cannot view this Chama's members.");
    }

    if (membership &&
        String(membership.status).toUpperCase() !== "ACTIVE") {
      fail(403, "Your Chama membership is not active.");
    }
  } else {
    requireStaff(session);
  }

  const result = await db.prepare(`
    SELECT
      cm.id AS membership_id,
      cm.member_id,
      cm.role,
      cm.status,
      cm.joined_at,
      m.full_name,
      m.phone
    FROM wp_chama_members cm
    INNER JOIN wp_members m ON m.id = cm.member_id
    WHERE cm.chama_id = ?
    ORDER BY cm.joined_at ASC
  `).bind(chamaId).all();

  return result.results || [];
}

/* -------------------- APPROVE OR REJECT CHAMA MEMBER -------------------- */

async function decideChamaMembership(db, session, data) {
  const chamaId = clean(data.chamaId || data.chama_id, 100);
  const memberId = clean(data.memberId || data.member_id, 100);
  const decision = String(data.decision || data.status || "").toUpperCase();

  if (!chamaId || !memberId) {
    fail(400, "Chama ID and member ID are required.");
  }

  if (!["APPROVED", "REJECTED"].includes(decision)) {
    fail(400, "Decision must be APPROVED or REJECTED.");
  }

  await requireChamaChair(db, chamaId, session);

  if (memberId === session.member_id) {
    fail(403, "You cannot approve or reject your own membership request.");
  }

  const request = await getChamaMembership(db, chamaId, memberId);

  if (!request) fail(404, "Membership request not found.");

  if (String(request.status).toUpperCase() !== "PENDING") {
    fail(409, "This membership request has already been reviewed.");
  }

  const newStatus = decision === "APPROVED" ? "ACTIVE" : "REJECTED";

  await db.prepare(`
    UPDATE wp_chama_members
    SET status = ?
    WHERE chama_id = ?
      AND member_id = ?
      AND status = 'PENDING'
  `).bind(newStatus, chamaId, memberId).run();

  await audit(
    db,
    session,
    "CHAMA_MEMBERSHIP_" + decision,
    { chamaId, memberId }
  );

  return {
    success: true,
    message: "Membership request " + decision.toLowerCase() + ".",
    status: newStatus
  };
}

/* -------------------- CHAMA CONTRIBUTION -------------------- */

async function createChamaContribution(db, session, data) {
  requireMember(session);

  const chamaId = clean(data.chamaId || data.chama_id, 100);
  const selectedMemberId = clean(
    data.selectedMemberId || data.selected_member_id || session.member_id,
    100
  );
  const amount = validAmount(data.amount);
  const description = clean(data.description || data.note || "", 250);

  if (!chamaId) fail(400, "Chama group ID is required.");

  const ownMembership = await getChamaMembership(
    db,
    chamaId,
    session.member_id
  );

  if (!ownMembership ||
      String(ownMembership.status).toUpperCase() !== "ACTIVE") {
    fail(403, "You must be an active Chama member to contribute.");
  }

  const selectedMembership = await getChamaMembership(
    db,
    chamaId,
    selectedMemberId
  );

  if (!selectedMembership ||
      String(selectedMembership.status).toUpperCase() !== "ACTIVE") {
    fail(400, "The selected recipient is not an active Chama member.");
  }

  const id = "CHC-" + randomHex(10).toUpperCase();
  const now = new Date().toISOString();

  await db.prepare(`
    INSERT INTO wp_chama_contributions
      (id, chama_id, member_id, contributor_member_id,
       selected_member_id, amount, status, description, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
  `).bind(
    id,
    chamaId,
    session.member_id,
    session.member_id,
    selectedMemberId,
    amount,
    description,
    now
  ).run();

  await audit(
    db,
    session,
    "CHAMA_CONTRIBUTION_RECORDED",
    { contributionId: id, chamaId, amount, selectedMemberId }
  );

  return {
    success: true,
    message: "Contribution recorded for verification.",
    contributionId: id,
    status: "PENDING"
  };
}

/* -------------------- LIST CHAMA CONTRIBUTIONS -------------------- */

async function listChamaContributions(db, session, chamaId = "") {
  let sql = `
    SELECT cc.*,
      contributor.full_name AS contributor_name,
      selected.full_name AS selected_member_name,
      c.name AS chama_name
    FROM wp_chama_contributions cc
    LEFT JOIN wp_members contributor
      ON contributor.id = COALESCE(cc.contributor_member_id, cc.member_id)
    LEFT JOIN wp_members selected
      ON selected.id = cc.selected_member_id
    LEFT JOIN wp_chamas c ON c.id = cc.chama_id
  `;

  const bindings = [];

  if (chamaId) {
    sql += " WHERE cc.chama_id = ?";
    bindings.push(chamaId);
  }

  if (session.role === "member") {
    sql += chamaId ? " AND " : " WHERE ";
    sql += `(
      cc.member_id = ?
      OR cc.contributor_member_id = ?
      OR cc.selected_member_id = ?
    )`;
    bindings.push(
      session.member_id,
      session.member_id,
      session.member_id
    );
  } else {
    requireStaff(session);
  }

  sql += " ORDER BY cc.created_at DESC LIMIT 200";

  const result = await db.prepare(sql).bind(...bindings).all();
  return result.results || [];
}

/* -------------------- CHANGE MEMBER PIN -------------------- */

async function changeMemberPin(db, session, data) {
  requireMember(session);

  const currentPin = String(data.currentPin || data.current_pin || "");
  const newPin = String(data.newPin || data.new_pin || "");

  if (!/^\d{4}$/.test(currentPin)) {
    fail(400, "Enter your current four-digit PIN.");
  }

  if (!/^\d{4}$/.test(newPin)) {
    fail(400, "New PIN must contain four digits.");
  }

  if (currentPin === newPin) {
    fail(400, "Your new PIN must be different from your current PIN.");
  }

  const auth = await db.prepare(`
    SELECT id, pin_salt, pin_hash
    FROM wp_auth_users
    WHERE member_id = ?
    LIMIT 1
  `).bind(session.member_id).first();

  if (!auth || !await verifyPin(
    currentPin,
    auth.pin_salt,
    auth.pin_hash
  )) {
    fail(401, "Your current PIN is incorrect.");
  }

  const pinData = await hashPin(newPin);

  await db.prepare(`
    UPDATE wp_auth_users
    SET pin_salt = ?, pin_hash = ?
    WHERE member_id = ?
  `).bind(
    pinData.salt,
    pinData.hash,
    session.member_id
  ).run();

  await audit(
    db,
    session,
    "MEMBER_PIN_CHANGED",
    {}
  );

  return {
    success: true,
    message: "Your PIN has been changed successfully."
  };
}

/* -------------------- PUBLIC PIN RECOVERY REQUEST -------------------- */

async function createPinRecoveryRequest(db, data) {
  const phone = normalizePhone(data.phone);

  const member = await db.prepare(`
    SELECT id
    FROM wp_members
    WHERE phone = ?
    LIMIT 1
  `).bind(phone).first();

  /*
   * Do not reveal whether a phone number is registered.
   */

  if (!member) {
    return {
      success: true,
      message: "If the account is registered, Customer Care will review the request."
    };
  }

  const existing = await db.prepare(`
    SELECT id
    FROM wp_pin_recovery_requests
    WHERE member_id = ?
      AND status = 'PENDING'
    LIMIT 1
  `).bind(member.id).first();

  if (existing) {
    return {
      success: true,
      message: "Your recovery request is already awaiting review."
    };
  }

  const id = "PIN-" + randomHex(8).toUpperCase();

  await db.prepare(`
    INSERT INTO wp_pin_recovery_requests
      (id, member_id, phone, status, requested_at)
    VALUES (?, ?, ?, 'PENDING', ?)
  `).bind(
    id,
    member.id,
    phone,
    new Date().toISOString()
  ).run();

  await audit(
    db,
    { member_id: member.id, role: "member" },
    "PIN_RECOVERY_REQUESTED",
    {}
  );

  return {
    success: true,
    message: "Your recovery request has been submitted for review."
  };
}

/* -------------------- STAFF PIN RECOVERY INBOX -------------------- */

async function listPinRecoveryRequests(db, session) {
  requireStaff(session);

  const result = await db.prepare(`
    SELECT
      r.id,
      r.member_id,
      r.phone,
      r.status,
      r.requested_at,
      r.decided_at,
      r.decided_by,
      m.full_name
    FROM wp_pin_recovery_requests r
    LEFT JOIN wp_members m ON m.id = r.member_id
    ORDER BY r.requested_at DESC
    LIMIT 100
  `).all();

  return result.results || [];
}

/* -------------------- STAFF DECISION ON PIN RECOVERY -------------------- */

async function decidePinRecovery(db, session, data) {
  requireCEO(session);

  const requestId = clean(data.requestId || data.id, 100);
  const decision = String(data.decision || data.status || "").toUpperCase();

  if (!requestId) fail(400, "Recovery request ID is required.");

  if (!["APPROVED", "REJECTED"].includes(decision)) {
    fail(400, "Decision must be APPROVED or REJECTED.");
  }

  const request = await db.prepare(`
    SELECT *
    FROM wp_pin_recovery_requests
    WHERE id = ?
    LIMIT 1
  `).bind(requestId).first();

  if (!request) fail(404, "Recovery request not found.");

  if (request.status !== "PENDING") {
    fail(409, "This recovery request has already been reviewed.");
  }

  await db.prepare(`
    UPDATE wp_pin_recovery_requests
    SET status = ?, decided_at = ?, decided_by = ?
    WHERE id = ? AND status = 'PENDING'
  `).bind(
    decision,
    new Date().toISOString(),
    session.member_id,
    requestId
  ).run();

  await audit(
    db,
    session,
    "PIN_RECOVERY_" + decision,
    { requestId, memberId: request.member_id }
  );

  return {
    success: true,
    message: "Recovery request " + decision.toLowerCase() + ".",
    status: decision
  };
}

/* -------------------- PIN RESET SAFETY -------------------- */

async function completePinRecovery() {
  fail(
    503,
    "PIN reset is not enabled until secure phone verification is configured."
  );
}

/* =========================================================
   END OF PART 2
   ========================================================= */
/* =========================================================
   WAKAÛNDŪ PAY NETWORK
   PART 3 OF 4 — CUSTOMER CARE, PUBLIC CHAT,
   MEMBER OVERSIGHT AND PRIVATE MEMBER CHAT
   ========================================================= */

/* -------------------- MEMBER CONVERSATION OWNERSHIP -------------------- */

async function getConversationForMember(db, conversationId, memberId) {
  const conversation = await db.prepare(`
    SELECT *
    FROM wp_customer_care_conversations
    WHERE id = ?
    LIMIT 1
  `).bind(conversationId).first();

  if (!conversation) {
    fail(404, "Customer Care conversation not found.");
  }

  if (conversation.member_id !== memberId) {
    fail(403, "You cannot access another member's conversation.");
  }

  return conversation;
}

/* -------------------- PUBLIC VISITOR TOKEN -------------------- */

function getVisitorToken(request) {
  const token = clean(
    request.headers.get("X-Visitor-Token") || "",
    200
  );

  if (!/^[a-f0-9]{64}$/i.test(token)) {
    fail(401, "Visitor chat session is invalid. Start a new conversation.");
  }

  return token;
}

async function getPublicConversation(db, conversationId, token) {
  const tokenHash = await sha256(token);

  const conversation = await db.prepare(`
    SELECT *
    FROM wp_public_care_conversations
    WHERE id = ?
      AND visitor_token_hash = ?
    LIMIT 1
  `).bind(conversationId, tokenHash).first();

  if (!conversation) {
    fail(403, "You are not authorised to access this visitor conversation.");
  }

  return conversation;
}

/* -------------------- CREATE PUBLIC VISITOR CONVERSATION -------------------- */

async function createPublicCareConversation(db, data) {
  const visitorName = clean(data.name || data.fullName, 100);
  const visitorPhone = data.phone
    ? normalizePhone(data.phone)
    : "";

  const subject = clean(data.subject || "Pre-membership enquiry", 150);
  const message = clean(data.message, 4000);

  if (visitorName.length < 2) {
    fail(400, "Enter your name.");
  }

  if (message.length < 2) {
    fail(400, "Enter your message.");
  }

  /*
   * A random visitor token is returned once.
   * Only its SHA-256 hash is stored in D1.
   */

  const visitorToken = randomHex(32);
  const tokenHash = await sha256(visitorToken);

  const conversationId = "PUB-" + randomHex(10).toUpperCase();
  const messageId = "PUBM-" + randomHex(10).toUpperCase();
  const now = new Date().toISOString();

  await db.batch([
    db.prepare(`
      INSERT INTO wp_public_care_conversations
        (id, visitor_token_hash, visitor_name, visitor_phone,
         subject, status, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?)
    `).bind(
      conversationId,
      tokenHash,
      visitorName,
      visitorPhone,
      subject,
      now,
      now
    ),

    db.prepare(`
      INSERT INTO wp_public_care_messages
        (id, conversation_id, sender_id, sender_role, message, created_at)
      VALUES (?, ?, ?, 'visitor', ?, ?)
    `).bind(
      messageId,
      conversationId,
      "VISITOR",
      message,
      now
    )
  ]);

  return {
    success: true,
    message: "Your message has been sent to Customer Care.",
    conversationId,
    visitorToken,
    status: "OPEN"
  };
}

/* -------------------- PUBLIC VISITOR MESSAGE HISTORY -------------------- */

async function listPublicCareMessages(db, conversationId, token) {
  await getPublicConversation(db, conversationId, token);

  const result = await db.prepare(`
    SELECT id, conversation_id, sender_id, sender_role, message, created_at
    FROM wp_public_care_messages
    WHERE conversation_id = ?
    ORDER BY created_at ASC
    LIMIT 300
  `).bind(conversationId).all();

  return result.results || [];
}

/* -------------------- PUBLIC VISITOR SEND MESSAGE -------------------- */

async function sendPublicCareMessage(db, conversationId, token, data) {
  const conversation = await getPublicConversation(
    db,
    conversationId,
    token
  );

  if (String(conversation.status).toUpperCase() !== "OPEN") {
    fail(403, "This conversation is closed.");
  }

  const message = clean(data.message, 4000);

  if (message.length < 1) {
    fail(400, "Enter a message.");
  }

  const id = "PUBM-" + randomHex(10).toUpperCase();
  const now = new Date().toISOString();

  await db.batch([
    db.prepare(`
      INSERT INTO wp_public_care_messages
        (id, conversation_id, sender_id, sender_role, message, created_at)
      VALUES (?, ?, 'VISITOR', 'visitor', ?, ?)
    `).bind(id, conversationId, message, now),

    db.prepare(`
      UPDATE wp_public_care_conversations
      SET updated_at = ?
      WHERE id = ?
    `).bind(now, conversationId)
  ]);

  return {
    success: true,
    message: "Message sent.",
    messageId: id
  };
}

/* -------------------- CUSTOMER CARE CONVERSATION LIST -------------------- */

async function listCustomerCareConversations(db, session, staffView = false) {
  if (staffView) {
    requireStaff(session);

    const [members, visitors] = await Promise.all([
      db.prepare(`
        SELECT
          c.id,
          c.member_id,
          c.subject,
          c.status,
          c.created_at,
          c.updated_at,
          m.full_name,
          m.phone,
          'member' AS conversation_type
        FROM wp_customer_care_conversations c
        LEFT JOIN wp_members m ON m.id = c.member_id
        ORDER BY c.updated_at DESC
        LIMIT 100
      `).all(),

      db.prepare(`
        SELECT
          c.id,
          NULL AS member_id,
          c.subject,
          c.status,
          c.created_at,
          c.updated_at,
          c.visitor_name AS full_name,
          c.visitor_phone AS phone,
          'visitor' AS conversation_type
        FROM wp_public_care_conversations c
        ORDER BY c.updated_at DESC
        LIMIT 100
      `).all()
    ]);

    return [
      ...(members.results || []),
      ...(visitors.results || [])
    ].sort((a, b) =>
      String(b.updated_at || "").localeCompare(String(a.updated_at || ""))
    ).slice(0, 200);
  }

  requireMember(session);

  const result = await db.prepare(`
    SELECT *
    FROM wp_customer_care_conversations
    WHERE member_id = ?
    ORDER BY updated_at DESC
    LIMIT 100
  `).bind(session.member_id).all();

  return result.results || [];
}

/* -------------------- CREATE MEMBER CUSTOMER CARE THREAD -------------------- */

async function createCustomerCareConversation(db, session, data) {
  requireMember(session);

  const subject = clean(data.subject || "Customer Care enquiry", 150);
  const message = clean(data.message, 4000);

  if (message.length < 1) {
    fail(400, "Enter your message.");
  }

  const id = "CC-" + randomHex(10).toUpperCase();
  const messageId = "CCM-" + randomHex(10).toUpperCase();
  const now = new Date().toISOString();

  await db.batch([
    db.prepare(`
      INSERT INTO wp_customer_care_conversations
        (id, member_id, subject, status, created_at, updated_at)
      VALUES (?, ?, ?, 'OPEN', ?, ?)
    `).bind(id, session.member_id, subject, now, now),

    db.prepare(`
      INSERT INTO wp_customer_care_messages
        (id, conversation_id, sender_id, sender_role, message, created_at)
      VALUES (?, ?, ?, 'member', ?, ?)
    `).bind(
      messageId,
      id,
      session.member_id,
      message,
      now
    )
  ]);

  await audit(
    db,
    session,
    "CUSTOMER_CARE_CONVERSATION_CREATED",
    { conversationId: id }
  );

  return {
    success: true,
    conversationId: id,
    message: "Your Customer Care message has been sent."
  };
}

/* -------------------- CUSTOMER CARE MESSAGE HISTORY -------------------- */

async function listConversationMessages(db, session, conversationId) {
  if (String(conversationId).startsWith("PUB-")) {
    requireStaff(session);

    const exists = await db.prepare(`
      SELECT id
      FROM wp_public_care_conversations
      WHERE id = ?
      LIMIT 1
    `).bind(conversationId).first();

    if (!exists) fail(404, "Visitor conversation not found.");

    const result = await db.prepare(`
      SELECT id, conversation_id, sender_id, sender_role, message, created_at
      FROM wp_public_care_messages
      WHERE conversation_id = ?
      ORDER BY created_at ASC
      LIMIT 300
    `).bind(conversationId).all();

    return result.results || [];
  }

  if (session.role === "member") {
    await getConversationForMember(
      db,
      conversationId,
      session.member_id
    );
  } else {
    requireStaff(session);

    const exists = await db.prepare(`
      SELECT id
      FROM wp_customer_care_conversations
      WHERE id = ?
      LIMIT 1
    `).bind(conversationId).first();

    if (!exists) fail(404, "Customer Care conversation not found.");
  }

  const result = await db.prepare(`
    SELECT id, conversation_id, sender_id, sender_role, message, created_at
    FROM wp_customer_care_messages
    WHERE conversation_id = ?
    ORDER BY created_at ASC
    LIMIT 300
  `).bind(conversationId).all();

  return result.results || [];
}

/* -------------------- SEND CUSTOMER CARE MESSAGE -------------------- */

async function sendCustomerCareMessage(db, session, conversationId, data) {
  const message = clean(data.message, 4000);

  if (message.length < 1) {
    fail(400, "Enter your message.");
  }

  const now = new Date().toISOString();

  if (String(conversationId).startsWith("PUB-")) {
    requireStaff(session);

    const conversation = await db.prepare(`
      SELECT id, status
      FROM wp_public_care_conversations
      WHERE id = ?
      LIMIT 1
    `).bind(conversationId).first();

    if (!conversation) fail(404, "Visitor conversation not found.");

    if (String(conversation.status).toUpperCase() !== "OPEN") {
      fail(403, "This conversation is closed.");
    }

    const id = "PUBM-" + randomHex(10).toUpperCase();

    await db.batch([
      db.prepare(`
        INSERT INTO wp_public_care_messages
          (id, conversation_id, sender_id, sender_role, message, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).bind(
        id,
        conversationId,
        session.member_id,
        session.role,
        message,
        now
      ),

      db.prepare(`
        UPDATE wp_public_care_conversations
        SET updated_at = ?
        WHERE id = ?
      `).bind(now, conversationId)
    ]);

    await audit(
      db,
      session,
      "PUBLIC_CUSTOMER_CARE_REPLY",
      { conversationId }
    );

    return {
      success: true,
      message: "Reply sent.",
      messageId: id
    };
  }

  let conversation;

  if (session.role === "member") {
    conversation = await getConversationForMember(
      db,
      conversationId,
      session.member_id
    );
  } else {
    requireStaff(session);

    conversation = await db.prepare(`
      SELECT *
      FROM wp_customer_care_conversations
      WHERE id = ?
      LIMIT 1
    `).bind(conversationId).first();

    if (!conversation) fail(404, "Customer Care conversation not found.");
  }

  if (String(conversation.status).toUpperCase() !== "OPEN") {
    fail(403, "This conversation is closed.");
  }

  const id = "CCM-" + randomHex(10).toUpperCase();

  await db.batch([
    db.prepare(`
      INSERT INTO wp_customer_care_messages
        (id, conversation_id, sender_id, sender_role, message, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(
      id,
      conversationId,
      session.member_id,
      session.role,
      message,
      now
    ),

    db.prepare(`
      UPDATE wp_customer_care_conversations
      SET updated_at = ?
      WHERE id = ?
    `).bind(now, conversationId)
  ]);

  await audit(
    db,
    session,
    "CUSTOMER_CARE_MESSAGE_SENT",
    { conversationId }
  );

  return {
    success: true,
    message: "Message sent.",
    messageId: id
  };
}

/* -------------------- CLOSE CUSTOMER CARE CONVERSATION -------------------- */

async function closeCustomerCareConversation(db, session, conversationId) {
  requireStaff(session);

  const isPublic = String(conversationId).startsWith("PUB-");
  const table = isPublic
    ? "wp_public_care_conversations"
    : "wp_customer_care_conversations";

  const result = await db.prepare(`
    UPDATE ${table}
    SET status = 'CLOSED',
        updated_at = ?
    WHERE id = ?
      AND status = 'OPEN'
  `).bind(
    new Date().toISOString(),
    conversationId
  ).run();

  if (!result.meta || result.meta.changes === 0) {
    fail(404, "Open conversation not found.");
  }

  await audit(
    db,
    session,
    "CUSTOMER_CARE_CONVERSATION_CLOSED",
    { conversationId }
  );

  return {
    success: true,
    message: "Conversation closed."
  };
}

/* -------------------- MEMBER CALLBACK REQUEST -------------------- */

async function createCallbackRequest(db, session, data) {
  requireMember(session);

  const phone = data.phone
    ? normalizePhone(data.phone)
    : session.phone;

  const reason = clean(data.reason || data.message || "", 500);

  if (!reason) {
    fail(400, "Tell Customer Care why you need a callback.");
  }

  const id = "CALL-" + randomHex(8).toUpperCase();

  await db.prepare(`
    INSERT INTO wp_customer_care_callbacks
      (id, member_id, phone, reason, status, created_at)
    VALUES (?, ?, ?, ?, 'PENDING', ?)
  `).bind(
    id,
    session.member_id,
    phone,
    reason,
    new Date().toISOString()
  ).run();

  await audit(
    db,
    session,
    "CUSTOMER_CARE_CALLBACK_REQUESTED",
    { callbackId: id }
  );

  return {
    success: true,
    message: "Your callback request has been submitted."
  };
}

/* -------------------- STAFF CALLBACK INBOX -------------------- */

async function listCustomerCareCallbacks(db, session) {
  requireStaff(session);

  const result = await db.prepare(`
    SELECT
      c.*,
      m.full_name,
      m.phone AS member_phone
    FROM wp_customer_care_callbacks c
    LEFT JOIN wp_members m ON m.id = c.member_id
    ORDER BY c.created_at DESC
    LIMIT 200
  `).all();

  return result.results || [];
}

/* -------------------- STAFF MEMBER OVERSIGHT -------------------- */

async function getAllMembers(db, session) {
  requireStaff(session);

  const result = await db.prepare(`
    SELECT
      m.id,
      m.full_name,
      m.phone,
      m.status,
      m.created_at,
      COALESCE(w.available, 0) AS available,
      COALESCE(w.savings, 0) AS savings,
      COALESCE(w.locked, 0) AS locked
    FROM wp_members m
    LEFT JOIN wp_wallets w ON w.member_id = m.id
    WHERE UPPER(COALESCE(m.status, 'ACTIVE')) <> 'DELETED'
    ORDER BY m.created_at DESC
    LIMIT 1000
  `).all();

  return result.results || [];
}
/* -------------------- MEMBER ACCOUNT STATUS MANAGEMENT -------------------- */

async function updateMemberAccountStatus(db, session, data) {
  requireStaff(session);

  const memberId = clean(data.memberId || data.member_id, 100);
  const status = String(data.status || "").toUpperCase();

  if (!memberId) {
    fail(400, "Member ID is required.");
  }

  if (!["ACTIVE", "SUSPENDED"].includes(status)) {
    fail(400, "Status must be ACTIVE or SUSPENDED.");
  }

  const member = await db.prepare(`
    SELECT id, status
    FROM wp_members
    WHERE id = ?
    LIMIT 1
  `).bind(memberId).first();

  if (!member) {
    fail(404, "Member account not found.");
  }

  if (String(member.status).toUpperCase() === "DELETED") {
    fail(409, "A deleted account cannot be reactivated.");
  }

  await db.prepare(`
    UPDATE wp_members
    SET status = ?
    WHERE id = ?
  `).bind(status, memberId).run();

  if (status !== "ACTIVE") {
    await db.prepare(`
      DELETE FROM wp_sessions
      WHERE member_id = ?
    `).bind(memberId).run();
  }

  await audit(
    db,
    session,
    "MEMBER_ACCOUNT_" + status,
    { memberId }
  );

  return {
    success: true,
    message: "Member account " + status.toLowerCase() + ".",
    memberId,
    status
  };
}

/* -------------------- CEO-ONLY SOFT ACCOUNT DELETION -------------------- */

async function softDeleteMemberAccount(db, session, data) {
  requireCEO(session);

  const memberId = clean(
    data.memberId || data.member_id,
    100
  );

  const confirmMemberId = clean(
    data.confirmMemberId || data.confirm_member_id,
    100
  );

  const reason = clean(
    data.reason || data.deletionReason,
    500
  );

  if (!memberId) {
    fail(400, "Member ID is required.");
  }

  if (!reason || reason.length < 5) {
    fail(400, "Enter a deletion reason of at least 5 characters.");
  }

  if (confirmMemberId !== memberId) {
    fail(400, "The typed confirmation must exactly match the member ID.");
  }

  const member = await db.prepare(`
    SELECT id, full_name, phone, status
    FROM wp_members
    WHERE id = ?
    LIMIT 1
  `).bind(memberId).first();

  if (!member) {
    fail(404, "Member account not found.");
  }

  if (String(member.status || "").toUpperCase() === "DELETED") {
    fail(409, "This account is already deleted.");
  }

  const deletedAt = new Date().toISOString();

  await db.batch([
    db.prepare(`
      UPDATE wp_members
      SET status = 'DELETED'
      WHERE id = ?
    `).bind(memberId),

    db.prepare(`
      DELETE FROM wp_sessions
      WHERE member_id = ?
    `).bind(memberId)
  ]);

  await audit(
    db,
    session,
    "MEMBER_ACCOUNT_SOFT_DELETED",
    {
      memberId,
      memberName: clean(member.full_name, 120),
      previousStatus: clean(member.status, 30),
      reason,
      deletedAt,
      deletionType: "SOFT_DELETE"
    }
  );

  return {
    success: true,
    message: "Account deleted from active service. Financial and audit records were preserved.",
    memberId,
    status: "DELETED",
    deletedAt
  };
}

/* -------------------- STAFF WORKFLOW OVERSIGHT -------------------- */

async function getWorkflowOversight(db, session) {
  requireStaff(session);

  const [auditLogs, paymentRequests, recoveryRequests, callbacks] =
    await Promise.all([
      db.prepare(`
        SELECT *
        FROM wp_audit_logs
        ORDER BY created_at DESC
        LIMIT 200
      `).all(),

      db.prepare(`
        SELECT *
        FROM wp_payment_requests
        ORDER BY created_at DESC
        LIMIT 100
      `).all(),

      db.prepare(`
        SELECT *
        FROM wp_pin_recovery_requests
        ORDER BY requested_at DESC
        LIMIT 100
      `).all(),

      db.prepare(`
        SELECT *
        FROM wp_customer_care_callbacks
        ORDER BY created_at DESC
        LIMIT 100
      `).all()
    ]);

  return {
    auditLogs: (auditLogs.results || []).map(row => {
      let details = {};
      try {
        details = JSON.parse(row.details || "{}");
      } catch {
        details = {};
      }
      return { ...row, details };
    }),
    paymentRequests: paymentRequests.results || [],
    pinRecoveryRequests: recoveryRequests.results || [],
    callbacks: callbacks.results || []
  };
}

/* =========================================================
   PRIVATE MEMBER-TO-MEMBER CHAT
   ========================================================= */

/* -------------------- ACTIVE MEMBER CHECK -------------------- */

async function requireActiveChatMember(db, memberId) {
  const member = await getMemberById(db, memberId);

  if (!member ||
      String(member.status || "ACTIVE").toUpperCase() !== "ACTIVE") {
    fail(403, "An active member account is required.");
  }

  return member;
}

/* -------------------- CREATE OR FIND PRIVATE CHAT -------------------- */

async function createOrFindPrivateChat(db, session, data) {
  requireMember(session);

  let otherMemberId = clean(
    data.memberId || data.member_id,
    100
  );

  const requestedPhone = data.phone
    ? normalizePhone(data.phone)
    : "";

  if (!otherMemberId && requestedPhone) {
    const found = await db.prepare(`
      SELECT id
      FROM wp_members
      WHERE phone = ?
      LIMIT 1
    `).bind(requestedPhone).first();

    if (!found) {
      fail(
        404,
        "No registered member was found with that phone number."
      );
    }

    otherMemberId = found.id;
  }

  if (
    !otherMemberId ||
    otherMemberId === session.member_id
  ) {
    fail(
      400,
      "Enter another active member's registered phone number."
    );
  }

  await requireActiveChatMember(db, session.member_id);

  const otherMember = await requireActiveChatMember(
    db,
    otherMemberId
  );

  const pair = [
    session.member_id,
    otherMemberId
  ].sort();

  const firstId = pair[0];
  const secondId = pair[1];

  let conversation = await db.prepare(`
    SELECT *
    FROM wp_chat_conversations
    WHERE member_one_id = ?
      AND member_two_id = ?
    LIMIT 1
  `).bind(firstId, secondId).first();

  if (!conversation) {
    const id = "CHAT-" + randomHex(10).toUpperCase();
    const now = new Date().toISOString();

    await db.prepare(`
      INSERT OR IGNORE INTO wp_chat_conversations
        (id, member_one_id, member_two_id, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?)
    `).bind(
      id,
      firstId,
      secondId,
      now,
      now
    ).run();

    conversation = await db.prepare(`
      SELECT *
      FROM wp_chat_conversations
      WHERE member_one_id = ?
        AND member_two_id = ?
      LIMIT 1
    `).bind(firstId, secondId).first();
  }

  return {
    success: true,
    conversationId: conversation.id,
    member: {
      id: otherMember.id,
      displayName: "Member",
      phone: otherMember.phone
    }
  };
}

/* -------------------- PRIVATE CHAT OWNERSHIP -------------------- */

async function getPrivateChatForMember(db, conversationId, memberId) {
  const conversation = await db.prepare(`
    SELECT *
    FROM wp_chat_conversations
    WHERE id = ?
    LIMIT 1
  `).bind(conversationId).first();

  if (!conversation) fail(404, "Private chat not found.");

  if (
    conversation.member_one_id !== memberId &&
    conversation.member_two_id !== memberId
  ) {
    fail(403, "You cannot access this private chat.");
  }

  return conversation;
}

/* -------------------- LIST PRIVATE CHATS -------------------- */

async function listPrivateChats(db, session) {
  requireMember(session);

  const result = await db.prepare(`
    SELECT
      c.id,
      c.member_one_id,
      c.member_two_id,
      c.created_at,
      c.updated_at,
      CASE
        WHEN c.member_one_id = ? THEN c.member_two_id
        ELSE c.member_one_id
      END AS other_member_id,
      m.phone AS other_member_phone,
      (
        SELECT COUNT(*)
        FROM wp_chat_messages unread
        WHERE unread.conversation_id = c.id
          AND unread.sender_id != ?
          AND unread.read_at IS NULL
      ) AS unread_count
    FROM wp_chat_conversations c
    LEFT JOIN wp_members m
      ON m.id = CASE
        WHEN c.member_one_id = ? THEN c.member_two_id
        ELSE c.member_one_id
      END
    WHERE c.member_one_id = ?
       OR c.member_two_id = ?
    ORDER BY c.updated_at DESC
    LIMIT 100
  `).bind(
    session.member_id,
    session.member_id,
    session.member_id,
    session.member_id,
    session.member_id
  ).all();

  return (result.results || []).map(row => ({
    ...row,
    other_member_display: "Member"
  }));
}

/* -------------------- PRIVATE CHAT MESSAGE HISTORY -------------------- */

async function listPrivateChatMessages(db, session, conversationId) {
  requireMember(session);

  await getPrivateChatForMember(
    db,
    conversationId,
    session.member_id
  );

  await db.prepare(`
    UPDATE wp_chat_messages
    SET read_at = ?
    WHERE conversation_id = ?
      AND sender_id != ?
      AND read_at IS NULL
  `).bind(
    new Date().toISOString(),
    conversationId,
    session.member_id
  ).run();

  const result = await db.prepare(`
    SELECT id, conversation_id, sender_id, message, created_at, read_at
    FROM wp_chat_messages
    WHERE conversation_id = ?
    ORDER BY created_at ASC
    LIMIT 500
  `).bind(conversationId).all();

  return result.results || [];
}

/* -------------------- SEND PRIVATE CHAT MESSAGE -------------------- */

async function sendPrivateChatMessage(db, session, conversationId, data) {
  requireMember(session);

  const conversation = await getPrivateChatForMember(
    db,
    conversationId,
    session.member_id
  );

  const message = clean(data.message, 4000);

  if (!message) fail(400, "Enter a message.");

  const id = "MSG-" + randomHex(10).toUpperCase();
  const now = new Date().toISOString();

  await db.batch([
    db.prepare(`
      INSERT INTO wp_chat_messages
        (id, conversation_id, sender_id, message, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).bind(
      id,
      conversationId,
      session.member_id,
      message,
      now
    ),

    db.prepare(`
      UPDATE wp_chat_conversations
      SET updated_at = ?
      WHERE id = ?
    `).bind(now, conversation.id)
  ]);

  return {
    success: true,
    message: "Message sent.",
    messageId: id
  };
}

/* -------------------- MARK PRIVATE CHAT READ -------------------- */

async function markPrivateChatRead(db, session, conversationId) {
  requireMember(session);

  await getPrivateChatForMember(
    db,
    conversationId,
    session.member_id
  );

  const result = await db.prepare(`
    UPDATE wp_chat_messages
    SET read_at = ?
    WHERE conversation_id = ?
      AND sender_id != ?
      AND read_at IS NULL
  `).bind(
    new Date().toISOString(),
    conversationId,
    session.member_id
  ).run();

  return {
    success: true,
    markedRead: result.meta?.changes || 0
  };
}

/* =========================================================
   END OF PART 3
   ========================================================= */

/* =========================================================
   WAKAÛNDŪ PAY NETWORK
   PART 4 OF 4
   CORE DATABASE TABLES, ROUTER, HEALTH CHECK,
   CORS, ERROR HANDLING AND WORKER EXPORT
   ========================================================= */

/* =========================================================
   A. CORE DATABASE TABLE CREATION
   ========================================================= */

async function ensureCoreTables(db) {
  const statements = [
    `CREATE TABLE IF NOT EXISTS wp_members (
      id TEXT PRIMARY KEY,
      full_name TEXT NOT NULL,
      phone TEXT NOT NULL UNIQUE,
      id_type TEXT,
      id_number TEXT,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_customers (
      id TEXT PRIMARY KEY,
      full_name TEXT NOT NULL,
      phone TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_auth_users (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL UNIQUE,
      phone TEXT NOT NULL UNIQUE,
      pin_salt TEXT NOT NULL,
      pin_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_sessions (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_wallets (
      wallet_id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL UNIQUE,
      available REAL NOT NULL DEFAULT 0,
      savings REAL NOT NULL DEFAULT 0,
      locked REAL NOT NULL DEFAULT 0
    )`,

    `CREATE TABLE IF NOT EXISTS wp_transactions (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      transaction_type TEXT,
      amount REAL NOT NULL DEFAULT 0,
      reference TEXT,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING',
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_payment_requests (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      request_type TEXT NOT NULL,
      amount REAL NOT NULL,
      reference TEXT,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING',
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_chamas (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT,
      created_by TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_chama_members (
      id TEXT PRIMARY KEY,
      chama_id TEXT NOT NULL,
      member_id TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'MEMBER',
      status TEXT NOT NULL DEFAULT 'PENDING',
      joined_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_chama_contributions (
      id TEXT PRIMARY KEY,
      chama_id TEXT NOT NULL,
      member_id TEXT NOT NULL,
      contributor_member_id TEXT,
      selected_member_id TEXT,
      amount REAL NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      description TEXT,
      created_at TEXT NOT NULL
    )`,

    `CREATE INDEX IF NOT EXISTS idx_members_phone
      ON wp_members(phone)`,

    `CREATE INDEX IF NOT EXISTS idx_sessions_token
      ON wp_sessions(token_hash)`,

    `CREATE INDEX IF NOT EXISTS idx_sessions_member
      ON wp_sessions(member_id)`,

    `CREATE INDEX IF NOT EXISTS idx_transactions_member
      ON wp_transactions(member_id, created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_payment_member
      ON wp_payment_requests(member_id, created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_chama_members_group
      ON wp_chama_members(chama_id, status)`,

    `CREATE INDEX IF NOT EXISTS idx_chama_members_member
      ON wp_chama_members(member_id, status)`,

    `CREATE INDEX IF NOT EXISTS idx_chama_contributions_group
      ON wp_chama_contributions(chama_id, created_at)`
  ];

  for (const statement of statements) {
    await db.prepare(statement).run();
  }
}
/* =========================================================
   B. LEGACY PIN HASH COMPATIBILITY
   ========================================================= */
async function sessionTableHasId(db) {
  const columns = await db.prepare(
    "PRAGMA table_info(wp_sessions)"
  ).all();

  return (columns.results || []).some(
    column => column.name === "id"
  );
}

async function createSession(db, memberId, role = "member") {
  const token = randomHex(32);
  const tokenHash = await sha256(token);
  const expiresAt = new Date(
    Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000
  ).toISOString();

  const hasId = await sessionTableHasId(db);
  const sessionId = crypto.randomUUID();
  const createdAt = new Date().toISOString();

  if (hasId) {
    await db.prepare(`
      INSERT INTO wp_sessions
        (id, member_id, token_hash, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).bind(
      sessionId,
      memberId,
      tokenHash,
      expiresAt,
      createdAt
    ).run();
  } else {
    await db.prepare(`
      INSERT INTO wp_sessions
        (member_id, token_hash, expires_at, created_at)
      VALUES (?, ?, ?, ?)
    `).bind(
      memberId,
      tokenHash,
      expiresAt,
      createdAt
    ).run();
  }

  return {
    id: hasId ? sessionId : tokenHash,
    token,
    tokenHash,
    expiresAt
  };
}

async function authenticate(request, db, requiredRole = null) {
  const authorization =
    request.headers.get("Authorization") || "";

  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    fail(401, "Please sign in to continue.");
  }

  const tokenHash = await sha256(match[1].trim());
  const hasId = await sessionTableHasId(db);

  const session = await db.prepare(`
    SELECT
      ${hasId ? "id," : ""}
      token_hash,
      member_id,
      expires_at
    FROM wp_sessions
    WHERE token_hash = ?
    LIMIT 1
  `).bind(tokenHash).first();

  if (!session) {
    fail(401, "Session is invalid. Please sign in again.");
  }

  if (Date.parse(session.expires_at) <= Date.now()) {
    await db.prepare(`
      DELETE FROM wp_sessions
      WHERE token_hash = ?
    `).bind(tokenHash).run();

    fail(401, "Your session has expired. Please sign in again.");
  }

  const sessionId = session.id || session.token_hash;

  if (String(session.member_id).startsWith("STAFF:")) {
    const role = String(session.member_id)
      .replace("STAFF:", "")
      .toLowerCase();

    if (!["ceo", "md"].includes(role)) {
      fail(403, "Invalid staff account.");
    }

    if (requiredRole && requiredRole !== role) {
      fail(403, "You are not authorised to access this section.");
    }

    return {
      id: sessionId,
      token_hash: session.token_hash,
      member_id: session.member_id,
      role,
      member: null,
      phone: null
    };
  }

  const member = await db.prepare(`
    SELECT id, full_name, phone, status
    FROM wp_members
    WHERE id = ?
    LIMIT 1
  `).bind(session.member_id).first();

  if (!member) {
    fail(401, "Member account was not found.");
  }

  if (String(member.status || "ACTIVE").toUpperCase() !== "ACTIVE") {
    fail(403, "This member account is not active.");
  }

  if (requiredRole && requiredRole !== "member") {
    fail(403, "This action requires a different account role.");
  }

  return {
    id: sessionId,
    token_hash: session.token_hash,
    member_id: member.id,
    role: "member",
    member,
    phone: member.phone
  };
}
/* =========================================================
   C. STAFF LOGIN
   ========================================================= */

async function createStaffLogin(db, role, username, password, env) {
  role = String(role || "").toLowerCase();

  let expectedUsername;
  let expectedPassword;

  if (role === "ceo") {
    expectedUsername = env.CEO_USERNAME;
    expectedPassword = env.CEO_PASSWORD;
  } else if (role === "md") {
    expectedUsername = env.MD_USERNAME;
    expectedPassword = env.MD_PASSWORD;
  } else {
    fail(400, "Invalid staff role.");
  }

  if (!expectedUsername || !expectedPassword) {
    fail(503, "Staff login credentials have not been configured.");
  }

  if (
    !equal(username, expectedUsername) ||
    !equal(password, expectedPassword)
  ) {
    fail(401, "Incorrect staff username or password.");
  }

  const staffId = "STAFF:" + role;
  const session = await createSession(db, staffId, role);

  await audit(
    db,
    { member_id: staffId, role },
    "STAFF_LOGIN",
    {}
  );

  return {
    success: true,
    message: "Staff login successful.",
    token: session.token,
    expiresAt: session.expiresAt,
    role,
    displayName: role === "ceo"
      ? "CEO / Admin"
      : "Managing Director"
  };
}

/* =========================================================
   D. SESSION HELPERS
   ========================================================= */

async function requireSession(db, request) {
  return authenticate(request, db);
}

async function getMemberProfile(db, session) {
  if (session.role !== "member") {
    return {
      id: session.member_id,
      displayName: session.role === "ceo"
        ? "CEO / Admin"
        : "Managing Director",
      role: session.role
    };
  }

  return {
    id: session.member.id,
    displayName: "Member",
    phone: session.member.phone,
    role: "member"
  };
}

/* =========================================================
   E. HEALTH CHECK
   ========================================================= */

async function healthCheck(db) {
  const result = await db.prepare(
    "SELECT 1 AS database_connected"
  ).first();

  if (!result || Number(result.database_connected) !== 1) {
    fail(503, "Database connection failed.");
  }

  return {
    success: true,
    message: "Wakaûndū Pay API is running.",
    database: "connected",
    service: "Wakaûndū Pay Network",
    timestamp: new Date().toISOString()
  };
}
/* =========================================================
   WAKAÛNDŪ PAY — ONE-STOP SOCIAL SYSTEM
   SECTION 1: DATABASE TABLES AND SECURITY HELPERS
   ========================================================= */

async function ensureSocialTables(db) {
  const statements = [

    `CREATE TABLE IF NOT EXISTS wp_social_profiles (
      member_id TEXT PRIMARY KEY,
      bio TEXT DEFAULT '',
      location TEXT DEFAULT '',
      website TEXT DEFAULT '',
      profile_photo_url TEXT,
      cover_photo_url TEXT,
      privacy TEXT NOT NULL DEFAULT 'PUBLIC',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`,
     `CREATE TABLE IF NOT EXISTS wp_social_follows (
      id TEXT PRIMARY KEY,
      follower_id TEXT NOT NULL,
      following_id TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      created_at TEXT NOT NULL,
      UNIQUE(follower_id, following_id)
    )`,

    `CREATE INDEX IF NOT EXISTS idx_social_follows_follower
      ON wp_social_follows(follower_id, status)`,

    `CREATE INDEX IF NOT EXISTS idx_social_follows_following
      ON wp_social_follows(following_id, status)`,
     
    `CREATE TABLE IF NOT EXISTS wp_social_groups (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT DEFAULT '',
      owner_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_social_group_members (
      id TEXT PRIMARY KEY,
      group_id TEXT NOT NULL,
      member_id TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'member',
      joined_at TEXT NOT NULL,
      UNIQUE(group_id, member_id)
    )`,

    `CREATE TABLE IF NOT EXISTS wp_social_group_messages (
      id TEXT PRIMARY KEY,
      group_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      message TEXT DEFAULT '',
      media_id TEXT,
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_social_posts (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      content TEXT NOT NULL,
      media_id TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS wp_social_reports (
      id TEXT PRIMARY KEY,
      post_id TEXT NOT NULL,
      reporter_id TEXT NOT NULL,
      reason TEXT NOT NULL,
      details TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'OPEN',
      created_at TEXT NOT NULL,
      reviewed_by TEXT,
      reviewed_at TEXT,
      review_note TEXT
    )`,

    `CREATE INDEX IF NOT EXISTS idx_social_reports_status
      ON wp_social_reports(status, created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_social_reports_post
      ON wp_social_reports(post_id, status)`,
    `CREATE TABLE IF NOT EXISTS wp_social_comments (
      id TEXT PRIMARY KEY,
      post_id TEXT NOT NULL,
      member_id TEXT NOT NULL,
      comment TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_social_reactions (
      id TEXT PRIMARY KEY,
      post_id TEXT NOT NULL,
      member_id TEXT NOT NULL,
      reaction TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE(post_id, member_id)
    )`,

    `CREATE TABLE IF NOT EXISTS wp_social_media (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      object_key TEXT NOT NULL UNIQUE,
      content_type TEXT NOT NULL,
      file_size INTEGER NOT NULL,
      media_type TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS wp_social_call_signals (
      id TEXT PRIMARY KEY,
      call_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      receiver_id TEXT NOT NULL,
      signal_type TEXT NOT NULL,
      signal_data TEXT NOT NULL,
      created_at TEXT NOT NULL,
      read_at TEXT
    )`,

    `CREATE TABLE IF NOT EXISTS wp_social_notifications (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      actor_id TEXT,
      notification_type TEXT NOT NULL,
      reference_id TEXT,
      message TEXT NOT NULL,
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )`,

    `CREATE INDEX IF NOT EXISTS idx_social_group_members_member
      ON wp_social_group_members(member_id)`,

    `CREATE INDEX IF NOT EXISTS idx_social_group_messages_group
      ON wp_social_group_messages(group_id, created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_social_posts_created
      ON wp_social_posts(created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_social_comments_post
      ON wp_social_comments(post_id, created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_social_notifications_member
      ON wp_social_notifications(member_id, is_read, created_at)`,

    `CREATE INDEX IF NOT EXISTS idx_social_calls_receiver
      ON wp_social_call_signals(receiver_id, read_at, created_at)`

  ];

  for (const sql of statements) {
    await db.prepare(sql).run();
  }
}
async function ensureSocialColumn(db, table, column, definition) {
  const info = await db.prepare(`PRAGMA table_info(${table})`).all();
  const columns = info.results || [];

  if (!columns.some(item => item.name === column)) {
    await db.prepare(
      `ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`
    ).run();
  }
}

async function ensureSocialCompatibilityColumns(db) {
  // Groups: support both old and new column names.
  await ensureSocialColumn(db, "wp_social_groups", "created_by", "TEXT");
  await ensureSocialColumn(db, "wp_social_groups", "owner_id", "TEXT");
  // Media: support both database naming conventions.
  await ensureSocialColumn(db, "wp_social_media", "category", "TEXT");
  await ensureSocialColumn(db, "wp_social_media", "size", "INTEGER");
  await ensureSocialColumn(db, "wp_social_media", "media_type", "TEXT");
  await ensureSocialColumn(db, "wp_social_media", "file_size", "INTEGER");

  await db.prepare(`
    UPDATE wp_social_media
    SET category = COALESCE(NULLIF(category, ''), media_type),
        media_type = COALESCE(NULLIF(media_type, ''), category),
        size = COALESCE(size, file_size),
        file_size = COALESCE(file_size, size)
  `).run();
  await db.prepare(`
    UPDATE wp_social_groups
    SET created_by = COALESCE(NULLIF(created_by, ''), owner_id),
        owner_id = COALESCE(NULLIF(owner_id, ''), created_by)
  `).run();

  // Group messages.
  await ensureSocialColumn(db, "wp_social_group_messages", "body", "TEXT");
  await ensureSocialColumn(db, "wp_social_group_messages", "message", "TEXT");

  await db.prepare(`
    UPDATE wp_social_group_messages
    SET body = COALESCE(NULLIF(body, ''), message),
        message = COALESCE(NULLIF(message, ''), body)
  `).run();

  // Comments.
  await ensureSocialColumn(db, "wp_social_comments", "content", "TEXT");
  await ensureSocialColumn(db, "wp_social_comments", "comment", "TEXT");

  await db.prepare(`
    UPDATE wp_social_comments
    SET content = COALESCE(NULLIF(content, ''), comment),
        comment = COALESCE(NULLIF(comment, ''), content)
  `).run();

  // Posts.
  await ensureSocialColumn(db, "wp_social_posts", "updated_at", "TEXT");

  await db.prepare(`
    UPDATE wp_social_posts
    SET updated_at = COALESCE(updated_at, created_at)
  `).run();
  // Social post moderation.
  // Existing posts remain visible; new posts explicitly start as PENDING.
  await ensureSocialColumn(
    db, "wp_social_posts", "status",
    "TEXT NOT NULL DEFAULT 'APPROVED'"
  );
  await ensureSocialColumn(db, "wp_social_posts", "moderated_by", "TEXT");
  await ensureSocialColumn(db, "wp_social_posts", "moderated_at", "TEXT");
  await ensureSocialColumn(db, "wp_social_posts", "moderation_note", "TEXT");
  // Notifications: support both naming conventions.
  await ensureSocialColumn(db, "wp_social_notifications", "actor_id", "TEXT");
  await ensureSocialColumn(db, "wp_social_notifications", "notification_type", "TEXT");
  await ensureSocialColumn(db, "wp_social_notifications", "type", "TEXT");
  await ensureSocialColumn(db, "wp_social_notifications", "title", "TEXT");
  await ensureSocialColumn(db, "wp_social_notifications", "reference_id", "TEXT");
  await ensureSocialColumn(db, "wp_social_notifications", "message", "TEXT");
  await ensureSocialColumn(db, "wp_social_notifications", "is_read", "INTEGER DEFAULT 0");
  await ensureSocialColumn(db, "wp_social_notifications", "created_at", "TEXT");

  await db.prepare(`
    UPDATE wp_social_notifications
    SET type = COALESCE(NULLIF(type, ''), notification_type),
        notification_type = COALESCE(NULLIF(notification_type, ''), type),
        title = COALESCE(NULLIF(title, ''), type),
        is_read = COALESCE(is_read, 0)
  `).run();
}
/* -------------------- SOCIAL SECURITY -------------------- */

function requireSocialMember(session) {
  if (!session || session.role !== "member" || !session.member_id) {
    fail(403, "This feature is available to registered members only.");
  }
}

async function requireSocialGroupMember(db, groupId, memberId) {
  const membership = await db.prepare(`
    SELECT group_id, member_id, role
    FROM wp_social_group_members
    WHERE group_id = ?
      AND member_id = ?
    LIMIT 1
  `).bind(groupId, memberId).first();

  if (!membership) {
    fail(403, "You are not a member of this group.");
  }

  return membership;
}

async function requireSocialGroupAdmin(db, groupId, memberId) {
  const membership = await requireSocialGroupMember(
    db, groupId, memberId
  );

  if (!["owner", "admin"].includes(membership.role)) {
    fail(403, "Only the group owner or an administrator can do this.");
  }

  return membership;
}

async function requireSocialPost(db, postId) {
  const post = await db.prepare(`
    SELECT id, member_id, content, media_id, created_at
    FROM wp_social_posts
    WHERE id = ?
    LIMIT 1
  `).bind(postId).first();

  if (!post) fail(404, "Social post not found.");
  return post;
}

/* -------------------- SOCIAL NOTIFICATIONS -------------------- */
async function createSocialNotification(
  db,
  memberId,
  actorId,
  type,
  referenceId,
  message
) {
  if (!memberId || String(memberId) === String(actorId || "")) {
    return;
  }

  const notificationType = clean(type, 50);
  const notificationMessage = clean(message, 300);

  await db.prepare(`
    INSERT INTO wp_social_notifications (
      id,
      member_id,
      actor_id,
      notification_type,
      type,
      title,
      reference_id,
      message,
      is_read,
      created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
  `).bind(
    crypto.randomUUID(),
    String(memberId),
    actorId ? String(actorId) : null,
    notificationType,
    notificationType,
    notificationType.replace(/_/g, " "),
    referenceId ? String(referenceId) : null,
    notificationMessage,
    new Date().toISOString()
  ).run();
}

/* -------------------- MEDIA ACCESS SECURITY -------------------- */

function validateSocialMediaType(contentType) {
  const allowed = [
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "video/mp4",
    "video/webm",
    "audio/webm",
    "audio/ogg",
    "audio/mpeg",
    "audio/mp4",
    "audio/wav"
  ];

  const type = String(contentType || "")
    .toLowerCase()
    .split(";")[0]
    .trim();

  if (!allowed.includes(type)) {
    fail(415, "This media format is not supported.");
  }

  return type;
}

function socialMediaCategory(contentType) {
  if (contentType.startsWith("image/")) return "image";
  if (contentType.startsWith("video/")) return "video";
  if (contentType.startsWith("audio/")) return "audio";
  fail(415, "Unsupported media category.");
}

/* -------------------- MEMBER PROFILE CHECK -------------------- */

async function requireExistingSocialMember(db, memberId) {
  const member = await db.prepare(`
    SELECT id, full_name, phone, status
    FROM wp_members
    WHERE id = ?
    LIMIT 1
  `).bind(memberId).first();

  if (!member || String(member.status || "ACTIVE").toUpperCase() !== "ACTIVE") {
    fail(404, "Active member account not found.");
  }

  return member;
}

/* =========================================================
   END SECTION 1
   ========================================================= */

/* =========================================================
   PART 2 — GROUP CHAT, MEMBERSHIP AND SOCIAL FEED
   ========================================================= */

/* ---------- COMMON HELPERS ---------- */

function socialText(value, maxLength = 5000) {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, maxLength);
}

function socialId() {
  return crypto.randomUUID();
}
async function socialMemberId(session) {
  if (!session || session.role !== "member" || !session.member_id) {
    throw new Error("A valid member login is required.");
  }

  return String(session.member_id);
}

async function socialGetOwnProfile(db, session) {
  const memberId = await socialMemberId(session);

  await db.prepare(`
    INSERT OR IGNORE INTO wp_social_profiles (member_id)
    VALUES (?)
  `).bind(memberId).run();

  const profile = await db.prepare(`
    SELECT
      m.id AS member_id,
      m.full_name,
      p.bio,
      p.location,
      p.website,
      p.profile_photo_url,
      p.cover_photo_url,
      p.privacy,
      p.created_at,
      p.updated_at
    FROM wp_members m
    INNER JOIN wp_social_profiles p
      ON p.member_id = m.id
    WHERE m.id = ?
    LIMIT 1
  `).bind(memberId).first();

  if (!profile) {
    throw new Error("Member profile not found.");
  }

  return {
    success: true,
    profile
  };
}
async function socialGetMemberProfile(db, session, profileId) {
  const viewerId = await socialMemberId(session);
  const targetId = String(profileId || "").trim();

  if (!targetId) {
    throw new Error("Member profile not found.");
  }

  await db.prepare(`
    INSERT OR IGNORE INTO wp_social_profiles (member_id)
    SELECT id
    FROM wp_members
    WHERE id = ?
  `).bind(targetId).run();

  const profile = await db.prepare(`
    SELECT
      m.id AS member_id,
      m.full_name,
      p.bio,
      p.location,
      p.website,
      p.profile_photo_url,
      p.cover_photo_url,
      p.privacy
    FROM wp_members m
    INNER JOIN wp_social_profiles p
      ON p.member_id = m.id
    WHERE m.id = ?
    LIMIT 1
  `).bind(targetId).first();

  if (!profile) {
    throw new Error("Member profile not found.");
  }

  const privacy = String(profile.privacy || "PUBLIC").toUpperCase();

  if (privacy === "PRIVATE" && viewerId !== targetId) {
    throw new Error("This member's profile is private.");
  }

  return {
    success: true,
    profile
  };
}

async function socialListMemberPosts(db, session, profileId) {
  const viewerId = await socialMemberId(session);
  const targetId = String(profileId || "").trim();

  if (!targetId) {
    throw new Error("Member profile not found.");
  }

  const profile = await db.prepare(`
    SELECT member_id, privacy
    FROM wp_social_profiles
    WHERE member_id = ?
    LIMIT 1
  `).bind(targetId).first();

  if (!profile) {
    throw new Error("Member profile not found.");
  }

  const privacy = String(profile.privacy || "PUBLIC").toUpperCase();

  if (privacy === "PRIVATE" && viewerId !== targetId) {
    throw new Error("This member's profile is private.");
  }

  const result = await db.prepare(`
    SELECT
      p.id,
      p.member_id,
      m.full_name,
      p.content,
      p.media_id,
      p.created_at,
      (
        SELECT COUNT(*)
        FROM wp_social_comments c
        WHERE c.post_id = p.id
      ) AS comment_count,
      (
        SELECT COUNT(*)
        FROM wp_social_reactions r
        WHERE r.post_id = p.id
      ) AS reaction_count
    FROM wp_social_posts p
    INNER JOIN wp_members m
      ON m.id = p.member_id
    WHERE p.member_id = ?
      AND p.status = 'APPROVED'
    ORDER BY p.created_at DESC
    LIMIT 50
  `).bind(targetId).all();

  return {
    success: true,
    posts: result.results || []
  };
}
async function socialGetMemberConnections(db, session, profileId) {
  const viewerId = await socialMemberId(session);
  const targetId = String(profileId || "").trim();

  if (!targetId) {
    throw new Error("Member profile not found.");
  }

  const profile = await db.prepare(`
    SELECT
      m.id AS member_id,
      p.privacy
    FROM wp_members m
    INNER JOIN wp_social_profiles p
      ON p.member_id = m.id
    WHERE m.id = ?
    LIMIT 1
  `).bind(targetId).first();

  if (!profile) {
    throw new Error("Member profile not found.");
  }

  const isSelf = viewerId === targetId;
  const privacy = String(profile.privacy || "PUBLIC").toUpperCase();

  if (privacy === "PRIVATE" && !isSelf) {
    throw new Error("This member's profile is private.");
  }

  const followers = await db.prepare(`
    SELECT COUNT(*) AS total
    FROM wp_social_follows
    WHERE following_id = ?
      AND status = 'ACTIVE'
  `).bind(targetId).first();

  const following = await db.prepare(`
    SELECT COUNT(*) AS total
    FROM wp_social_follows
    WHERE follower_id = ?
      AND status = 'ACTIVE'
  `).bind(targetId).first();

  const relationship = await db.prepare(`
    SELECT status
    FROM wp_social_follows
    WHERE follower_id = ?
      AND following_id = ?
    LIMIT 1
  `).bind(viewerId, targetId).first();

  return {
    success: true,
    is_self: isSelf,
    followers_count: Number(followers?.total || 0),
    following_count: Number(following?.total || 0),
    relationship: relationship?.status || "NONE"
  };
}
async function socialListMemberConnections(
  db,
  session,
  profileId,
  listType
) {
  const viewerId = await socialMemberId(session);
  const targetId = String(profileId || "").trim();

  if (!targetId) {
    throw new Error("Member profile not found.");
  }

  if (!["followers", "following"].includes(listType)) {
    throw new Error("Invalid connection list.");
  }

  const profile = await db.prepare(`
    SELECT m.id AS member_id, p.privacy
    FROM wp_members m
    INNER JOIN wp_social_profiles p
      ON p.member_id = m.id
    WHERE m.id = ?
    LIMIT 1
  `).bind(targetId).first();

  if (!profile) {
    throw new Error("Member profile not found.");
  }

  const privacy = String(profile.privacy || "PUBLIC").toUpperCase();

  if (privacy === "PRIVATE" && viewerId !== targetId) {
    throw new Error("This member's profile is private.");
  }

  const memberColumn =
    listType === "followers" ? "f.follower_id" : "f.following_id";

  const ownerColumn =
    listType === "followers" ? "f.following_id" : "f.follower_id";

  const result = await db.prepare(`
    SELECT
      m.id AS member_id,
      m.full_name,
      p.profile_photo_url
    FROM wp_social_follows f
    INNER JOIN wp_members m
      ON m.id = ${memberColumn}
    LEFT JOIN wp_social_profiles p
      ON p.member_id = m.id
    WHERE ${ownerColumn} = ?
      AND f.status = 'ACTIVE'
      AND UPPER(m.status) = 'ACTIVE'
      AND (
        COALESCE(UPPER(p.privacy), 'PUBLIC') = 'PUBLIC'
        OR m.id = ?
      )
    ORDER BY f.created_at DESC
    LIMIT 100
  `).bind(targetId, viewerId).all();

  return {
    success: true,
    type: listType,
    members: result.results || []
  };
}
async function socialFollowMember(db, session, profileId) {
  const viewerId = await socialMemberId(session);
  const targetId = String(profileId || "").trim();

  if (!targetId) {
    throw new Error("Member profile not found.");
  }

  if (viewerId === targetId) {
    throw new Error("You cannot follow your own profile.");
  }

  const target = await db.prepare(`
    SELECT
      m.id,
      m.status,
      p.privacy
    FROM wp_members m
    LEFT JOIN wp_social_profiles p
      ON p.member_id = m.id
    WHERE m.id = ?
    LIMIT 1
  `).bind(targetId).first();

  if (!target || String(target.status || "").toUpperCase() !== "ACTIVE") {
    throw new Error("Active member profile not found.");
  }

  if (String(target.privacy || "PUBLIC").toUpperCase() !== "PUBLIC") {
    throw new Error("This member's profile is private.");
  }

  await db.prepare(`
    INSERT OR IGNORE INTO wp_social_follows (
      id,
      follower_id,
      following_id,
      status,
      created_at
    )
    VALUES (?, ?, ?, 'ACTIVE', ?)
  `).bind(
    socialId(),
    viewerId,
    targetId,
    new Date().toISOString()
  ).run();

  return {
    success: true,
    message: "You are now following this member."
  };
}

async function socialUnfollowMember(db, session, profileId) {
  const viewerId = await socialMemberId(session);
  const targetId = String(profileId || "").trim();

  if (!targetId) {
    throw new Error("Member profile not found.");
  }

  if (viewerId === targetId) {
    throw new Error("You cannot unfollow your own profile.");
  }

  await db.prepare(`
    DELETE FROM wp_social_follows
    WHERE follower_id = ?
      AND following_id = ?
  `).bind(viewerId, targetId).run();

  return {
    success: true,
    message: "Member unfollowed."
  };
}
async function socialUpdateOwnProfile(db, session, body) {
  const memberId = await socialMemberId(session);

  const bio = socialText(body.bio, 500);
  const location = socialText(body.location, 120);
  const website = socialText(body.website, 250);
  const profilePhoto = socialText(body.profile_photo_url, 500);
  const coverPhoto = socialText(body.cover_photo_url, 500);
  const privacy = String(body.privacy || "PUBLIC").toUpperCase();

  if (!["PUBLIC", "PRIVATE"].includes(privacy)) {
    throw new Error("Invalid profile privacy setting.");
  }

  for (const photoUrl of [profilePhoto, coverPhoto]) {
    if (photoUrl) {
      let parsedUrl;

      try {
        parsedUrl = new URL(photoUrl);
      } catch {
        throw new Error("Invalid profile photo URL.");
      }

      if (
        parsedUrl.protocol !== "https:" ||
        parsedUrl.hostname !== "res.cloudinary.com" ||
        !parsedUrl.pathname.startsWith("/ebz51vd6/")
      ) {
        throw new Error("Profile photos must use your Wakaûndū Cloudinary account.");
      }
    }
  }

  if (website) {
    let parsedWebsite;

    try {
      parsedWebsite = new URL(website);
    } catch {
      throw new Error("Enter a valid website URL.");
    }

    if (!["http:", "https:"].includes(parsedWebsite.protocol)) {
      throw new Error("Website must use HTTP or HTTPS.");
    }
  }

  await db.prepare(`
    INSERT INTO wp_social_profiles (
      member_id,
      bio,
      location,
      website,
      profile_photo_url,
      cover_photo_url,
      privacy,
      updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
    ON CONFLICT(member_id) DO UPDATE SET
      bio = excluded.bio,
      location = excluded.location,
      website = excluded.website,
      profile_photo_url = excluded.profile_photo_url,
      cover_photo_url = excluded.cover_photo_url,
      privacy = excluded.privacy,
      updated_at = datetime('now')
  `).bind(
    memberId,
    bio,
    location,
    website,
    profilePhoto || null,
    coverPhoto || null,
    privacy
  ).run();

  return {
    success: true,
    message: "Your profile has been updated."
  };
}

async function socialGetGroup(db, groupId) {
  return await db.prepare(`
    SELECT *
    FROM wp_social_groups
    WHERE id = ?
    LIMIT 1
  `).bind(groupId).first();
}

async function socialGetPost(db, postId) {
  return await db.prepare(`
    SELECT *
    FROM wp_social_posts
    WHERE id = ?
    LIMIT 1
  `).bind(postId).first();
}

async function socialIsGroupMember(db, groupId, memberId) {
  const row = await db.prepare(`
    SELECT member_id
    FROM wp_social_group_members
    WHERE group_id = ?
      AND member_id = ?
    LIMIT 1
  `).bind(groupId, memberId).first();

  return !!row;
}

async function socialIsGroupAdmin(db, groupId, memberId) {
  const row = await db.prepare(`
    SELECT role
    FROM wp_social_group_members
    WHERE group_id = ?
      AND member_id = ?
      AND role IN ('owner', 'admin')
    LIMIT 1
  `).bind(groupId, memberId).first();

  return !!row;
}
async function socialNotify(db, memberId, type, title, message, referenceId = null) {
  if (!memberId) return;

  const notificationId = socialId();
  const cleanType = socialText(type, 40);
  const cleanTitle = socialText(title, 150);
  const cleanMessage = socialText(message, 500);

  await db.prepare(`
    INSERT INTO wp_social_notifications
      (
        id, member_id, actor_id,
        notification_type, type, title,
        message, reference_id, is_read, created_at
      )
    VALUES (?, ?, NULL, ?, ?, ?, ?, ?, 0, datetime('now'))
  `).bind(
    notificationId,
    String(memberId),
    cleanType,
    cleanType,
    cleanTitle,
    cleanMessage,
    referenceId ? String(referenceId) : null
  ).run();
}
/* =========================================================
   GROUP CHAT
   ========================================================= */
      /* CREATE GROUPS */
async function socialCreateGroup(db, session, body) {
  const memberId = await socialMemberId(session);
  const name = socialText(body.name, 80);
  const description = socialText(body.description, 500);

  if (name.length < 3) {
    throw new Error("Group name must contain at least 3 characters.");
  }

  await requireExistingSocialMember(db, memberId);

  const groupId = socialId();

  await db.prepare(`
    INSERT INTO wp_social_groups
      (
        id, name, description,
        owner_id, created_by,
        created_at, updated_at
      )
    VALUES (?, ?, ?, ?, ?, datetime('now'), datetime('now'))
  `).bind(
    groupId,
    name,
    description,
    memberId,
    memberId
  ).run();

  await db.prepare(`
    INSERT INTO wp_social_group_members
      (id, group_id, member_id, role, joined_at)
    VALUES (?, ?, ?, 'owner', datetime('now'))
  `).bind(
    socialId(),
    groupId,
    memberId
  ).run();

  return {
    success: true,
    group: {
      id: groupId,
      name,
      description,
      owner_id: memberId,
      created_by: memberId
    }
  };
}
/* LIST GROUPS FOR LOGGED-IN MEMBER */

async function socialListGroups(db, session) {
  const memberId = await socialMemberId(session);

  const result = await db.prepare(`
    SELECT
      g.id,
      g.name,
      g.description,
      g.created_by,
      g.created_at,
      gm.role,
      (
        SELECT COUNT(*)
        FROM wp_social_group_members x
        WHERE x.group_id = g.id
      ) AS member_count
    FROM wp_social_groups g
    INNER JOIN wp_social_group_members gm
      ON gm.group_id = g.id
    WHERE gm.member_id = ?
    ORDER BY g.created_at DESC
    LIMIT 100
  `).bind(memberId).all();

  return {
    success: true,
    groups: result.results || []
  };
}

/* ADD A MEMBER TO A GROUP */
async function socialAddGroupMember(db, session, groupId, body) {
  const actorId = await socialMemberId(session);
  const newMemberId = socialText(body.member_id, 100);

  if (!newMemberId) {
    throw new Error("The member ID is required.");
  }

  const group = await socialGetGroup(db, groupId);

  if (!group) {
    throw new Error("Group not found.");
  }

  if (!(await socialIsGroupAdmin(db, groupId, actorId))) {
    throw new Error("Only the group owner or an administrator can add members.");
  }

  await requireExistingSocialMember(db, newMemberId);

  if (await socialIsGroupMember(db, groupId, newMemberId)) {
    throw new Error("This member is already in the group.");
  }

  await db.prepare(`
    INSERT INTO wp_social_group_members
      (id, group_id, member_id, role, joined_at)
    VALUES (?, ?, ?, 'member', datetime('now'))
  `).bind(
    socialId(),
    groupId,
    newMemberId
  ).run();

  await socialNotify(
    db,
    newMemberId,
    "group_added",
    "Added to a group",
    "You have been added to the group: " + group.name,
    groupId
  );

  return {
    success: true,
    message: "Member added to group."
  };
}

/* REMOVE A MEMBER FROM A GROUP */

async function socialRemoveGroupMember(db, session, groupId, targetMemberId) {
  const actorId = await socialMemberId(session);

  const targetId = socialText(targetMemberId, 100);

  if (!targetId) {
    throw new Error("Member ID is required.");
  }

  const group = await socialGetGroup(db, groupId);

  if (!group) {
    throw new Error("Group not found.");
  }

  const actorIsAdmin = await socialIsGroupAdmin(db, groupId, actorId);

  if (!actorIsAdmin && actorId !== targetId) {
    throw new Error("You cannot remove another member.");
  }

  const target = await db.prepare(`
    SELECT role
    FROM wp_social_group_members
    WHERE group_id = ?
      AND member_id = ?
    LIMIT 1
  `).bind(groupId, targetId).first();

  if (!target) {
    throw new Error("Member is not in this group.");
  }

  if (target.role === "owner") {
    throw new Error("The group owner cannot leave or be removed using this action.");
  }

  await db.prepare(`
    DELETE FROM wp_social_group_members
    WHERE group_id = ?
      AND member_id = ?
  `).bind(groupId, targetId).run();

  return {
    success: true,
    message: "Member removed from group."
  };
}


/* LIST GROUP MEMBERS */

async function socialListGroupMembers(db, session, groupId) {
  const memberId = await socialMemberId(session);

  if (!(await socialIsGroupMember(db, groupId, memberId))) {
    throw new Error("You are not a member of this group.");
  }

  const result = await db.prepare(`
    SELECT
      m.id,
      m.full_name,
      m.phone,
      gm.role,
      gm.joined_at
    FROM wp_social_group_members gm
    INNER JOIN wp_members m
      ON m.id = gm.member_id
    WHERE gm.group_id = ?
    ORDER BY
      CASE gm.role
        WHEN 'owner' THEN 1
        WHEN 'admin' THEN 2
        ELSE 3
      END,
      gm.joined_at ASC
    LIMIT 300
  `).bind(groupId).all();

  return {
    success: true,
    members: result.results || []
  };
}

/* SEND GROUP MESSAGE */

async function socialSendGroupMessage(db, session, groupId, body) {
  const memberId = await socialMemberId(session);

  if (!(await socialIsGroupMember(db, groupId, memberId))) {
    throw new Error("You are not allowed to send messages in this group.");
  }

  const message = socialText(body.message || body.body, 5000);

  const mediaId = body.media_id
    ? socialText(body.media_id, 100)
    : null;

  if (!message && !mediaId) {
    throw new Error("Write a message or attach media.");
  }

  if (mediaId) {
    const media = await db.prepare(`
      SELECT id, member_id
      FROM wp_social_media
      WHERE id = ?
      LIMIT 1
    `).bind(mediaId).first();

    if (!media || String(media.member_id) !== memberId) {
      throw new Error("The attached media is invalid or does not belong to you.");
    }
  }

  const messageId = socialId();

  await db.prepare(`
    INSERT INTO wp_social_group_messages
      (id, group_id, sender_id, message, body, media_id, created_at)
    VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
  `).bind(
    messageId,
    groupId,
    memberId,
    message,
    message,
    mediaId
  ).run();

  const recipients = await db.prepare(`
    SELECT member_id
    FROM wp_social_group_members
    WHERE group_id = ?
      AND member_id != ?
  `).bind(groupId, memberId).all();

  for (const recipient of (recipients.results || [])) {
    await socialNotify(
      db,
      recipient.member_id,
      "group_message",
      "New group message",
      message ? message.slice(0, 180) : "A media attachment was shared.",
      groupId
    );
  }

  return {
    success: true,
    message_id: messageId
  };
}

/* READ GROUP MESSAGES */

async function socialListGroupMessages(db, session, groupId, url) {
  const memberId = await socialMemberId(session);

  if (!(await socialIsGroupMember(db, groupId, memberId))) {
    throw new Error("You are not allowed to view this group's messages.");
  }

  const limitValue = Number(url.searchParams.get("limit") || 50);
  const limit = Math.max(1, Math.min(100, limitValue || 50));

  const before = url.searchParams.get("before");

  let result;

  if (before) {
    result = await db.prepare(`
      SELECT
        id,
        group_id,
        sender_id,
        body,
        media_id,
        created_at
      FROM wp_social_group_messages
      WHERE group_id = ?
        AND created_at < ?
      ORDER BY created_at DESC
      LIMIT ?
    `).bind(groupId, before, limit).all();
  } else {
    result = await db.prepare(`
      SELECT
        id,
        group_id,
        sender_id,
        body,
        media_id,
        created_at
      FROM wp_social_group_messages
      WHERE group_id = ?
      ORDER BY created_at DESC
      LIMIT ?
    `).bind(groupId, limit).all();
  }

  return {
    success: true,
    messages: (result.results || []).reverse()
  };
}
/* =========================================================
   WAKAÛNDŪ STORIES — 24 HOUR PHOTO AND VIDEO STORIES
   ========================================================= */

async function ensureSocialStoriesTable(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS wp_social_stories (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL,
      media_id TEXT NOT NULL,
      caption TEXT DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      expires_at TEXT NOT NULL
    )
  `).run();

  await db.prepare(`
    CREATE INDEX IF NOT EXISTS idx_social_stories_expiry
    ON wp_social_stories(expires_at, created_at)
  `).run();
}

async function socialCreateStory(db, session, body) {
  const memberId = await socialMemberId(session);

  await ensureSocialStoriesTable(db);

  const mediaId = socialText(body.media_id, 100);
  const caption = socialText(body.caption, 300);

  if (!mediaId) {
    throw new Error("Upload a photo or video first.");
  }

  const media = await db.prepare(`
    SELECT id, member_id, category, media_type
    FROM wp_social_media
    WHERE id = ?
    LIMIT 1
  `).bind(mediaId).first();

  if (!media || String(media.member_id) !== memberId) {
    throw new Error("This media does not belong to your account.");
  }

  const category = String(
    media.category || media.media_type || ""
  ).toLowerCase();

  if (!["image", "video"].includes(category)) {
    throw new Error("Stories support photos and videos only.");
  }

  const storyId = socialId();

  await db.prepare(`
    INSERT INTO wp_social_stories
      (id, member_id, media_id, caption, created_at, expires_at)
    VALUES (
      ?, ?, ?, ?,
      datetime('now'),
      datetime('now', '+24 hours')
    )
  `).bind(
    storyId,
    memberId,
    mediaId,
    caption
  ).run();

  return {
    success: true,
    story_id: storyId,
    message: "Your story has been published.",
    expires_in_hours: 24
  };
}

async function socialListStories(db, session) {
  await socialMemberId(session);
  await ensureSocialStoriesTable(db);

  await db.prepare(`
    DELETE FROM wp_social_stories
    WHERE expires_at <= datetime('now')
  `).run();

  const result = await db.prepare(`
    
    SELECT
      s.id,
      s.member_id,
      m.full_name,
      p.profile_photo_url,
      s.media_id,
      s.caption,
      s.created_at,
      s.expires_at,
      data-media-id="${socialEscape(story.media_id)}"
data-category="${socialEscape(story.category)}"
data-media-url="${socialEscape(story.secure_url || "")}">
    FROM wp_social_stories s
    INNER JOIN wp_members m
      ON m.id = s.member_id
    LEFT JOIN wp_social_profiles p
      ON p.member_id = s.member_id
    INNER JOIN wp_social_media sm
      ON sm.id = s.media_id
    WHERE s.expires_at > datetime('now')
    ORDER BY s.created_at DESC
    LIMIT 200
  `).all();

  return {
    success: true,
    stories: result.results || []
  };
}
/* =========================================================
   SOCIAL NETWORK — STAFF MODERATION
   CEO AND MD ONLY
   ========================================================= */

async function socialAdminSummary(db, session) {
  requireStaff(session);

  const posts = await db.prepare(`
    SELECT
      COUNT(*) AS total,
      SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END) AS pending,
      SUM(CASE WHEN status = 'APPROVED' THEN 1 ELSE 0 END) AS approved,
      SUM(CASE WHEN status = 'REJECTED' THEN 1 ELSE 0 END) AS rejected
    FROM wp_social_posts
  `).first();

  const reports = await db.prepare(`
    SELECT COUNT(*) AS total
    FROM wp_social_reports
    WHERE status = 'OPEN'
  `).first();

  const members = await db.prepare(`
    SELECT
      COUNT(*) AS total,
      SUM(CASE WHEN UPPER(status) = 'ACTIVE' THEN 1 ELSE 0 END) AS active,
      SUM(CASE WHEN UPPER(status) <> 'ACTIVE'
        AND UPPER(status) <> 'DELETED' THEN 1 ELSE 0 END) AS inactive
    FROM wp_members
    WHERE UPPER(status) <> 'DELETED'
  `).first();

  return {
    success: true,
    posts: {
      total: Number(posts?.total || 0),
      pending: Number(posts?.pending || 0),
      approved: Number(posts?.approved || 0),
      rejected: Number(posts?.rejected || 0)
    },
    reports: {
      open: Number(reports?.total || 0)
    },
    members: {
      total: Number(members?.total || 0),
      active: Number(members?.active || 0),
      inactive: Number(members?.inactive || 0)
    }
  };
}

async function socialAdminListPosts(db, session, url) {
  requireStaff(session);

  const status = clean(
    url.searchParams.get("status") || "PENDING",
    20
  ).toUpperCase();

  if (!["PENDING", "APPROVED", "REJECTED", "ALL"].includes(status)) {
    fail(400, "Invalid social post status.");
  }

  const limitValue = Number(url.searchParams.get("limit") || 25);
  const limit = Math.max(1, Math.min(50, limitValue || 25));

  const before = clean(url.searchParams.get("before"), 80);

  let result;

  if (status === "ALL") {
    if (before) {
      result = await db.prepare(`
        SELECT
          p.id, p.member_id, m.full_name, m.phone,
          p.content, p.media_id, p.status,
          p.created_at, p.moderated_at,
          p.moderation_note,
          (
            SELECT COUNT(*) FROM wp_social_reports r
            WHERE r.post_id = p.id AND r.status = 'OPEN'
          ) AS report_count
        FROM wp_social_posts p
        LEFT JOIN wp_members m ON m.id = p.member_id
        WHERE p.created_at < ?
        ORDER BY p.created_at DESC
        LIMIT ?
      `).bind(before, limit).all();
    } else {
      result = await db.prepare(`
        SELECT
          p.id, p.member_id, m.full_name, m.phone,
          p.content, p.media_id, p.status,
          p.created_at, p.moderated_at,
          p.moderation_note,
          (
            SELECT COUNT(*) FROM wp_social_reports r
            WHERE r.post_id = p.id AND r.status = 'OPEN'
          ) AS report_count
        FROM wp_social_posts p
        LEFT JOIN wp_members m ON m.id = p.member_id
        ORDER BY p.created_at DESC
        LIMIT ?
      `).bind(limit).all();
    }
  } else {
    if (before) {
      result = await db.prepare(`
        SELECT
          p.id, p.member_id, m.full_name, m.phone,
          p.content, p.media_id, p.status,
          p.created_at, p.moderated_at,
          p.moderation_note,
          (
            SELECT COUNT(*) FROM wp_social_reports r
            WHERE r.post_id = p.id AND r.status = 'OPEN'
          ) AS report_count
        FROM wp_social_posts p
        LEFT JOIN wp_members m ON m.id = p.member_id
        WHERE p.status = ? AND p.created_at < ?
        ORDER BY p.created_at DESC
        LIMIT ?
      `).bind(status, before, limit).all();
    } else {
      result = await db.prepare(`
        SELECT
          p.id, p.member_id, m.full_name, m.phone,
          p.content, p.media_id, p.status,
          p.created_at, p.moderated_at,
          p.moderation_note,
          (
            SELECT COUNT(*) FROM wp_social_reports r
            WHERE r.post_id = p.id AND r.status = 'OPEN'
          ) AS report_count
        FROM wp_social_posts p
        LEFT JOIN wp_members m ON m.id = p.member_id
        WHERE p.status = ?
        ORDER BY p.created_at DESC
        LIMIT ?
      `).bind(status, limit).all();
    }
  }

  return {
    success: true,
    posts: result.results || [],
    limit
  };
}

async function socialAdminDecidePost(db, session, body) {
  requireStaff(session);

  const postId = clean(body.post_id, 100);
  const decision = clean(body.decision, 20).toUpperCase();
  const note = clean(body.note, 500);

  if (!postId) fail(400, "Post ID is required.");

  if (!["APPROVED", "REJECTED"].includes(decision)) {
    fail(400, "Choose APPROVED or REJECTED.");
  }

  const post = await db.prepare(`
    SELECT id, member_id, status
    FROM wp_social_posts
    WHERE id = ?
    LIMIT 1
  `).bind(postId).first();

  if (!post) fail(404, "Social post not found.");

  await db.prepare(`
    UPDATE wp_social_posts
    SET status = ?,
        moderated_by = ?,
        moderated_at = datetime('now'),
        moderation_note = ?,
        updated_at = datetime('now')
    WHERE id = ?
  `).bind(
    decision,
    session.role,
    note,
    postId
  ).run();

  await socialNotify(
    db,
    post.member_id,
    "post_moderation",
    decision === "APPROVED" ? "Post approved" : "Post not approved",
    decision === "APPROVED"
      ? "Your social post has been approved."
      : "Your social post was not approved.",
    postId
  );

  return {
    success: true,
    post_id: postId,
    status: decision
  };
}

async function socialReportPost(db, session, postId, body) {
  const memberId = await socialMemberId(session);

  const post = await db.prepare(`
    SELECT id FROM wp_social_posts
    WHERE id = ? AND status = 'APPROVED'
    LIMIT 1
  `).bind(postId).first();

  if (!post) fail(404, "Visible social post not found.");

  const reason = clean(body.reason, 100);
  const details = clean(body.details, 1000);

  if (!reason) fail(400, "A report reason is required.");

  const existing = await db.prepare(`
    SELECT id FROM wp_social_reports
    WHERE post_id = ?
      AND reporter_id = ?
      AND status = 'OPEN'
    LIMIT 1
  `).bind(postId, memberId).first();

  if (existing) {
    fail(409, "You have already reported this post.");
  }

  const reportId = socialId();

  await db.prepare(`
    INSERT INTO wp_social_reports
      (
        id, post_id, reporter_id, reason,
        details, status, created_at
      )
    VALUES (?, ?, ?, ?, ?, 'OPEN', datetime('now'))
  `).bind(
    reportId,
    postId,
    memberId,
    reason,
    details
  ).run();

  return {
    success: true,
    report_id: reportId
  };
}

async function socialAdminListReports(db, session, url) {
  requireStaff(session);

  const limitValue = Number(url.searchParams.get("limit") || 25);
  const limit = Math.max(1, Math.min(50, limitValue || 25));

  const result = await db.prepare(`
    SELECT
      r.id AS report_id,
      r.post_id,
      r.reporter_id,
      reporter.full_name AS reporter_name,
      r.reason,
      r.details,
      r.status,
      r.created_at,
      p.content AS post_content,
      p.member_id AS post_owner_id,
      owner.full_name AS post_owner_name,
      p.status AS post_status
    FROM wp_social_reports r
    LEFT JOIN wp_social_posts p ON p.id = r.post_id
    LEFT JOIN wp_members reporter ON reporter.id = r.reporter_id
    LEFT JOIN wp_members owner ON owner.id = p.member_id
    WHERE r.status = 'OPEN'
    ORDER BY r.created_at DESC
    LIMIT ?
  `).bind(limit).all();

  return {
    success: true,
    reports: result.results || []
  };
}

async function socialAdminDecideReport(db, session, body) {
  requireStaff(session);

  const reportId = clean(body.report_id, 100);
  const decision = clean(body.decision, 20).toUpperCase();
  const note = clean(body.note, 500);

  if (!reportId) fail(400, "Report ID is required.");

  if (!["RESOLVED", "DISMISSED", "REMOVE_POST"].includes(decision)) {
    fail(400, "Invalid report decision.");
  }

  const report = await db.prepare(`
    SELECT id, post_id
    FROM wp_social_reports
    WHERE id = ? AND status = 'OPEN'
    LIMIT 1
  `).bind(reportId).first();

  if (!report) fail(404, "Open report not found.");

  if (decision === "REMOVE_POST") {
    await db.prepare(`
      UPDATE wp_social_posts
      SET status = 'REJECTED',
          moderated_by = ?,
          moderated_at = datetime('now'),
          moderation_note = ?,
          updated_at = datetime('now')
      WHERE id = ?
    `).bind(session.role, note || "Removed after content report.", report.post_id).run();
  }

  await db.prepare(`
    UPDATE wp_social_reports
    SET status = ?,
        reviewed_by = ?,
        reviewed_at = datetime('now'),
        review_note = ?
    WHERE id = ?
  `).bind(
    decision === "REMOVE_POST" ? "RESOLVED" : decision,
    session.role,
    note,
    reportId
  ).run();

  return {
    success: true,
    report_id: reportId,
    decision
  };
}

/* END SOCIAL STAFF MODERATION */
/* =========================================================
   SOCIAL FEED
   ========================================================= */
/* CREATE POST */
async function socialCreatePost(db, session, body) {
  const memberId = await socialMemberId(session);
  const content = socialText(body.content, 5000);

  const mediaId = body.media_id
    ? socialText(body.media_id, 100)
    : null;

  if (!content && !mediaId) {
    throw new Error("Write something or attach media before publishing.");
  }

  if (mediaId) {
    const media = await db.prepare(`
      SELECT id, member_id
      FROM wp_social_media
      WHERE id = ?
      LIMIT 1
    `).bind(mediaId).first();

    if (!media || String(media.member_id) !== memberId) {
      throw new Error("The attached media is invalid or does not belong to you.");
    }
  }

  const postId = socialId();

    await db.prepare(`
    INSERT INTO wp_social_posts
      (
        id, member_id, content, media_id,
        created_at, updated_at, status
      )VALUES (?, ?, ?, ?, datetime('now'), datetime('now'), 'APPROVED')
  `).bind(postId, memberId, content, mediaId).run();
   
  return {
    success: true,
    post_id: postId
  };
}

/* READ SOCIAL FEED */

async function socialListFeed(db, session, url) {
  await socialMemberId(session);

  const limitValue = Number(url.searchParams.get("limit") || 30);
  const limit = Math.max(1, Math.min(50, limitValue || 30));

  const before = url.searchParams.get("before");

  let result;

  if (before) {
    result = await db.prepare(`
      SELECT
        p.id,
        p.member_id,
        m.full_name,
        p.content,
        p.media_id,
        p.created_at,
        (
          SELECT COUNT(*)
          FROM wp_social_comments c
          WHERE c.post_id = p.id
        ) AS comment_count,
        (
          SELECT COUNT(*)
          FROM wp_social_reactions r
          WHERE r.post_id = p.id
        ) AS reaction_count
      FROM wp_social_posts p
      INNER JOIN wp_members m
        ON m.id = p.member_id
          WHERE p.status = 'APPROVED'
        AND p.created_at < ?
      ORDER BY p.created_at DESC
      LIMIT ?
    `).bind(before, limit).all();
  } else {
    result = await db.prepare(`
      SELECT
        p.id,
        p.member_id,
        m.full_name,
        p.content,
        p.media_id,
        p.created_at,
        (
          SELECT COUNT(*)
          FROM wp_social_comments c
          WHERE c.post_id = p.id
        ) AS comment_count,
        (
          SELECT COUNT(*)
          FROM wp_social_reactions r
          WHERE r.post_id = p.id
        ) AS reaction_count
      FROM wp_social_posts p
      INNER JOIN wp_members m
        ON m.id = p.member_id
      WHERE p.status = 'APPROVED'
      ORDER BY p.created_at DESC
      LIMIT ?
    `).bind(limit).all();
  }

  return {
    success: true,
    posts: result.results || []
  };
}

/* ADD COMMENT */
async function socialAddComment(db, session, postId, body) {
  const memberId = await socialMemberId(session);
  const content = socialText(body.content, 2000);

  if (!content) {
    throw new Error("Comment cannot be empty.");
  }

  const post = await socialGetPost(db, postId);

  if (!post) {
    throw new Error("Post not found.");
  }

  const commentId = socialId();

  await db.prepare(`
    INSERT INTO wp_social_comments
      (id, post_id, member_id, comment, content, created_at)
    VALUES (?, ?, ?, ?, ?, datetime('now'))
  `).bind(
    commentId,
    postId,
    memberId,
    content,
    content
  ).run();

  if (String(post.member_id) !== memberId) {
    await socialNotify(
      db,
      post.member_id,
      "post_comment",
      "New comment",
      "Someone commented on your post.",
      postId
    );
  }

  return {
    success: true,
    comment_id: commentId
  };
}

/* LIST COMMENTS */

async function socialListComments(db, session, postId) {
  await socialMemberId(session);

  const post = await socialGetPost(db, postId);

  if (!post) {
    throw new Error("Post not found.");
  }

  const result = await db.prepare(`
    SELECT
      c.id,
      c.post_id,
      c.member_id,
      m.full_name,
      c.content,
      c.created_at
    FROM wp_social_comments c
    INNER JOIN wp_members m
      ON m.id = c.member_id
    WHERE c.post_id = ?
    ORDER BY c.created_at ASC
    LIMIT 200
  `).bind(postId).all();

  return {
    success: true,
    comments: result.results || []
  };
}

/* REACT TO POST */

async function socialReactToPost(db, session, postId, body) {
  const memberId = await socialMemberId(session);

  const reaction = socialText(body.reaction, 20).toLowerCase();

  const allowed = ["like", "love", "haha", "support"];

  if (!allowed.includes(reaction)) {
    throw new Error("Invalid reaction. Use like, love, haha or support.");
  }

  const post = await socialGetPost(db, postId);

  if (!post) {
    throw new Error("Post not found.");
  }

  await db.prepare(`
    INSERT INTO wp_social_reactions
      (post_id, member_id, reaction, created_at)
    VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(post_id, member_id)
    DO UPDATE SET
      reaction = excluded.reaction,
      created_at = datetime('now')
  `).bind(
    postId,
    memberId,
    reaction
  ).run();

  if (String(post.member_id) !== memberId) {
    await socialNotify(
      db,
      post.member_id,
      "post_reaction",
      "New reaction",
      "Someone reacted to your post.",
      postId
    );
  }

  return {
    success: true,
    reaction
  };
}

/* REMOVE REACTION */

async function socialRemoveReaction(db, session, postId) {
  const memberId = await socialMemberId(session);

  await db.prepare(`
    DELETE FROM wp_social_reactions
    WHERE post_id = ?
      AND member_id = ?
  `).bind(postId, memberId).run();

  return {
    success: true,
    message: "Reaction removed."
  };
}

/* LIST REACTIONS */

async function socialListReactions(db, session, postId) {
  await socialMemberId(session);

  const post = await socialGetPost(db, postId);

  if (!post) {
    throw new Error("Post not found.");
  }

  const result = await db.prepare(`
    SELECT
      r.member_id,
      m.full_name,
      r.reaction,
      r.created_at
    FROM wp_social_reactions r
    INNER JOIN wp_members m
      ON m.id = r.member_id
    WHERE r.post_id = ?
    ORDER BY r.created_at DESC
    LIMIT 200
  `).bind(postId).all();

  return {
    success: true,
    reactions: result.results || []
  };
}

/* DELETE OWN POST */

async function socialDeletePost(db, session, postId) {
  const memberId = await socialMemberId(session);

  const post = await socialGetPost(db, postId);

  if (!post) {
    throw new Error("Post not found.");
  }

  if (String(post.member_id) !== memberId) {
    throw new Error("You can only delete your own post.");
  }

  await db.batch([
    db.prepare(`
      DELETE FROM wp_social_comments
      WHERE post_id = ?
    `).bind(postId),

    db.prepare(`
      DELETE FROM wp_social_reactions
      WHERE post_id = ?
    `).bind(postId),

    db.prepare(`
      DELETE FROM wp_social_posts
      WHERE id = ?
        AND member_id = ?
    `).bind(postId, memberId)
  ]);

  return {
    success: true,
    message: "Post deleted."
  };
}

/* =========================================================
   END OF PART 2
   ========================================================= */
/* =========================================================
   PART 3 — MEDIA, CALL SIGNALING AND NOTIFICATIONS
   ========================================================= */
/* =========================================================
   CLOUDINARY SOCIAL MEDIA — NO R2
   ========================================================= */

const SOCIAL_MEDIA_LIMITS = {
  image: 8 * 1024 * 1024,
  video: 30 * 1024 * 1024,
  audio: 15 * 1024 * 1024
};

function socialMediaType(contentType) {
  const type = String(contentType || "")
    .split(";")[0].trim().toLowerCase();

  if (["image/jpeg", "image/png", "image/webp", "image/gif"].includes(type)) {
    return {
      type,
      category: "image",
      resourceType: "image",
      limit: SOCIAL_MEDIA_LIMITS.image
    };
  }

  if (["video/mp4", "video/webm", "video/quicktime"].includes(type)) {
    return {
      type,
      category: "video",
      resourceType: "video",
      limit: SOCIAL_MEDIA_LIMITS.video
    };
  }

  if ([
    "audio/mpeg", "audio/mp4", "audio/aac",
    "audio/ogg", "audio/webm", "audio/wav", "audio/x-wav"
  ].includes(type)) {
    return {
      type,
      category: "audio",
      resourceType: "video",
      limit: SOCIAL_MEDIA_LIMITS.audio
    };
  }

  return null;
}

/* REGISTER AN ALREADY-UPLOADED CLOUDINARY ASSET */
async function socialUploadMedia(env, session, data) {
  const memberId = await socialMemberId(session);
  const contentType = clean(
    data.content_type || data.contentType,
    100
  ).toLowerCase();

  const info = socialMediaType(contentType);

  if (!info) {
    throw new Error("Unsupported media format.");
  }

  const secureUrl = clean(data.secure_url || data.secureUrl, 1500);
  const publicId = clean(data.public_id || data.publicId, 500);
  const resourceType = clean(
    data.resource_type || data.resourceType,
    20
  );
  const format = clean(data.format, 20).toLowerCase();
  const size = Number(data.bytes || data.size || 0);

  let parsedUrl;

  try {
    parsedUrl = new URL(secureUrl);
  } catch {
    throw new Error("Invalid Cloudinary URL.");
  }

  const expectedPath =
    new RegExp("^/ebz51vd6/" + info.resourceType + "/upload/");

  if (
    parsedUrl.protocol !== "https:" ||
    parsedUrl.hostname !== "res.cloudinary.com" ||
    !expectedPath.test(parsedUrl.pathname) ||
    !publicId ||
    resourceType !== info.resourceType ||
    !format ||
    !Number.isSafeInteger(size) ||
    size <= 0 ||
    size > info.limit
  ) {
    throw new Error("Invalid Cloudinary upload information.");
  }

  const mediaId = socialId();

  await env.DB.prepare(`
    INSERT INTO wp_social_media
      (
        id, member_id, object_key, content_type,
        file_size, media_type, category, size,
        secure_url, public_id, resource_type, format,
        created_at
      )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
  `).bind(
    mediaId,
    memberId,
    publicId,
    info.type,
    size,
    info.category,
    info.category,
    size,
    secureUrl,
    publicId,
    resourceType,
    format
  ).run();

  return {
    success: true,
    media: {
      id: mediaId,
      category: info.category,
      content_type: info.type,
      size,
      secure_url: secureUrl,
      format
    }
  };
}

/* CHECK WHETHER A MEMBER CAN VIEW MEDIA */

async function socialCanAccessMedia(db, media, memberId) {
  if (String(media.member_id) === String(memberId)) {
    return true;
  }

  const post = await db.prepare(`
    SELECT p.id
    FROM wp_social_posts p
    WHERE p.media_id = ?
      AND (
        p.member_id = ?
        OR p.id IN (
          SELECT c.post_id
          FROM wp_social_comments c
          WHERE c.member_id = ?
        )
      )
    LIMIT 1
  `).bind(media.id, memberId, memberId).first();

  if (post) return true;

  const groupMessage = await db.prepare(`
    SELECT gm.id
    FROM wp_social_group_messages gm
    INNER JOIN wp_social_group_members gmem
      ON gmem.group_id = gm.group_id
    WHERE gm.media_id = ?
      AND gmem.member_id = ?
    LIMIT 1
  `).bind(media.id, memberId).first();

  if (groupMessage) return true;

  const activeStory = await db.prepare(`
    SELECT id
    FROM wp_social_stories
    WHERE media_id = ?
      AND expires_at > datetime('now')
    LIMIT 1
  `).bind(media.id).first();

  return !!activeStory;
}

/* VIEW CLOUDINARY MEDIA */

async function socialGetMedia(request, env, session, mediaId) {
  const memberId = await socialMemberId(session);

  const media = await env.DB.prepare(`
    SELECT *
    FROM wp_social_media
    WHERE id = ?
    LIMIT 1
  `).bind(mediaId).first();

  if (!media) {
    throw new Error("Media not found.");
  }

  const allowed = await socialCanAccessMedia(
    env.DB,
    media,
    memberId
  );

  if (!allowed) {
    throw new Error("You are not allowed to access this media.");
  }

  if (!media.secure_url) {
    throw new Error("Cloudinary media URL is missing.");
  }

  return new Response(null, {
    status: 302,
    headers: {
      "Location": media.secure_url,
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

/* DELETE OWN CLOUDINARY MEDIA */

async function socialDeleteMedia(env, session, mediaId) {
  const memberId = await socialMemberId(session);

  const media = await env.DB.prepare(`
    SELECT *
    FROM wp_social_media
    WHERE id = ?
    LIMIT 1
  `).bind(mediaId).first();

  if (!media) {
    throw new Error("Media not found.");
  }

  if (String(media.member_id) !== String(memberId)) {
    throw new Error("You can only delete media you uploaded.");
  }

  const usedInPost = await env.DB.prepare(`
    SELECT id FROM wp_social_posts
    WHERE media_id = ? LIMIT 1
  `).bind(mediaId).first();

  const usedInMessage = await env.DB.prepare(`
    SELECT id FROM wp_social_group_messages
    WHERE media_id = ? LIMIT 1
  `).bind(mediaId).first();

  const usedInStory = await env.DB.prepare(`
    SELECT id FROM wp_social_stories
    WHERE media_id = ? LIMIT 1
  `).bind(mediaId).first();

  if (usedInPost || usedInMessage || usedInStory) {
    throw new Error(
      "This media is attached to published content and cannot be deleted yet."
    );
  }

  if (!env.CLOUDINARY_API_KEY || !env.CLOUDINARY_API_SECRET) {
    throw new Error(
      "Cloudinary deletion is not configured. Add the Cloudinary API secrets to the Worker."
    );
  }

  const timestamp = Math.floor(Date.now() / 1000);

  const signatureText =
    "public_id=" + media.public_id +
    "&timestamp=" + timestamp +
    env.CLOUDINARY_API_SECRET;

  const digest = await crypto.subtle.digest(
    "SHA-1",
    new TextEncoder().encode(signatureText)
  );

  const signature = Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");

  const form = new URLSearchParams({
    public_id: media.public_id,
    timestamp: String(timestamp),
    api_key: env.CLOUDINARY_API_KEY,
    signature
  });

  const resourceType = media.resource_type || "image";

  const response = await fetch(
    "https://api.cloudinary.com/v1_1/ebz51vd6/" +
      resourceType + "/destroy",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: form
    }
  );

  const result = await response.json();

  if (
    !response.ok ||
    !["ok", "not found"].includes(result.result)
  ) {
    throw new Error("Cloudinary could not delete this media.");
  }

  await env.DB.prepare(`
    DELETE FROM wp_social_media
    WHERE id = ? AND member_id = ?
  `).bind(mediaId, memberId).run();

  return {
    success: true,
    message: "Media deleted."
  };
}

/* END CLOUDINARY SOCIAL MEDIA */

/* =========================================================
   WEBRTC CALL SESSION TABLE
   ========================================================= */

async function ensureSocialCallTables(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS wp_social_calls (
      id TEXT PRIMARY KEY,
      caller_id TEXT NOT NULL,
      receiver_id TEXT NOT NULL,
      call_type TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ringing',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    )
  `).run();

  await db.prepare(`
    CREATE INDEX IF NOT EXISTS idx_wp_social_calls_receiver
    ON wp_social_calls(receiver_id, status, created_at)
  `).run();

  await db.prepare(`
    CREATE INDEX IF NOT EXISTS idx_wp_social_calls_caller
    ON wp_social_calls(caller_id, created_at)
  `).run();
}

/* =========================================================
   START VOICE / VIDEO CALL
   ========================================================= */

async function socialStartCall(db, session, body) {
  const callerId = await socialMemberId(session);
  const receiverId = socialText(body.receiver_id, 100);
  const callType = socialText(body.call_type, 20).toLowerCase();

  if (!receiverId || receiverId === callerId) {
    throw new Error("Choose another registered member.");
  }

  if (!["audio", "video"].includes(callType)) {
    throw new Error("Call type must be audio or video.");
  }

  await requireExistingSocialMember(db, receiverId);

  const callId = socialId();

  await db.prepare(`
    INSERT INTO wp_social_calls
      (id, caller_id, receiver_id, call_type, status, created_at, updated_at)
    VALUES (?, ?, ?, ?, 'ringing', datetime('now'), datetime('now'))
  `).bind(
    callId,
    callerId,
    receiverId,
    callType
  ).run();

  await socialNotify(
    db,
    receiverId,
    "incoming_call",
    "Incoming " + callType + " call",
    "You have an incoming call.",
    callId
  );

  return {
    success: true,
    call: {
      id: callId,
      caller_id: callerId,
      receiver_id: receiverId,
      call_type: callType,
      status: "ringing"
    }
  };
}

/* =========================================================
   VERIFY CALL PARTICIPANT
   ========================================================= */

async function socialGetCall(db, callId, memberId) {
  const call = await db.prepare(`
    SELECT *
    FROM wp_social_calls
    WHERE id = ?
      AND (
        caller_id = ?
        OR receiver_id = ?
      )
    LIMIT 1
  `).bind(
    callId,
    memberId,
    memberId
  ).first();

  if (!call) {
    throw new Error("Call not found or access denied.");
  }

  return call;
}


/* =========================================================
   SEND WEBRTC SIGNAL
   ========================================================= */

async function socialSendCallSignal(db, session, callId, body) {
  const senderId = await socialMemberId(session);

  const call = await socialGetCall(db, callId, senderId);

  if (call.status === "ended" || call.status === "rejected") {
    throw new Error("This call has already ended.");
  }

  const signalType = socialText(body.signal_type, 30).toLowerCase();

  const allowedTypes = [
    "offer",
    "answer",
    "ice-candidate",
    "hangup",
    "reject"
  ];

  if (!allowedTypes.includes(signalType)) {
    throw new Error("Invalid call signal type.");
  }

  let signalData = body.signal_data;

  if (
    signalType === "offer" ||
    signalType === "answer" ||
    signalType === "ice-candidate"
  ) {
    if (
      signalData === undefined ||
      signalData === null ||
      typeof signalData !== "object"
    ) {
      throw new Error("Valid WebRTC signal data is required.");
    }

    const serialized = JSON.stringify(signalData);

    if (serialized.length > 20000) {
      throw new Error("Call signal is too large.");
    }
  } else {
    signalData = {};
  }

  const receiverId =
    senderId === String(call.caller_id)
      ? String(call.receiver_id)
      : String(call.caller_id);

  const signalId = socialId();

  await db.prepare(`
    INSERT INTO wp_social_call_signals
      (id, call_id, sender_id, receiver_id, signal_type, signal_data, created_at)
    VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
  `).bind(
    signalId,
    callId,
    senderId,
    receiverId,
    signalType,
    JSON.stringify(signalData)
  ).run();

  if (signalType === "hangup" || signalType === "reject") {
    await db.prepare(`
      UPDATE wp_social_calls
      SET status = ?,
          updated_at = datetime('now')
      WHERE id = ?
    `).bind(
      signalType === "reject" ? "rejected" : "ended",
      callId
    ).run();
  } else if (signalType === "answer") {
    await db.prepare(`
      UPDATE wp_social_calls
      SET status = 'active',
          updated_at = datetime('now')
      WHERE id = ?
    `).bind(callId).run();
  }

  await socialNotify(
    db,
    receiverId,
    "call_signal",
    "Call activity",
    "New call activity is available.",
    callId
  );

  return {
    success: true,
    signal_id: signalId
  };
}

/* =========================================================
   READ CALL SIGNALS
   ========================================================= */

async function socialListCallSignals(db, session, callId, url) {
  const memberId = await socialMemberId(session);

  await socialGetCall(db, callId, memberId);

  const after = url.searchParams.get("after");

  let result;

  if (after) {
    result = await db.prepare(`
      SELECT
        id,
        call_id,
        sender_id,
        receiver_id,
        signal_type,
        signal_data,
        created_at
      FROM wp_social_call_signals
      WHERE call_id = ?
        AND receiver_id = ?
        AND created_at > ?
      ORDER BY created_at ASC
      LIMIT 100
    `).bind(
      callId,
      memberId,
      after
    ).all();
  } else {
    result = await db.prepare(`
      SELECT
        id,
        call_id,
        sender_id,
        receiver_id,
        signal_type,
        signal_data,
        created_at
      FROM wp_social_call_signals
      WHERE call_id = ?
        AND receiver_id = ?
      ORDER BY created_at ASC
      LIMIT 100
    `).bind(
      callId,
      memberId
    ).all();
  }

  return {
    success: true,
    signals: (result.results || []).map(signal => ({
      ...signal,
      signal_data: JSON.parse(signal.signal_data || "{}")
    }))
  };
}

/* =========================================================
   LIST INCOMING CALLS
   ========================================================= */

async function socialIncomingCalls(db, session) {
  const memberId = await socialMemberId(session);

  const result = await db.prepare(`
    SELECT
      c.id,
      c.caller_id,
      m.full_name AS caller_name,
      c.call_type,
      c.status,
      c.created_at
    FROM wp_social_calls c
    INNER JOIN wp_members m
      ON m.id = c.caller_id
    WHERE c.receiver_id = ?
      AND c.status = 'ringing'
    ORDER BY c.created_at DESC
    LIMIT 30
  `).bind(memberId).all();

  return {
    success: true,
    calls: result.results || []
  };
}

/* =========================================================
   NOTIFICATIONS
   ========================================================= */

async function socialListNotifications(db, session, url) {
  const memberId = await socialMemberId(session);

  const limitValue = Number(url.searchParams.get("limit") || 30);
  const limit = Math.max(1, Math.min(100, limitValue || 30));

  const result = await db.prepare(`
    SELECT
      id,
      type,
      title,
      message,
      reference_id,
      is_read,
      created_at
    FROM wp_social_notifications
    WHERE member_id = ?
    ORDER BY created_at DESC
    LIMIT ?
  `).bind(memberId, limit).all();

  const unread = await db.prepare(`
    SELECT COUNT(*) AS total
    FROM wp_social_notifications
    WHERE member_id = ?
      AND is_read = 0
  `).bind(memberId).first();

  return {
    success: true,
    unread_count: Number(unread?.total || 0),
    notifications: result.results || []
  };
}

/* MARK ONE NOTIFICATION AS READ */

async function socialMarkNotificationRead(db, session, notificationId) {
  const memberId = await socialMemberId(session);

  const result = await db.prepare(`
    UPDATE wp_social_notifications
    SET is_read = 1
    WHERE id = ?
      AND member_id = ?
  `).bind(
    notificationId,
    memberId
  ).run();

  return {
    success: true,
    updated: Number(result.meta?.changes || 0)
  };
}

/* MARK ALL NOTIFICATIONS AS READ */

async function socialMarkAllNotificationsRead(db, session) {
  const memberId = await socialMemberId(session);

  await db.prepare(`
    UPDATE wp_social_notifications
    SET is_read = 1
    WHERE member_id = ?
      AND is_read = 0
  `).bind(memberId).run();

  return {
    success: true,
    message: "All notifications marked as read."
  };
}

/* =========================================================
   END OF PART 3
   ========================================================= */

/* =========================================================
   WAKAÛNDŪ LIVE — APPROVED BROADCASTER SYSTEM
   Add above: async function handle(request, env)
   ========================================================= */
async function ensureWakaunduLiveTables(db) {
  const statements = [
    `CREATE TABLE IF NOT EXISTS wp_live_broadcaster_applications (
      id TEXT PRIMARY KEY,
      member_id TEXT NOT NULL UNIQUE,
      reason TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      reviewed_by TEXT,
      review_note TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      reviewed_at TEXT
    )`,
    `CREATE INDEX IF NOT EXISTS idx_live_applications_status
      ON wp_live_broadcaster_applications(status, created_at)`,
    `CREATE TABLE IF NOT EXISTS wp_live_shows (
      id TEXT PRIMARY KEY,
      host_id TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'live',
      provider TEXT NOT NULL DEFAULT 'pending_configuration',
      playback_url TEXT,
      started_at TEXT NOT NULL DEFAULT (datetime('now')),
      ended_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`,
    `CREATE INDEX IF NOT EXISTS idx_live_shows_status
      ON wp_live_shows(status, started_at)`,
    `CREATE TABLE IF NOT EXISTS wp_live_signals (
      id TEXT PRIMARY KEY,
      show_id TEXT NOT NULL,
      from_member TEXT NOT NULL,
      to_member TEXT NOT NULL,
      signal_type TEXT NOT NULL,
      signal_data TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_live_signals_recipient
      ON wp_live_signals(show_id, to_member, created_at)`
  ];

  for (const sql of statements) {
    await db.prepare(sql).run();
  }
}
/* MEMBER IDENTITY */

async function liveMemberId(session) {
  requireSocialMember(session);
  return String(await socialMemberId(session));
}

/* APPLY TO BECOME A BROADCASTER */

async function liveApply(db, session, body) {
  const memberId = await liveMemberId(session);
  const reason = String(body.reason || "").trim().slice(0, 1000);

  const existing = await db.prepare(`
    SELECT id, status
    FROM wp_live_broadcaster_applications
    WHERE member_id = ?
    LIMIT 1
  `).bind(memberId).first();

  if (existing && existing.status === "approved") {
    return {
      success: true,
      status: "approved",
      message: "You are already an approved broadcaster."
    };
  }

  if (existing && existing.status === "pending") {
    return {
      success: true,
      status: "pending",
      message: "Your application is already awaiting review."
    };
  }

  const id = crypto.randomUUID();

  await db.prepare(`
    INSERT INTO wp_live_broadcaster_applications (
      id, member_id, reason, status, created_at
    )
    VALUES (?, ?, ?, 'pending', datetime('now'))
    ON CONFLICT(member_id) DO UPDATE SET
      id = excluded.id,
      reason = excluded.reason,
      status = 'pending',
      reviewed_by = NULL,
      review_note = '',
      created_at = datetime('now'),
      reviewed_at = NULL
  `).bind(id, memberId, reason).run();

  return {
    success: true,
    status: "pending",
    message: "Your application has been submitted for CEO/MD review."
  };
}

/* CHECK OWN BROADCASTER STATUS */

async function liveMyStatus(db, session) {
  const memberId = await liveMemberId(session);

  const application = await db.prepare(`
    SELECT id, reason, status, review_note, created_at, reviewed_at
    FROM wp_live_broadcaster_applications
    WHERE member_id = ?
    LIMIT 1
  `).bind(memberId).first();

  const activeShow = await db.prepare(`
    SELECT id, title, description, status, started_at
    FROM wp_live_shows
    WHERE host_id = ? AND status = 'live'
    ORDER BY started_at DESC
    LIMIT 1
  `).bind(memberId).first();

  return {
    success: true,
    broadcaster_status: application?.status || "not_applied",
    application: application || null,
    active_show: activeShow || null
  };
}

/* STAFF — LIST APPLICATIONS */

async function liveStaffApplications(db, session, url) {
  requireStaff(session);

  const requestedStatus = url.searchParams.get("status");
  const status = [
    "pending",
    "approved",
    "rejected",
    "suspended"
  ].includes(requestedStatus) ? requestedStatus : "pending";

  const result = await db.prepare(`
    SELECT
      a.id,
      a.member_id,
      a.reason,
      a.status,
      a.review_note,
      a.created_at,
      a.reviewed_at,
      m.full_name,
      m.phone
    FROM wp_live_broadcaster_applications a
    LEFT JOIN wp_members m ON m.id = a.member_id
    WHERE a.status = ?
    ORDER BY a.created_at ASC
    LIMIT 200
  `).bind(status).all();

  return {
    success: true,
    applications: result.results || []
  };
}

/* STAFF — APPROVE, REJECT OR SUSPEND */

async function liveReviewApplication(
  db,
  session,
  applicationId,
  body
) {
  requireStaff(session);

  const decision = String(body.decision || "").toLowerCase();

  if (!["approve", "reject", "suspend"].includes(decision)) {
    fail(400, "Decision must be approve, reject or suspend.");
  }

  const status = decision === "approve"
    ? "approved"
    : decision === "reject"
      ? "rejected"
      : "suspended";

  const note = String(body.note || "").trim().slice(0, 500);

  const application = await db.prepare(`
    SELECT id, member_id
    FROM wp_live_broadcaster_applications
    WHERE id = ?
    LIMIT 1
  `).bind(applicationId).first();

  if (!application) {
    fail(404, "Broadcaster application not found.");
  }

  await db.prepare(`
    UPDATE wp_live_broadcaster_applications
    SET
      status = ?,
      reviewed_by = ?,
      review_note = ?,
      reviewed_at = datetime('now')
    WHERE id = ?
  `).bind(
    status,
    String(session.id || session.user_id || "staff"),
    note,
    applicationId
  ).run();

  if (status !== "approved") {
    await db.prepare(`
      UPDATE wp_live_shows
      SET status = 'ended',
          ended_at = datetime('now')
      WHERE host_id = ?
        AND status = 'live'
    `).bind(application.member_id).run();
  }

  await createSocialNotification(
    db,
    application.member_id,
    null,
    "live_broadcaster_review",
    applicationId,
    "Your Wakaûndū Live broadcaster application was " +
      status + (note ? ": " + note : ".")
  );

  return {
    success: true,
    status,
    message: "Broadcaster application " + status + "."
  };
}

/* START A LIVE SHOW — APPROVED MEMBERS ONLY */

async function liveStartShow(db, session, body) {
  const memberId = await liveMemberId(session);

  const approval = await db.prepare(`
    SELECT status
    FROM wp_live_broadcaster_applications
    WHERE member_id = ?
    LIMIT 1
  `).bind(memberId).first();

  if (!approval || approval.status !== "approved") {
    fail(
      403,
      "Only CEO/MD-approved broadcasters can start a live show."
    );
  }

  const existing = await db.prepare(`
    SELECT id
    FROM wp_live_shows
    WHERE host_id = ? AND status = 'live'
    LIMIT 1
  `).bind(memberId).first();

  if (existing) {
    fail(409, "You already have an active live show.");
  }

  const title = String(body.title || "").trim().slice(0, 120);

  if (!title) {
    fail(400, "Enter a title for your live show.");
  }

  const description = String(body.description || "")
    .trim()
    .slice(0, 1000);

  const id = crypto.randomUUID();

  await db.prepare(`
    INSERT INTO wp_live_shows (
      id,
      host_id,
      title,
      description,
      status,
      provider,
      started_at,
      created_at
    )
    VALUES (
      ?, ?, ?, ?, 'live',
      'webrtc_mesh',
      datetime('now'),
      datetime('now')
    )
  `).bind(
    id,
    memberId,
    title,
    description
  ).run();

  return {
    success: true,
    show: {
      id,
      host_id: memberId,
      title,
      description,
      status: "live",
      started_at: new Date().toISOString()
    },
    message:
      "Live show created. Start your camera and microphone to broadcast."
  };
}

/* LIST ACTIVE SHOWS */

async function liveListShows(db, session) {
  await liveMemberId(session);

  const result = await db.prepare(`
    SELECT
      s.id,
      s.host_id,
      s.title,
      s.description,
      s.status,
      s.playback_url,
      s.started_at,
      m.full_name
    FROM wp_live_shows s
    LEFT JOIN wp_members m ON m.id = s.host_id
    WHERE s.status = 'live'
    ORDER BY s.started_at DESC
    LIMIT 100
  `).all();

  return {
    success: true,
    shows: result.results || []
  };
}

/* END A LIVE SHOW */

async function liveEndShow(db, session, showId) {
  const memberId = await liveMemberId(session);

  const show = await db.prepare(`
    SELECT id, host_id
    FROM wp_live_shows
    WHERE id = ? AND status = 'live'
    LIMIT 1
  `).bind(showId).first();

  if (!show) {
    fail(404, "Live show not found or already ended.");
  }

  if (
    String(show.host_id) !== memberId &&
    !["ceo", "md"].includes(session.role)
  ) {
    fail(
      403,
      "Only the broadcaster or authorised staff can end this show."
    );
  }

  await db.prepare(`
    UPDATE wp_live_shows
    SET status = 'ended',
        ended_at = datetime('now')
    WHERE id = ?
  `).bind(showId).run();

  return {
    success: true,
    message: "Live show ended."
  };
}

/* END WAKAÛNDŪ LIVE BACKEND FUNCTIONS */
/* =========================================================
   WAKAÛNDŪ LIVE — WEBRTC SIGNAL SERVER
   ========================================================= */

async function liveSendSignal(db, session, showId, body) {
  const memberId = await liveMemberId(session);

  const show = await db.prepare(`
    SELECT id, host_id, status
    FROM wp_live_shows
    WHERE id = ?
    LIMIT 1
  `).bind(showId).first();

  if (!show || show.status !== "live") {
    fail(404, "This live show is no longer active.");
  }

  const hostId = String(show.host_id);
  const receiverId = String(body.to_member || "");
  const signalType = String(body.signal_type || "").toLowerCase();

  const allowed = ["join", "offer", "answer", "ice", "leave"];

  if (!allowed.includes(signalType)) {
    fail(400, "Invalid live signal.");
  }

  if (!receiverId || receiverId.length > 100) {
    fail(400, "Invalid live signal recipient.");
  }

  const senderIsHost = memberId === hostId;

  if (senderIsHost) {
    if (receiverId === hostId) {
      fail(400, "Invalid viewer recipient.");
    }

    const receiver = await db.prepare(`
      SELECT id FROM wp_members WHERE id = ? LIMIT 1
    `).bind(receiverId).first();

    if (!receiver) {
      fail(404, "Viewer account not found.");
    }
  } else {
    if (receiverId !== hostId) {
      fail(403, "Viewers can only signal the broadcaster.");
    }
  }

  if (signalType === "join" && senderIsHost) {
    fail(403, "Only viewers can join a live show.");
  }

  if (signalType === "offer" && !senderIsHost) {
    fail(403, "Only the broadcaster can send an offer.");
  }

  if (signalType === "answer" && senderIsHost) {
    fail(403, "Only viewers can answer an offer.");
  }

  const signalData = body.signal_data || {};

  if (
    typeof signalData !== "object" ||
    JSON.stringify(signalData).length > 18000
  ) {
    fail(400, "Invalid or oversized live signal.");
  }

  await db.prepare(`
    INSERT INTO wp_live_signals (
      id, show_id, from_member, to_member,
      signal_type, signal_data, created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).bind(
    crypto.randomUUID(),
    showId,
    memberId,
    receiverId,
    signalType,
    JSON.stringify(signalData),
    new Date().toISOString()
  ).run();

  return {
    success: true,
    message: "Live signal delivered."
  };
}

async function liveGetSignals(db, session, showId) {
  const memberId = await liveMemberId(session);

  const show = await db.prepare(`
    SELECT id, host_id, status
    FROM wp_live_shows
    WHERE id = ?
    LIMIT 1
  `).bind(showId).first();

  if (!show || show.status !== "live") {
    return {
      success: true,
      signals: [],
      ended: true
    };
  }

  const result = await db.prepare(`
    SELECT
      id, from_member, to_member,
      signal_type, signal_data, created_at
    FROM wp_live_signals
    WHERE show_id = ?
      AND to_member = ?
    ORDER BY created_at DESC
    LIMIT 100
  `).bind(showId, memberId).all();

  return {
    success: true,
    signals: (result.results || []).reverse().map(signal => ({
      ...signal,
      signal_data: JSON.parse(signal.signal_data || "{}")
    }))
  };
}

/* END WEBRTC LIVE SIGNAL SERVER */

/* =========================================================
   WAKAÛNDŪ PAY MARKETPLACE — DATABASE OPERATIONS
   ========================================================= */

function marketId(prefix) {
  return prefix + "-" + crypto.randomUUID().replace(/-/g, "").slice(0, 20).toUpperCase();
}

function marketMember(session) {
  requireMember(session);
  return session.member_id;
}

async function marketListing(db, id) {
  return db.prepare(`
    SELECT * FROM wp_market_listings WHERE id = ? LIMIT 1
  `).bind(id).first();
}

async function marketRequest(db, id) {
  return db.prepare(`
    SELECT * FROM wp_service_requests WHERE id = ? LIMIT 1
  `).bind(id).first();
}

async function marketOrder(db, id) {
  return db.prepare(`
    SELECT * FROM wp_market_orders WHERE id = ? LIMIT 1
  `).bind(id).first();
}

/* BROWSE LISTINGS */

async function marketListListings(db, session, url) {
  const memberId = session.role === "member"
    ? session.member_id
    : null;

  const type = clean(url.searchParams.get("type"), 30).toUpperCase();
  const category = clean(url.searchParams.get("category"), 80);
  const mine = url.searchParams.get("mine") === "1";

  let sql = "SELECT * FROM wp_market_listings WHERE ";
  const params = [];

  if (session.role === "ceo" || session.role === "md") {
    sql += "1 = 1";
  } else if (mine) {
    sql += "member_id = ?";
    params.push(memberId);
  } else {
    sql += "(status = 'ACTIVE' OR member_id = ?)";
    params.push(memberId);
  }

  if (type) {
    if (!["PRODUCT", "WORKMANSHIP"].includes(type)) {
      fail(400, "Invalid listing type.");
    }
    sql += " AND listing_type = ?";
    params.push(type);
  }

  if (category) {
    sql += " AND category = ?";
    params.push(category);
  }

  sql += " ORDER BY created_at DESC LIMIT 200";

  const result = await db.prepare(sql).bind(...params).all();

  return {
    success: true,
    listings: result.results || []
  };
}
/* MARKETPLACE QUANTITY COMPATIBILITY — ADDITIVE ONLY */

async function ensureMarketCompatibilityColumns(db) {
  const additions = [
    ["wp_market_listings", "stock_quantity",
      "INTEGER NOT NULL DEFAULT 1"],
    ["wp_market_orders", "requested_quantity",
      "INTEGER NOT NULL DEFAULT 1"],
    ["wp_market_orders", "approved_quantity", "INTEGER"],
    ["wp_market_orders", "unit_price", "REAL"]
  ];

  for (const [table, column, definition] of additions) {
    const info = await db.prepare(
      `PRAGMA table_info(${table})`
    ).all();

    const exists = (info.results || []).some(
      item => item.name === column
    );

    if (!exists) {
      await db.prepare(
        `ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`
      ).run();
    }
  }

  // Keep old orders readable as one-unit orders.
  await db.prepare(`
    UPDATE wp_market_orders
    SET requested_quantity = 1
    WHERE requested_quantity IS NULL OR requested_quantity < 1
  `).run();

  await db.prepare(`
    UPDATE wp_market_orders
    SET unit_price = agreed_price
    WHERE unit_price IS NULL
  `).run();

  await db.prepare(`
    UPDATE wp_market_orders
    SET approved_quantity = requested_quantity
    WHERE status IN ('ACCEPTED', 'IN_PROGRESS', 'COMPLETED')
      AND approved_quantity IS NULL
  `).run();
}
/* MARKETPLACE PAYMENT TABLE CHECK */

async function ensureMarketPaymentTables(db) {
  // These tables were already created in Wakaûndū Pay D1.
  // Verify they exist without deleting or changing member data.

  await db.prepare(`
    SELECT 1
    FROM wp_market_payment_methods
    LIMIT 0
  `).run();

  await db.prepare(`
    SELECT 1
    FROM wp_market_payment_submissions
    LIMIT 0
  `).run();

  return true;
}
/* END MARKETPLACE PAYMENT TABLE CHECK */

/* MARKETPLACE PAYMENT METHODS AND PAYMENTS */

const MARKET_PAYMENT_TYPES = [
  "MPESA_PERSONAL",
  "MPESA_TILL",
  "MPESA_PAYBILL",
  "BANK_TRANSFER",
  "CASH_ON_DELIVERY",
  "CASH_ON_COLLECTION",
  "OTHER"
];

/* LIST PAYMENT METHODS */

async function marketListPaymentMethods(db, session, url) {
  const memberId = marketMember(session);
  const orderId = clean(url.searchParams.get("order_id"), 100);

  // A buyer can only see payment methods for their own accepted order.
  if (orderId) {
    const order = await marketOrder(db, orderId);

    if (!order) fail(404, "Order not found.");

    if (
      order.buyer_id !== memberId &&
      order.seller_id !== memberId
    ) {
      fail(403, "You cannot view this order's payment methods.");
    }

    if (!["ACCEPTED", "IN_PROGRESS"].includes(order.status)) {
      fail(409, "Payment methods are available after order approval.");
    }

    const result = await db.prepare(`
      SELECT id, member_id, method_type, display_name,
             account_name, account_number, instructions
      FROM wp_market_payment_methods
      WHERE member_id = ? AND enabled = 1
      ORDER BY created_at DESC
    `).bind(order.seller_id).all();

    return {
      success: true,
      paymentMethods: result.results || []
    };
  }

  // Without an order ID, members see only their own methods.
  const result = await db.prepare(`
    SELECT *
    FROM wp_market_payment_methods
    WHERE member_id = ?
    ORDER BY created_at DESC
  `).bind(memberId).all();

  return {
    success: true,
    paymentMethods: result.results || []
  };
}

/* CREATE A SELLER PAYMENT METHOD */

async function marketCreatePaymentMethod(db, session, data) {
  const memberId = marketMember(session);

  const methodType = clean(
    data.methodType || data.method_type,
    40
  ).toUpperCase();

  const displayName = clean(
    data.displayName || data.display_name,
    120
  );

  const accountName = clean(
    data.accountName || data.account_name,
    120
  );

  const accountNumber = clean(
    data.accountNumber || data.account_number,
    120
  );

  const instructions = clean(data.instructions, 1000);

  if (!MARKET_PAYMENT_TYPES.includes(methodType)) {
    fail(400, "Choose a supported payment method.");
  }

  if (!displayName) {
    fail(400, "Enter a payment method display name.");
  }

  const isCash = [
    "CASH_ON_DELIVERY",
    "CASH_ON_COLLECTION"
  ].includes(methodType);

  if (!isCash && !accountNumber) {
    fail(400, "Enter the payment account number or details.");
  }

  const id = marketId("MPM");

  await db.prepare(`
    INSERT INTO wp_market_payment_methods (
      id, member_id, method_type, display_name,
      account_name, account_number, instructions,
      enabled, created_at, updated_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, 1, datetime('now'), datetime('now'))
  `).bind(
    id,
    memberId,
    methodType,
    displayName,
    accountName || null,
    accountNumber || null,
    instructions || null
  ).run();

  await audit(db, session, "MARKET_PAYMENT_METHOD_CREATED", {
    payment_method_id: id,
    method_type: methodType
  });

  return {
    success: true,
    message: "Payment method saved.",
    paymentMethod: {
      id,
      method_type: methodType,
      display_name: displayName,
      enabled: 1
    }
  };
}

/* ENABLE OR DISABLE A SELLER PAYMENT METHOD */

async function marketSetPaymentMethod(db, session, methodId, data) {
  const memberId = marketMember(session);

  const method = await db.prepare(`
    SELECT id, member_id
    FROM wp_market_payment_methods
    WHERE id = ?
    LIMIT 1
  `).bind(methodId).first();

  if (!method) fail(404, "Payment method not found.");

  if (method.member_id !== memberId) {
    fail(403, "You can only manage your own payment methods.");
  }

  if (
    data.enabled !== true &&
    data.enabled !== false &&
    data.enabled !== 1 &&
    data.enabled !== 0
  ) {
    fail(400, "Choose whether to enable or disable the method.");
  }

  const enabled = data.enabled === true || data.enabled === 1 ? 1 : 0;

  await db.prepare(`
    UPDATE wp_market_payment_methods
    SET enabled = ?,
        updated_at = datetime('now')
    WHERE id = ? AND member_id = ?
  `).bind(enabled, methodId, memberId).run();

  await audit(db, session, "MARKET_PAYMENT_METHOD_STATUS_CHANGED", {
    payment_method_id: methodId,
    enabled
  });

  return {
    success: true,
    message: enabled
      ? "Payment method enabled."
      : "Payment method disabled."
  };
}

/* VIEW PAYMENTS FOR AN ORDER */

async function marketGetOrderPayments(db, session, orderId) {
  const memberId = marketMember(session);
  const order = await marketOrder(db, orderId);

  if (!order) fail(404, "Order not found.");

  if (
    order.buyer_id !== memberId &&
    order.seller_id !== memberId
  ) {
    fail(403, "You cannot view this order's payments.");
  }

  const result = await db.prepare(`
    SELECT *
    FROM wp_market_payment_submissions
    WHERE order_id = ?
    ORDER BY submitted_at DESC
  `).bind(orderId).all();

  return {
    success: true,
    payments: result.results || []
  };
}

/* BUYER SUBMITS PAYMENT DETAILS */

async function marketSubmitOrderPayment(db, session, orderId, data) {
  const buyerId = marketMember(session);
  const order = await marketOrder(db, orderId);

  if (!order) fail(404, "Order not found.");

  if (order.buyer_id !== buyerId) {
    fail(403, "Only the buyer can submit this payment.");
  }

  if (!["ACCEPTED", "IN_PROGRESS"].includes(order.status)) {
    fail(409, "The seller must approve the order before payment.");
  }

  if (
    order.payment_status === "VERIFIED"
  ) {
    fail(409, "This order's payment is already verified.");
  }

  const methodId = clean(
    data.paymentMethodId || data.payment_method_id,
    100
  );

  if (!methodId) {
    fail(400, "Choose the seller's payment method.");
  }

  const method = await db.prepare(`
    SELECT *
    FROM wp_market_payment_methods
    WHERE id = ?
      AND member_id = ?
      AND enabled = 1
    LIMIT 1
  `).bind(methodId, order.seller_id).first();

  if (!method) {
    fail(404, "That seller payment method is unavailable.");
  }

  const amount = validAmount(data.amount);

  const agreedAmount = validAmount(order.agreed_price);

  if (amount !== agreedAmount) {
    fail(400, "Payment amount must match the agreed order total.");
  }

  const transactionReference = clean(
    data.transactionReference || data.transaction_reference,
    160
  );

  const proofUrl = clean(
    data.proofUrl || data.proof_url,
    1000
  );

  const isCash = [
    "CASH_ON_DELIVERY",
    "CASH_ON_COLLECTION"
  ].includes(method.method_type);

  if (!isCash && !transactionReference && !proofUrl) {
    fail(
      400,
      "Enter the payment transaction reference or proof URL."
    );
  }

  const existing = await db.prepare(`
    SELECT id
    FROM wp_market_payment_submissions
    WHERE order_id = ?
      AND status IN ('SUBMITTED', 'VERIFIED')
    LIMIT 1
  `).bind(orderId).first();

  if (existing) {
    fail(409, "A payment submission already exists for this order.");
  }

  const paymentId = marketId("PAY");

  await db.prepare(`
    INSERT INTO wp_market_payment_submissions (
      id, order_id, buyer_id, seller_id,
      payment_method_id, amount, transaction_reference,
      proof_url, payment_type, status,
      seller_note, submitted_at, decided_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'SUBMITTED', NULL,
            datetime('now'), NULL)
  `).bind(
    paymentId,
    orderId,
    buyerId,
    order.seller_id,
    methodId,
    amount,
    transactionReference || null,
    proofUrl || null,
    method.method_type
  ).run();

  await db.prepare(`
    UPDATE wp_market_orders
    SET payment_status = 'SUBMITTED',
        updated_at = datetime('now')
    WHERE id = ?
  `).bind(orderId).run();

  await audit(db, session, "MARKET_ORDER_PAYMENT_SUBMITTED", {
    order_id: orderId,
    payment_id: paymentId,
    amount
  });

  return {
    success: true,
    message: "Payment details submitted for seller verification.",
    paymentId
  };
}

/* SELLER VERIFIES OR REJECTS PAYMENT */

async function marketDecideOrderPayment(db, session, orderId, data) {
  const sellerId = marketMember(session);
  const order = await marketOrder(db, orderId);

  if (!order) fail(404, "Order not found.");

  if (order.seller_id !== sellerId) {
    fail(403, "Only the seller can review this payment.");
  }

  const paymentId = clean(
    data.paymentId || data.payment_id,
    100
  );

  const decision = clean(data.decision, 30).toUpperCase();

  if (!paymentId) fail(400, "Payment ID is required.");

  if (!["VERIFY", "REJECT"].includes(decision)) {
    fail(400, "Choose VERIFY or REJECT.");
  }

  const payment = await db.prepare(`
    SELECT *
    FROM wp_market_payment_submissions
    WHERE id = ? AND order_id = ? AND seller_id = ?
    LIMIT 1
  `).bind(paymentId, orderId, sellerId).first();

  if (!payment) fail(404, "Payment submission not found.");

  if (payment.status !== "SUBMITTED") {
    fail(409, "This payment has already been reviewed.");
  }

  const newStatus = decision === "VERIFY"
    ? "VERIFIED"
    : "REJECTED";

  const sellerNote = clean(data.sellerNote || data.seller_note, 500);

  await db.prepare(`
    UPDATE wp_market_payment_submissions
    SET status = ?,
        seller_note = ?,
        decided_at = datetime('now')
    WHERE id = ?
      AND order_id = ?
      AND seller_id = ?
      AND status = 'SUBMITTED'
  `).bind(
    newStatus,
    sellerNote || null,
    paymentId,
    orderId,
    sellerId
  ).run();

  await db.prepare(`
    UPDATE wp_market_orders
    SET payment_status = ?,
        updated_at = datetime('now')
    WHERE id = ?
  `).bind(newStatus, orderId).run();

  await audit(db, session, "MARKET_ORDER_PAYMENT_REVIEWED", {
    order_id: orderId,
    payment_id: paymentId,
    decision
  });

  return {
    success: true,
    message: decision === "VERIFY"
      ? "Payment marked as verified."
      : "Payment rejected."
  };
}

/* END MARKETPLACE PAYMENT METHODS AND PAYMENTS */
/* CREATE LISTING */

async function marketCreateListing(db, session, data) {
  const memberId = marketMember(session);

  const type = clean(data.listingType || data.listing_type, 30)
    .toUpperCase();

  const title = clean(data.title, 120);
  const description = clean(data.description, 2000);
  const category = clean(data.category, 80);
  const location = clean(data.location, 160);

  if (!["PRODUCT", "WORKMANSHIP"].includes(type)) {
    fail(400, "Choose PRODUCT or WORKMANSHIP.");
  }

  if (!title || !description || !category || !location) {
    fail(400, "Title, description, category and location are required.");
  }

  let price = null;

  if (data.price !== undefined && data.price !== null && data.price !== "") {
    price = Number(data.price);

    if (!Number.isFinite(price) || price < 0 || price > 1000000000) {
      fail(400, "Enter a valid price.");
    }
  }

  let stockQuantity = 1;

  if (type === "PRODUCT") {
    stockQuantity = Number(data.stockQuantity ?? data.stock_quantity ?? 1);

    if (
      !Number.isSafeInteger(stockQuantity) ||
      stockQuantity < 1 ||
      stockQuantity > 1000000
    ) {
      fail(400, "Enter a valid available stock quantity.");
    }
  }

  const id = marketId("LST");

  await db.prepare(`
    INSERT INTO wp_market_listings (
      id, member_id, listing_type, title, description,
      category, price, currency, location, image_url,
      availability, status, stock_quantity
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, 'KES', ?, ?, 'AVAILABLE', 'ACTIVE', ?)
  `).bind(
    id,
    memberId,
    type,
    title,
    description,
    category,
    price,
    location,
    clean(data.imageUrl || data.image_url, 1000) || null,
    stockQuantity
  ).run();

  await audit(db, session, "MARKET_LISTING_CREATED", {
    listing_id: id,
    listing_type: type,
    stock_quantity: stockQuantity
  });

  return {
    success: true,
    message: "Your marketplace listing has been published.",
    listing: await marketListing(db, id)
  };
}

/* CHANGE LISTING STATUS */

async function marketUpdateListing(db, session, listingId, data) {
  const listing = await marketListing(db, listingId);

  if (!listing) fail(404, "Listing not found.");

  if (
    session.role === "member" &&
    listing.member_id !== session.member_id
  ) {
    fail(403, "You can only manage your own listings.");
  }

  const status = clean(data.status, 20).toUpperCase();

  if (!["ACTIVE", "PAUSED", "SOLD", "REMOVED"].includes(status)) {
    fail(400, "Invalid listing status.");
  }

  if (
    session.role === "member" &&
    status === "REMOVED"
  ) {
    fail(403, "Contact customer care to remove a listing permanently.");
  }

  await db.prepare(`
    UPDATE wp_market_listings
    SET status = ?, updated_at = datetime('now')
    WHERE id = ?
  `).bind(status, listingId).run();

  await audit(db, session, "MARKET_LISTING_STATUS_CHANGED", {
    listing_id: listingId,
    status
  });

  return {
    success: true,
    listing: await marketListing(db, listingId)
  };
}

/* CREATE SERVICE REQUEST */

async function marketCreateRequest(db, session, data) {
  const memberId = marketMember(session);

  const title = clean(data.title, 120);
  const description = clean(data.description, 2000);
  const category = clean(data.category, 80);
  const location = clean(data.location, 160);

  if (!title || !description || !category || !location) {
    fail(400, "Title, description, category and location are required.");
  }

  let budget = null;

  if (data.budget !== undefined && data.budget !== null && data.budget !== "") {
    budget = Number(data.budget);

    if (!Number.isFinite(budget) || budget < 0 || budget > 1000000000) {
      fail(400, "Enter a valid budget.");
    }
  }

  const id = marketId("REQ");

  await db.prepare(`
    INSERT INTO wp_service_requests (
      id, requester_id, title, description,
      category, location, budget, currency,
      needed_by, status
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, 'KES', ?, 'OPEN')
  `).bind(
    id,
    memberId,
    title,
    description,
    category,
    location,
    budget,
    clean(data.neededBy || data.needed_by, 40) || null
  ).run();

  await audit(db, session, "MARKET_SERVICE_REQUEST_CREATED", {
    request_id: id
  });

  return {
    success: true,
    message: "Your service request has been published.",
    request: await marketRequest(db, id)
  };
}

/* BROWSE SERVICE REQUESTS */

async function marketListRequests(db, session, url) {
  const category = clean(url.searchParams.get("category"), 80);
  const mine = url.searchParams.get("mine") === "1";

  let sql = "SELECT * FROM wp_service_requests WHERE ";
  const params = [];

  if (session.role !== "member") {
    sql += "1 = 1";
  } else if (mine) {
    sql += "requester_id = ?";
    params.push(session.member_id);
  } else {
    sql += "(status = 'OPEN' OR requester_id = ?)";
    params.push(session.member_id);
  }

  if (category) {
    sql += " AND category = ?";
    params.push(category);
  }

  sql += " ORDER BY created_at DESC LIMIT 200";

  const result = await db.prepare(sql).bind(...params).all();

  return {
    success: true,
    requests: result.results || []
  };
}
/* LIST OFFERS FOR A SERVICE REQUEST */

async function marketListOffers(db, session, requestId) {
  const request = await marketRequest(db, requestId);

  if (!request) fail(404, "Service request not found.");

  let result;

  if (session.role === "member") {
    if (request.requester_id === session.member_id) {
      // The customer who created the request can see all offers.
      result = await db.prepare(`
        SELECT * FROM wp_service_offers
        WHERE request_id = ?
        ORDER BY created_at DESC
      `).bind(requestId).all();
    } else {
      // Other members can only see their own offer.
      result = await db.prepare(`
        SELECT * FROM wp_service_offers
        WHERE request_id = ? AND provider_id = ?
        ORDER BY created_at DESC
      `).bind(requestId, session.member_id).all();
    }
  } else if (["ceo", "md"].includes(session.role)) {
    result = await db.prepare(`
      SELECT * FROM wp_service_offers
      WHERE request_id = ?
      ORDER BY created_at DESC
    `).bind(requestId).all();
  } else {
    fail(403, "You are not allowed to view these offers.");
  }

  return {
    success: true,
    offers: result.results || []
  };
}
/* SUBMIT SERVICE OFFER */

async function marketCreateOffer(db, session, requestId, data) {
  const providerId = marketMember(session);
  const request = await marketRequest(db, requestId);

  if (!request) fail(404, "Service request not found.");

  if (request.requester_id === providerId) {
    fail(403, "You cannot offer services on your own request.");
  }

  if (request.status !== "OPEN") {
    fail(400, "This service request is no longer accepting offers.");
  }

  const message = clean(data.message, 1500);
  const price = Number(data.price);
  const days = data.estimatedDays === undefined
    ? null
    : Number(data.estimatedDays);

  if (!message) fail(400, "Enter an offer message.");

  if (!Number.isFinite(price) || price < 0 || price > 1000000000) {
    fail(400, "Enter a valid offer price.");
  }

  if (
    days !== null &&
    (!Number.isInteger(days) || days < 1 || days > 3650)
  ) {
    fail(400, "Enter a valid estimated number of days.");
  }

  const id = marketId("OFR");

  try {
    await db.prepare(`
      INSERT INTO wp_service_offers (
        id, request_id, provider_id, message,
        price, currency, estimated_days, status
      )
      VALUES (?, ?, ?, ?, ?, 'KES', ?, 'PENDING')
    `).bind(
      id,
      requestId,
      providerId,
      message,
      price,
      days
    ).run();
  } catch (error) {
    if (String(error.message || "").includes("UNIQUE")) {
      fail(409, "You have already submitted an offer for this request.");
    }
    throw error;
  }

  await audit(db, session, "MARKET_SERVICE_OFFER_CREATED", {
    offer_id: id,
    request_id: requestId
  });

  return {
    success: true,
    message: "Your offer has been submitted.",
    offer: await db.prepare(`
      SELECT * FROM wp_service_offers WHERE id = ?
    `).bind(id).first()
  };
}

/* ACCEPT OR REJECT AN OFFER */

async function marketDecideOffer(db, session, offerId, data) {
  const offer = await db.prepare(`
    SELECT * FROM wp_service_offers WHERE id = ? LIMIT 1
  `).bind(offerId).first();

  if (!offer) fail(404, "Offer not found.");

  const request = await marketRequest(db, offer.request_id);

  if (!request) fail(404, "Related service request not found.");

  if (
    session.role === "member" &&
    request.requester_id !== session.member_id
  ) {
    fail(403, "Only the person who posted this request can decide its offers.");
  }

  if (request.status !== "OPEN" || offer.status !== "PENDING") {
    fail(400, "This offer is no longer available for decision.");
  }

  const decision = clean(data.decision || data.status, 20).toUpperCase();

  if (!["ACCEPTED", "REJECTED"].includes(decision)) {
    fail(400, "Decision must be ACCEPTED or REJECTED.");
  }

  if (decision === "REJECTED") {
    await db.prepare(`
      UPDATE wp_service_offers
      SET status = 'REJECTED', updated_at = datetime('now')
      WHERE id = ?
    `).bind(offerId).run();

    await audit(db, session, "MARKET_OFFER_REJECTED", {
      offer_id: offerId
    });

    return { success: true, message: "Offer rejected." };
  }

  const orderId = marketId("ORD");

  await db.batch([
    db.prepare(`
      UPDATE wp_service_offers
      SET status = 'ACCEPTED', updated_at = datetime('now')
      WHERE id = ?
    `).bind(offerId),

    db.prepare(`
      UPDATE wp_service_offers
      SET status = 'REJECTED', updated_at = datetime('now')
      WHERE request_id = ? AND id != ? AND status = 'PENDING'
    `).bind(offer.request_id, offerId),

    db.prepare(`
      UPDATE wp_service_requests
      SET status = 'OFFER_SELECTED',
          selected_offer_id = ?,
          updated_at = datetime('now')
      WHERE id = ? AND status = 'OPEN'
    `).bind(offerId, request.id),

    db.prepare(`
      INSERT INTO wp_market_orders (
        id, listing_id, service_request_id, offer_id,
        buyer_id, seller_id, title, agreed_price,
        currency, status, payment_status
      )
      VALUES (?, NULL, ?, ?, ?, ?, ?, ?, 'KES',
              'REQUESTED', 'NOT_REQUESTED')
    `).bind(
      orderId,
      request.id,
      offerId,
      request.requester_id,
      offer.provider_id,
      request.title,
      offer.price
    )
  ]);

  await audit(db, session, "MARKET_OFFER_ACCEPTED", {
    offer_id: offerId,
    order_id: orderId
  });

  return {
    success: true,
    message: "Offer accepted. An order has been created.",
    order: await marketOrder(db, orderId)
  };
}

/* BUY A LISTED PRODUCT */

async function marketCreateOrder(db, session, data) {
  const buyerId = marketMember(session);
  const listingId = clean(data.listingId || data.listing_id, 100);

  if (!listingId) fail(400, "Listing ID is required.");

  const listing = await marketListing(db, listingId);

  if (!listing || listing.status !== "ACTIVE") {
    fail(404, "This listing is not available.");
  }

  if (listing.listing_type !== "PRODUCT") {
    fail(400, "Use a service offer for workmanship listings.");
  }

  if (listing.member_id === buyerId) {
    fail(400, "You cannot buy your own listing.");
  }

  if (listing.price === null || Number(listing.price) <= 0) {
    fail(400, "This listing has no valid purchase price.");
  }

  const requestedQuantity = Number(
    data.quantity ?? data.requestedQuantity ?? 1
  );

  if (
    !Number.isSafeInteger(requestedQuantity) ||
    requestedQuantity < 1 ||
    requestedQuantity > 1000000
  ) {
    fail(400, "Enter a valid quantity.");
  }

  const available = Number(listing.stock_quantity ?? 1);

  if (available < 1) {
    fail(409, "This product is currently out of stock.");
  }

  if (requestedQuantity > available) {
    fail(409, `Only ${available} item(s) are currently available.`);
  }

  const unitPrice = Number(listing.price);
  const total = Math.round(unitPrice * requestedQuantity * 100) / 100;
  const id = marketId("ORD");

  await db.prepare(`
    INSERT INTO wp_market_orders (
      id, listing_id, service_request_id, offer_id,
      buyer_id, seller_id, title, agreed_price,
      currency, status, payment_status, buyer_note,
      requested_quantity, approved_quantity, unit_price
    )
    VALUES (
      ?, ?, NULL, NULL, ?, ?, ?, ?,
      'KES', 'REQUESTED', 'NOT_REQUESTED', ?,
      ?, NULL, ?
    )
  `).bind(
    id,
    listing.id,
    buyerId,
    listing.member_id,
    listing.title,
    total,
    clean(data.note || data.buyerNote, 1000) || null,
    requestedQuantity,
    unitPrice
  ).run();

  await audit(db, session, "MARKET_ORDER_CREATED", {
    order_id: id,
    listing_id: listing.id,
    requested_quantity: requestedQuantity,
    unit_price: unitPrice,
    requested_total: total
  });

  return {
    success: true,
    message: "Your quantity request has been sent to the seller for approval.",
    order: await marketOrder(db, id)
  };
}

/* LIST MEMBER ORDERS */

async function marketListOrders(db, session, url) {
  let sql = "SELECT * FROM wp_market_orders WHERE ";
  const params = [];

  if (session.role === "member") {
    sql += "(buyer_id = ? OR seller_id = ?)";
    params.push(session.member_id, session.member_id);
  } else {
    sql += "1 = 1";
  }

  const status = clean(url.searchParams.get("status"), 30).toUpperCase();

  if (status) {
    sql += " AND status = ?";
    params.push(status);
  }

  sql += " ORDER BY created_at DESC LIMIT 200";

  const result = await db.prepare(sql).bind(...params).all();

  return {
    success: true,
    orders: result.results || []
  };
}

/* SELLER APPROVAL, SMALLER QUANTITY OFFER AND BUYER CONFIRMATION */

async function marketDecideOrder(db, session, orderId, data) {
  const order = await marketOrder(db, orderId);

  if (!order) fail(404, "Order not found.");

  const decision = clean(data.decision, 30).toUpperCase();

  const isMember = session.role === "member";
  const isSeller = isMember && order.seller_id === session.member_id;
  const isBuyer = isMember && order.buyer_id === session.member_id;

  if (!isSeller && !isBuyer) {
    fail(403, "You do not have permission to decide this order.");
  }

  const isServiceOrder = Boolean(order.service_request_id);

  const listing = order.listing_id
    ? await marketListing(db, order.listing_id)
    : null;

  // Product orders require their original listing.
  // Service orders intentionally have no product listing.
  if (!isServiceOrder && !listing) {
    fail(404, "The original product listing could not be found.");
  }

  const requested = Number(order.requested_quantity || 1);

  if (!Number.isSafeInteger(requested) || requested < 1) {
    fail(400, "This order has an invalid requested quantity.");
  }

  const unitPrice = isServiceOrder
    ? Number(order.agreed_price)
    : Number(order.unit_price ?? listing.price);

  if (!Number.isFinite(unitPrice) || unitPrice < 0) {
    fail(400, "This order has an invalid agreed price.");
  }

  const available = listing
    ? Number(listing.stock_quantity ?? 1)
    : 0;

  // SELLER DECISIONS
  if (isSeller) {
    if (order.status !== "REQUESTED") {
      fail(409, "This request has already been decided.");
    }

    if (decision === "REJECT") {
      const result = await db.prepare(`
        UPDATE wp_market_orders
        SET status = 'REJECTED',
            updated_at = datetime('now')
        WHERE id = ? AND status = 'REQUESTED'
      `).bind(orderId).run();

      if (!result.meta || result.meta.changes !== 1) {
        fail(409, "This order was already changed.");
      }

      await audit(db, session, "MARKET_ORDER_REJECTED", {
        order_id: orderId,
        service_order: isServiceOrder
      });

      return {
        success: true,
        message: "You rejected this purchase or service request.",
        order: await marketOrder(db, orderId)
      };
    }

    // A service provider accepts the agreed service offer.
    // No product stock is reserved for a service.
    if (decision === "ACCEPT" && isServiceOrder) {
      const result = await db.prepare(`
        UPDATE wp_market_orders
        SET status = 'ACCEPTED',
            updated_at = datetime('now')
        WHERE id = ? AND status = 'REQUESTED'
      `).bind(orderId).run();

      if (!result.meta || result.meta.changes !== 1) {
        fail(409, "This service order was already changed.");
      }

      await audit(db, session, "MARKET_SERVICE_ORDER_ACCEPTED", {
        order_id: orderId,
        service_request_id: order.service_request_id,
        agreed_price: Number(order.agreed_price)
      });

      return {
        success: true,
        message: "You accepted the service order.",
        order: await marketOrder(db, orderId)
      };
    }

    // Smaller quantity offers apply only to product orders.
    if (isServiceOrder && decision === "OFFER") {
      fail(400, "Quantity offers are only available for product orders.");
    }

    if (decision === "ACCEPT") {
      if (requested > available) {
        fail(
          409,
          `Only ${available} item(s) remain. Offer that quantity instead.`
        );
      }

      const total = Math.round(unitPrice * requested * 100) / 100;

      const stockResult = await db.prepare(`
        UPDATE wp_market_listings
        SET stock_quantity = stock_quantity - ?
        WHERE id = ?
          AND stock_quantity >= ?
          AND status = 'ACTIVE'
      `).bind(requested, listing.id, requested).run();

      if (!stockResult.meta || stockResult.meta.changes !== 1) {
        fail(409, "Stock changed before approval. Refresh and try again.");
      }

      const orderResult = await db.prepare(`
        UPDATE wp_market_orders
        SET status = 'ACCEPTED',
            approved_quantity = ?,
            agreed_price = ?,
            updated_at = datetime('now')
        WHERE id = ? AND status = 'REQUESTED'
      `).bind(requested, total, orderId).run();

      if (!orderResult.meta || orderResult.meta.changes !== 1) {
        await db.prepare(`
          UPDATE wp_market_listings
          SET stock_quantity = stock_quantity + ?
          WHERE id = ?
        `).bind(requested, listing.id).run();

        fail(409, "This order was already changed. Refresh your orders.");
      }

      await audit(db, session, "MARKET_ORDER_ACCEPTED", {
        order_id: orderId,
        approved_quantity: requested,
        total
      });

      return {
        success: true,
        message: "You approved the requested quantity.",
        order: await marketOrder(db, orderId)
      };
    }

    if (decision === "OFFER") {
      const offered = Number(data.quantity);

      if (
        !Number.isSafeInteger(offered) ||
        offered < 1 ||
        offered >= requested ||
        offered > available
      ) {
        fail(
          400,
          "Offer a whole quantity smaller than the request and within available stock."
        );
      }

      const total = Math.round(unitPrice * offered * 100) / 100;

      const result = await db.prepare(`
        UPDATE wp_market_orders
        SET status = 'OFFERED',
            approved_quantity = ?,
            agreed_price = ?,
            updated_at = datetime('now')
        WHERE id = ? AND status = 'REQUESTED'
      `).bind(offered, total, orderId).run();

      if (!result.meta || result.meta.changes !== 1) {
        fail(409, "This order was already changed. Refresh your orders.");
      }

      await audit(db, session, "MARKET_ORDER_QUANTITY_OFFERED", {
        order_id: orderId,
        requested_quantity: requested,
        offered_quantity: offered,
        total
      });

      return {
        success: true,
        message: `You offered ${offered} item(s). The buyer must confirm before stock is reserved.`,
        order: await marketOrder(db, orderId)
      };
    }

    fail(400, "Choose ACCEPT, OFFER or REJECT.");
  }

  // BUYER DECISIONS
  if (isBuyer) {
    if (isServiceOrder) {
      fail(400, "Service orders do not use quantity-offer decisions.");
    }

    if (order.status !== "OFFERED") {
      fail(409, "There is no smaller-quantity offer awaiting your decision.");
    }

    if (decision === "DECLINE") {
      const result = await db.prepare(`
        UPDATE wp_market_orders
        SET status = 'CANCELLED',
            updated_at = datetime('now')
        WHERE id = ? AND status = 'OFFERED'
      `).bind(orderId).run();

      if (!result.meta || result.meta.changes !== 1) {
        fail(409, "This offer was already decided.");
      }

      await audit(db, session, "MARKET_ORDER_OFFER_DECLINED", {
        order_id: orderId
      });

      return {
        success: true,
        message: "You declined the seller's quantity offer.",
        order: await marketOrder(db, orderId)
      };
    }

    if (decision === "CONFIRM") {
      const offered = Number(order.approved_quantity);

      if (
        !Number.isSafeInteger(offered) ||
        offered < 1 ||
        offered >= requested
      ) {
        fail(400, "The seller's offered quantity is invalid.");
      }

      const stockResult = await db.prepare(`
        UPDATE wp_market_listings
        SET stock_quantity = stock_quantity - ?
        WHERE id = ?
          AND stock_quantity >= ?
          AND status = 'ACTIVE'
      `).bind(offered, listing.id, offered).run();

      if (!stockResult.meta || stockResult.meta.changes !== 1) {
        fail(409, "The offered quantity is no longer available.");
      }

      const result = await db.prepare(`
        UPDATE wp_market_orders
        SET status = 'ACCEPTED',
            updated_at = datetime('now')
        WHERE id = ? AND status = 'OFFERED'
      `).bind(orderId).run();

      if (!result.meta || result.meta.changes !== 1) {
        await db.prepare(`
          UPDATE wp_market_listings
          SET stock_quantity = stock_quantity + ?
          WHERE id = ?
        `).bind(offered, listing.id).run();

        fail(409, "This offer was already decided.");
      }

      await audit(db, session, "MARKET_ORDER_OFFER_CONFIRMED", {
        order_id: orderId,
        approved_quantity: offered,
        total: Number(order.agreed_price)
      });

      return {
        success: true,
        message: "You confirmed the seller's quantity offer. The order is accepted.",
        order: await marketOrder(db, orderId)
      };
    }

    fail(400, "Choose CONFIRM or DECLINE.");
  }

  fail(403, "Order decision not permitted.");
}

/* UPDATE ORDER STATUS */

async function marketUpdateOrder(db, session, orderId, data) {
  const order = await marketOrder(db, orderId);

  if (!order) fail(404, "Order not found.");

  // Read status before performing any status checks.
  const status = clean(data.status, 30).toUpperCase();

  if (
    order.status === "REQUESTED" &&
    ["ACCEPTED", "REJECTED"].includes(status)
  ) {
    fail(
      400,
      "Use the seller decision action to approve or reject a purchase request."
    );
  }

  if (order.status === "OFFERED" && status !== "CANCELLED") {
    fail(
      400,
      "The buyer must confirm or decline the seller's quantity offer."
    );
  }

  if (![
    "ACCEPTED",
    "IN_PROGRESS",
    "COMPLETED",
    "CANCELLED",
    "REJECTED"
  ].includes(status)) {
    fail(400, "Invalid order status.");
  }

  const isBuyer =
    session.role === "member" &&
    order.buyer_id === session.member_id;

  const isSeller =
    session.role === "member" &&
    order.seller_id === session.member_id;

  if (session.role === "member") {
    if (!isBuyer && !isSeller) {
      fail(403, "You do not have access to this order.");
    }

    if (isBuyer && !isSeller && status !== "CANCELLED") {
      fail(403, "Buyers may only cancel an order.");
    }

    if (isSeller && !isBuyer && status === "CANCELLED") {
      fail(403, "Only the buyer or staff can cancel this order.");
    }
  }

  const allowed = {
    REQUESTED: ["CANCELLED"],
    OFFERED: ["CANCELLED"],
    ACCEPTED: ["IN_PROGRESS", "CANCELLED"],
    IN_PROGRESS: ["COMPLETED", "CANCELLED"],
    COMPLETED: [],
    CANCELLED: [],
    REJECTED: []
  };

  
  if (!(allowed[order.status] || []).includes(status)) {
    fail(400, "This order status change is not allowed.");
  }

  // Reconcile verified payment submissions with the order.
// This also repairs older orders whose payment_status was
// not synchronized when the seller verified payment.
if (
  status === "COMPLETED" &&
  Number(order.agreed_price || 0) > 0
) {
  let paymentStatus = String(
    order.payment_status || ""
  ).toUpperCase();

  if (paymentStatus !== "VERIFIED") {
    const verifiedPayment = await db.prepare(`
      SELECT id
      FROM wp_market_payment_submissions
      WHERE order_id = ?
        AND seller_id = ?
        AND status = 'VERIFIED'
      LIMIT 1
    `).bind(
      orderId,
      order.seller_id
    ).first();

    if (verifiedPayment) {
      await db.prepare(`
        UPDATE wp_market_orders
        SET payment_status = 'VERIFIED',
            updated_at = datetime('now')
        WHERE id = ?
      `).bind(orderId).run();

      paymentStatus = "VERIFIED";
    }
  }

  if (paymentStatus !== "VERIFIED") {
    fail(
      409,
      "Payment must be verified by the seller before this order can be completed."
    );
  }
} 
  const result = await db.prepare(`
    UPDATE wp_market_orders
    SET status = ?, updated_at = datetime('now')
    WHERE id = ? AND status = ?
  `).bind(status, orderId, order.status).run();

  if (!result.meta || result.meta.changes !== 1) {
    fail(409, "This order changed. Refresh and try again.");
  }

  // Restore reserved product stock exactly once when an accepted
  // or in-progress product order is cancelled.
  if (
    status === "CANCELLED" &&
    order.listing_id &&
    ["ACCEPTED", "IN_PROGRESS"].includes(order.status)
  ) {
    const quantity = Number(
      order.approved_quantity ||
      order.requested_quantity ||
      1
    );

    if (Number.isSafeInteger(quantity) && quantity > 0) {
      await db.prepare(`
        UPDATE wp_market_listings
        SET stock_quantity = stock_quantity + ?,
            updated_at = datetime('now')
        WHERE id = ?
      `).bind(quantity, order.listing_id).run();
    }
  }

  if (order.service_request_id) {
    if (status === "COMPLETED") {
      await db.prepare(`
        UPDATE wp_service_requests
        SET status = 'COMPLETED',
            updated_at = datetime('now')
        WHERE id = ?
      `).bind(order.service_request_id).run();
    }

    if (status === "CANCELLED") {
      await db.prepare(`
        UPDATE wp_service_requests
        SET status = 'CANCELLED',
            updated_at = datetime('now')
        WHERE id = ?
      `).bind(order.service_request_id).run();
    }
  }

  await audit(db, session, "MARKET_ORDER_STATUS_CHANGED", {
    order_id: orderId,
    status
  });

  return {
    success: true,
    order: await marketOrder(db, orderId)
  };
}

/* CEO / MD MARKETPLACE OVERVIEW */

async function marketAdminSummary(db, session) {
  requireStaff(session);

  const queries = await Promise.all([
    db.prepare(`
      SELECT COUNT(*) AS total,
        SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END) AS active
      FROM wp_market_listings
    `).first(),

    db.prepare(`
      SELECT COUNT(*) AS total,
        SUM(CASE WHEN status = 'OPEN' THEN 1 ELSE 0 END) AS open
      FROM wp_service_requests
    `).first(),

    db.prepare(`
      SELECT COUNT(*) AS total,
        SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END) AS pending
      FROM wp_service_offers
    `).first(),

    db.prepare(`
      SELECT COUNT(*) AS total,
        SUM(CASE WHEN status = 'REQUESTED' THEN 1 ELSE 0 END) AS requested,
        SUM(CASE WHEN status = 'IN_PROGRESS' THEN 1 ELSE 0 END) AS in_progress,
        SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END) AS completed
      FROM wp_market_orders
    `).first()
  ]);

  return {
    success: true,
    listings: queries[0],
    serviceRequests: queries[1],
    offers: queries[2],
    orders: queries[3]
  };
}

/* END MARKETPLACE DATABASE OPERATIONS */

/* =========================================================
   F. ROUTER
   ========================================================= */

async function handle(request, env) {
  const db = env.DB;

  if (!db) {
    fail(503, "D1 database binding DB is not configured.");
  }
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  let data = {};

if (method === "POST") {
  data = await readBody(request);
}

  /* -------------------- HEALTH -------------------- */

  if (
    method === "GET" &&
    ["/", "/api", "/api/health", "/health"].includes(path)
  ) {
    return healthCheck(db);
  }

  /* -------------------- PUBLIC REGISTRATION -------------------- */

  if (method === "POST" && path === "/api/register") {
    return registerMember(db, data);
  }

  /* -------------------- MEMBER LOGIN -------------------- */

  if (
    method === "POST" &&
    ["/api/login", "/api/member/login"].includes(path)
  ) {
    return memberLogin(db, data);
  }

  /* -------------------- STAFF LOGIN -------------------- */

  if (method === "POST" && path === "/api/staff/login") {
    return createStaffLogin(
      db,
      data.role,
      clean(data.username, 120),
      String(data.password || ""),
      env
    );
  }

  /* -------------------- PUBLIC PIN RECOVERY -------------------- */

  if (
    method === "POST" &&
    [
      "/api/pin/recovery",
      "/api/pin/recovery/request"
    ].includes(path)
  ) {
    return createPinRecoveryRequest(db, data);
  }

  /* -------------------- PUBLIC CUSTOMER CARE CHAT -------------------- */

  if (
    method === "POST" &&
    [
      "/api/public/customer-care/conversations",
      "/api/customer-care/public/conversations"
    ].includes(path)
  ) {
    return createPublicCareConversation(db, data);
  }

  const publicCareMatch = path.match(
    /^\/api\/public\/customer-care\/conversations\/([^/]+)\/messages$/
  );

  if (publicCareMatch && method === "GET") {
    const token = getVisitorToken(request);

    return listPublicCareMessages(
      db,
      publicCareMatch[1],
      token
    );
  }

  if (publicCareMatch && method === "POST") {
    const token = getVisitorToken(request);

    return sendPublicCareMessage(
      db,
      publicCareMatch[1],
      token,
      data
    );
  }

  /* -------------------- AUTHENTICATED ROUTES -------------------- */
const session = await requireSession(db, request);
    
  /* =======================================================
     MARKETPLACE — MEMBER AND STAFF ROUTES
     ======================================================= */

  if (method === "GET" && path === "/api/market/listings") {
    return marketListListings(db, session, url);
  }

  if (method === "POST" && path === "/api/market/listings") {
    return marketCreateListing(db, session, data);
  }

  const marketListingMatch = path.match(
    /^\/api\/market\/listings\/([^/]+)\/status$/
  );

  if (marketListingMatch && method === "POST") {
    return marketUpdateListing(
      db, session, marketListingMatch[1], data
    );
  }

  if (method === "GET" && path === "/api/market/requests") {
    return marketListRequests(db, session, url);
  }

  if (method === "POST" && path === "/api/market/requests") {
    return marketCreateRequest(db, session, data);
  }

  const marketOfferCreateMatch = path.match(
  /^\/api\/market\/requests\/([^/]+)\/offers$/
);

if (marketOfferCreateMatch && method === "GET") {
  return marketListOffers(
    db, session, marketOfferCreateMatch[1]
  );
}

if (marketOfferCreateMatch && method === "POST") {
  return marketCreateOffer(
    db, session, marketOfferCreateMatch[1], data
  );
}

  const marketOfferDecisionMatch = path.match(
    /^\/api\/market\/offers\/([^/]+)\/decision$/
  );

  if (marketOfferDecisionMatch && method === "POST") {
    return marketDecideOffer(
      db, session, marketOfferDecisionMatch[1], data
    );
  }

  if (method === "GET" && path === "/api/market/orders") {
    return marketListOrders(db, session, url);
  }

  if (method === "POST" && path === "/api/market/orders") {
    return marketCreateOrder(db, session, data);
  }
const marketOrderDecisionMatch = path.match(
  /^\/api\/market\/orders\/([^/]+)\/decision$/
);

if (marketOrderDecisionMatch && method === "POST") {
  return marketDecideOrder(
    db, session, marketOrderDecisionMatch[1], data
  );
}
  const marketOrderStatusMatch = path.match(
    /^\/api\/market\/orders\/([^/]+)\/status$/
  );

  if (marketOrderStatusMatch && method === "POST") {
    return marketUpdateOrder(
      db, session, marketOrderStatusMatch[1], data
    );
  }

  if (
    method === "GET" &&
    path === "/api/admin/marketplace/summary"
  ) {
    return marketAdminSummary(db, session);
  }

  /* MARKETPLACE PAYMENT ROUTES */

  if (
    method === "GET" &&
    path === "/api/market/payment-methods"
  ) {
    return marketListPaymentMethods(db, session, url);
  }

  if (
    method === "POST" &&
    path === "/api/market/payment-methods"
  ) {
    return marketCreatePaymentMethod(db, session, data);
  }

  const paymentMethodMatch = path.match(
    /^\/api\/market\/payment-methods\/([^/]+)\/status$/
  );

  if (paymentMethodMatch && method === "POST") {
    return marketSetPaymentMethod(
      db,
      session,
      paymentMethodMatch[1],
      data
    );
  }

  const orderPaymentMatch = path.match(
    /^\/api\/market\/orders\/([^/]+)\/payment$/
  );

  if (orderPaymentMatch && method === "GET") {
    return marketGetOrderPayments(
      db,
      session,
      orderPaymentMatch[1]
    );
  }

  if (orderPaymentMatch && method === "POST") {
    return marketSubmitOrderPayment(
      db,
      session,
      orderPaymentMatch[1],
      data
    );
  }

  const orderPaymentDecisionMatch = path.match(
    /^\/api\/market\/orders\/([^/]+)\/payment\/decision$/
  );

  if (orderPaymentDecisionMatch && method === "POST") {
    return marketDecideOrderPayment(
      db,
      session,
      orderPaymentDecisionMatch[1],
      data
    );
  }

  /* END MARKETPLACE PAYMENT ROUTES */
  /* END MARKETPLACE ROUTES */

   /* SOCIAL STAFF MANAGEMENT — CEO AND MD */

  if (method === "GET" && path === "/api/admin/social/summary") {
    return socialAdminSummary(db, session);
  }

  if (method === "GET" && path === "/api/admin/social/posts") {
    return socialAdminListPosts(db, session, url);
  }

  if (method === "POST" && path === "/api/admin/social/posts/decision") {
    return socialAdminDecidePost(db, session, data);
  }

  if (method === "GET" && path === "/api/admin/social/reports") {
    return socialAdminListReports(db, session, url);
  }

  if (method === "POST" && path === "/api/admin/social/reports/decision") {
    return socialAdminDecideReport(db, session, data);
  }

  const socialReportMatch = path.match(
  /^\/api\/social\/posts\/([^/]+)\/report$/
);

  if (socialReportMatch && method === "POST") {
    return socialReportPost(
      db,
      session,
      socialReportMatch[1],
      data
    );
  }
    /* =======================================================
     SOCIAL NETWORK — GROUPS, FEED, MEDIA, CALLS
     ======================================================= */

  /* GROUP ROUTES */

  if (method === "POST" && path === "/api/social/groups") {
    return socialCreateGroup(db, session, data);
  }

  if (method === "GET" && path === "/api/social/groups") {
    return socialListGroups(db, session);
  }

  const groupMatch = path.match(
    /^\/api\/social\/groups\/([^/]+)(?:\/(members|messages))?$/
  );

  if (groupMatch) {
    const groupId = groupMatch[1];
    const action = groupMatch[2];

    if (!action && method === "GET") {
      return socialListGroupMembers(db, session, groupId);
    }

    if (action === "members" && method === "GET") {
      return socialListGroupMembers(db, session, groupId);
    }

    if (action === "members" && method === "POST") {
      return socialAddGroupMember(db, session, groupId, data);
    }

    if (action === "members" && method === "DELETE") {
      return socialRemoveGroupMember(
        db,
        session,
        groupId,
        url.searchParams.get("member_id")
      );
    }

    if (action === "messages" && method === "GET") {
      return socialListGroupMessages(db, session, groupId, url);
    }

    if (action === "messages" && method === "POST") {
      return socialSendGroupMessage(db, session, groupId, data);
    }
  }
/* SOCIAL STORIES */

if (
  method === "GET" &&
  path === "/api/social/stories"
) {
  return socialListStories(db, session);
}

if (
  method === "POST" &&
  path === "/api/social/stories"
) {
  return socialCreateStory(db, session, data);
}
  /* MEMBER PROFILE ROUTES */
  const memberProfileMatch = path.match(
    /^\/api\/social\/profile\/([^/]+)$/
  );

  if (memberProfileMatch && method === "GET") {
    return socialGetMemberProfile(
      db,
      session,
      decodeURIComponent(memberProfileMatch[1])
    );
  }
   
  const memberPostsMatch = path.match(
    /^\/api\/social\/profile\/([^/]+)\/posts$/
  );

  if (memberPostsMatch && method === "GET") {
    return socialListMemberPosts(
      db,
      session,
      decodeURIComponent(memberPostsMatch[1])
    );
  }
  const memberConnectionsMatch = path.match(
    /^\/api\/social\/profile\/([^/]+)\/connections$/
  );

  if (memberConnectionsMatch && method === "GET") {
    return socialGetMemberConnections(
      db,
      session,
      decodeURIComponent(memberConnectionsMatch[1])
    );
  }
  const memberConnectionListMatch = path.match(
    /^\/api\/social\/profile\/([^/]+)\/(followers|following)$/
  );

  if (memberConnectionListMatch && method === "GET") {
    return socialListMemberConnections(
      db,
      session,
      decodeURIComponent(memberConnectionListMatch[1]),
      memberConnectionListMatch[2]
    );
  }
  const memberFollowMatch = path.match(
    /^\/api\/social\/profile\/([^/]+)\/follow$/
  );

  if (memberFollowMatch && method === "POST") {
    return socialFollowMember(
      db,
      session,
      decodeURIComponent(memberFollowMatch[1])
    );
  }

  if (memberFollowMatch && method === "DELETE") {
    return socialUnfollowMember(
      db,
      session,
      decodeURIComponent(memberFollowMatch[1])
    );
  }
  if (
    method === "GET" &&
    path === "/api/social/profile"
  ) {
    return socialGetOwnProfile(db, session);
  }

  if (
    method === "POST" &&
    path === "/api/social/profile"
  ) {
    return socialUpdateOwnProfile(db, session, data);
  }

  /* END MEMBER PROFILE ROUTES */
  /* SOCIAL FEED */

  if (method === "GET" && path === "/api/social/feed") {
    return socialListFeed(db, session, url);
  }

  if (method === "POST" && path === "/api/social/posts") {
    return socialCreatePost(db, session, data);
  }

  const postMatch = path.match(
    /^\/api\/social\/posts\/([^/]+)(?:\/(comments|reactions))?$/
  );

  if (postMatch) {
    const postId = postMatch[1];
    const action = postMatch[2];

    if (!action && method === "DELETE") {
      return socialDeletePost(db, session, postId);
    }

    if (action === "comments" && method === "GET") {
      return socialListComments(db, session, postId);
    }

    if (action === "comments" && method === "POST") {
      return socialAddComment(db, session, postId, data);
    }

    if (action === "reactions" && method === "GET") {
      return socialListReactions(db, session, postId);
    }

    if (action === "reactions" && method === "POST") {
      return socialReactToPost(db, session, postId, data);
    }

    if (action === "reactions" && method === "DELETE") {
      return socialRemoveReaction(db, session, postId);
    }
  }

  /* PRIVATE MEDIA UPLOAD AND RETRIEVAL */

  if (method === "POST" && path === "/api/social/media") {
    return socialUploadMedia(env, session, data);
  }
  const mediaMatch = path.match(
    /^\/api\/social\/media\/([^/]+)$/
  );

  if (mediaMatch && method === "GET") {
    return socialGetMedia(
      request,
      env,
      session,
      mediaMatch[1]
    );
  }

  if (mediaMatch && method === "DELETE") {
    return socialDeleteMedia(
      env,
      session,
      mediaMatch[1]
    );
  }


  /* VOICE AND VIDEO CALLS */

  if (method === "POST" && path === "/api/social/calls") {
    return socialStartCall(db, session, data);
  }

  if (
    method === "GET" &&
    path === "/api/social/calls/incoming"
  ) {
    return socialIncomingCalls(db, session);
  }

  const callMatch = path.match(
    /^\/api\/social\/calls\/([^/]+)\/signals$/
  );

  if (callMatch && method === "GET") {
    return socialListCallSignals(
      db,
      session,
      callMatch[1],
      url
    );
  }

  if (callMatch && method === "POST") {
    return socialSendCallSignal(
      db,
      session,
      callMatch[1],
      data
    );
  }


  /* NOTIFICATIONS */

  if (
    method === "GET" &&
    path === "/api/social/notifications"
  ) {
    return socialListNotifications(db, session, url);
  }

  if (
    method === "POST" &&
    path === "/api/social/notifications/read-all"
  ) {
    return socialMarkAllNotificationsRead(db, session);
  }

  if (
    method === "POST" &&
    path === "/api/social/notifications/read"
  ) {
    return socialMarkNotificationRead(
      db,
      session,
      clean(data.notification_id, 100)
    );
  }

/* =========================================================
   WAKAÛNDŪ LIVE — API ROUTES
   ========================================================= */

/* MEMBER APPLICATION */

if (
  method === "POST" &&
  path === "/api/live/broadcaster/apply"
) {
  return liveApply(db, session, data);
}

/* MEMBER APPROVAL STATUS */

if (
  method === "GET" &&
  path === "/api/live/broadcaster/status"
) {
  return liveMyStatus(db, session);
}

/* VIEW ACTIVE SHOWS */

if (
  method === "GET" &&
  path === "/api/live/shows"
) {
  return liveListShows(db, session);
}
/* WEBRTC LIVE SIGNALS */

const liveSignalMatch = path.match(
  /^\/api\/live\/shows\/([^/]+)\/signals$/
);

if (liveSignalMatch && method === "GET") {
  return liveGetSignals(
    db,
    session,
    liveSignalMatch[1]
  );
}

if (liveSignalMatch && method === "POST") {
  return liveSendSignal(
    db,
    session,
    liveSignalMatch[1],
    data
  );
}
/* START LIVE SHOW */

if (
  method === "POST" &&
  path === "/api/live/shows"
) {
  return liveStartShow(db, session, data);
}

/* END LIVE SHOW */

const liveShowMatch = path.match(
  /^\/api\/live\/shows\/([^/]+)\/end$/
);

if (liveShowMatch && method === "POST") {
  return liveEndShow(db, session, liveShowMatch[1]);
}

/* STAFF — LIST APPLICATIONS */

if (
  method === "GET" &&
  path === "/api/staff/live/applications"
) {
  return liveStaffApplications(db, session, url);
}

/* STAFF — REVIEW APPLICATION */

const liveReviewMatch = path.match(
  /^\/api\/staff\/live\/applications\/([^/]+)\/review$/
);

if (liveReviewMatch && method === "POST") {
  return liveReviewApplication(
    db,
    session,
    liveReviewMatch[1],
    data
  );
}
/* END WAKAÛNDŪ LIVE ROUTES */
    /* -------------------- LOGOUT -------------------- */

  if (
    method === "POST" &&
    ["/api/logout", "/api/member/logout"].includes(path)
  ) {
    await db.prepare(`
      DELETE FROM wp_sessions
      WHERE token_hash = ?
    `).bind(session.token_hash).run();

    await audit(db, session, "LOGOUT", {});

    return {
      success: true,
      message: "You have been signed out."
    };
  }

  /* -------------------- CURRENT USER -------------------- */

  if (method === "GET" && path === "/api/me") {
    return {
      success: true,
      member: await getMemberProfile(db, session),
      role: session.role
    };
  }

  /* -------------------- WALLET -------------------- */

  if (
    method === "GET" &&
    ["/api/wallet", "/api/member/wallet"].includes(path)
  ) {
    requireMember(session);

    return {
      success: true,
      wallet: await getMemberWallet(db, session.member_id)
    };
  }

  /* -------------------- TRANSACTION HISTORY -------------------- */

  if (
    method === "GET" &&
    [
      "/api/transactions",
      "/api/member/transactions"
    ].includes(path)
  ) {
    requireMember(session);

    return {
      success: true,
      transactions: await getMemberTransactions(
        db,
        session.member_id
      )
    };
  }

  /* -------------------- DEPOSIT REQUEST -------------------- */

  if (
    method === "POST" &&
    ["/api/deposit", "/api/deposits"].includes(path)
  ) {
    return createPaymentRequest(db, session, data, "DEPOSIT");
  }

  /* -------------------- WITHDRAWAL REQUEST -------------------- */

  if (
    method === "POST" &&
    ["/api/withdraw", "/api/withdrawals"].includes(path)
  ) {
    return createPaymentRequest(db, session, data, "WITHDRAWAL");
  }

  /* -------------------- GENERAL PAYMENT REQUEST -------------------- */

  if (method === "POST" && path === "/api/payment-request") {
    return createPaymentRequest(
      db,
      session,
      data,
      data.requestType || data.type || "PAYMENT"
    );
  }

  /* -------------------- STAFF MONITORING -------------------- */

  if (
    method === "GET" &&
    [
      "/api/monitoring",
      "/api/admin/monitoring",
      "/api/staff/monitoring"
    ].includes(path)
  ) {
    return getMonitoring(db, session);
  }

  /* -------------------- STAFF PAYMENT REQUEST LIST -------------------- */

  if (
    method === "GET" &&
    [
      "/api/admin/payment-requests",
      "/api/staff/payment-requests"
    ].includes(path)
  ) {
    requireStaff(session);

    const result = await db.prepare(`
      SELECT p.*, m.full_name, m.phone
      FROM wp_payment_requests p
      LEFT JOIN wp_members m ON m.id = p.member_id
      ORDER BY p.created_at DESC
      LIMIT 200
    `).all();

    return {
      success: true,
      requests: result.results || []
    };
  }

  /* -------------------- STAFF PAYMENT DECISION -------------------- */

  if (
    method === "POST" &&
    [
      "/api/admin/payment-decision",
      "/api/staff/payment-decision"
    ].includes(path)
  ) {
    return decidePaymentRequest(db, session, data);
  }

  /* -------------------- CHAMA ROUTES -------------------- */

  if (
    method === "GET" &&
    ["/api/chamas", "/api/chama"].includes(path)
  ) {
    return {
      success: true,
      chamas: await listChamaGroups(db, session)
    };
  }

  if (
    method === "POST" &&
    ["/api/chamas", "/api/chama/create"].includes(path)
  ) {
    return createChamaGroup(db, session, data);
  }

  if (
    method === "POST" &&
    [
      "/api/chama/join",
      "/api/chamas/join"
    ].includes(path)
  ) {
    return requestChamaMembership(db, session, data);
  }

  if (
    method === "GET" &&
    path === "/api/chama/members"
  ) {
    const chamaId = clean(
      url.searchParams.get("chamaId") ||
      url.searchParams.get("chama_id"),
      100
    );

    return {
      success: true,
      members: await listChamaMembers(
        db,
        session,
        chamaId
      )
    };
  }

  if (
    method === "POST" &&
    [
      "/api/chama/membership-decision",
      "/api/chamas/membership-decision"
    ].includes(path)
  ) {
    return decideChamaMembership(db, session, data);
  }

  if (
    method === "POST" &&
    [
      "/api/chama/contribute",
      "/api/chamas/contribute"
    ].includes(path)
  ) {
    return createChamaContribution(db, session, data);
  }

  if (
    method === "GET" &&
    path === "/api/chama/contributions"
  ) {
    const chamaId = clean(
      url.searchParams.get("chamaId") ||
      url.searchParams.get("chama_id") ||
      "",
      100
    );

    return {
      success: true,
      contributions: await listChamaContributions(
        db,
        session,
        chamaId
      )
    };
  }

  /* -------------------- CHANGE MEMBER PIN -------------------- */

  if (
    method === "POST" &&
    [
      "/api/member/change-pin",
      "/api/change-pin"
    ].includes(path)
  ) {
    return changeMemberPin(db, session, data);
  }

  /* -------------------- STAFF PIN RECOVERY INBOX -------------------- */

  if (
    method === "GET" &&
    [
      "/api/admin/pin-recovery",
      "/api/staff/pin-recovery",
      "/api/pin/recovery/requests"
    ].includes(path)
  ) {
    return {
      success: true,
      requests: await listPinRecoveryRequests(db, session)
    };
  }

  if (
    method === "POST" &&
    [
      "/api/admin/pin-recovery/decision",
      "/api/staff/pin-recovery/decision",
      "/api/pin/recovery/decision"
    ].includes(path)
  ) {
    return decidePinRecovery(db, session, data);
  }

  if (
    method === "POST" &&
    path === "/api/pin/recovery/complete"
  ) {
    requireMember(session);
    return completePinRecovery(db, session, data);
  }

  /* -------------------- CUSTOMER CARE -------------------- */

  if (
    method === "GET" &&
    [
      "/api/customer-care/conversations",
      "/api/staff/customer-care/conversations"
    ].includes(path)
  ) {
    const staffView =
      path.startsWith("/api/staff/") ||
      url.searchParams.get("staff") === "1";

    return {
      success: true,
      conversations: await listCustomerCareConversations(
        db,
        session,
        staffView
      )
    };
  }

  if (
    method === "POST" &&
    path === "/api/customer-care/conversations"
  ) {
    return createCustomerCareConversation(
      db,
      session,
      data
    );
  }

  if (
    method === "POST" &&
    path === "/api/customer-care/callback"
  ) {
    return createCallbackRequest(db, session, data);
  }

  if (
    method === "GET" &&
    [
      "/api/staff/customer-care/callbacks",
      "/api/admin/customer-care/callbacks"
    ].includes(path)
  ) {
    return {
      success: true,
      callbacks: await listCustomerCareCallbacks(db, session)
    };
  }

  const careMatch = path.match(
    /^\/api\/(?:staff\/)?customer-care\/conversations\/([^/]+)\/(messages|assistant|close)$/
  );

  if (careMatch) {
    const conversationId = careMatch[1];
    const action = careMatch[2];

    if (action === "messages" && method === "GET") {
      return {
        success: true,
        messages: await listConversationMessages(
          db,
          session,
          conversationId
        )
      };
    }

    if (action === "messages" && method === "POST") {
      return sendCustomerCareMessage(
        db,
        session,
        conversationId,
        data
      );
    }

    if (action === "close" && method === "POST") {
      return closeCustomerCareConversation(
        db,
        session,
        conversationId
      );
    }

    if (action === "assistant" && method === "POST") {
      fail(
        503,
        "Customer Care assistant is not configured. Please message the support team."
      );
    }
  }

  /* -------------------- MEMBER OVERSIGHT -------------------- */

  if (
    method === "GET" &&
    [
      "/api/admin/members",
      "/api/members",
      "/api/staff/members"
    ].includes(path)
  ) {
    return {
      success: true,
      members: await getAllMembers(db, session)
    };
  }

  if (
    method === "GET" &&
    [
      "/api/admin/workflows",
      "/api/staff/workflows",
      "/api/workflows/oversight"
    ].includes(path)
  ) {
    return {
      success: true,
      oversight: await getWorkflowOversight(db, session)
    };
  }
/* -------------------- MEMBER ACCOUNT STATUS ACTIONS -------------------- */

if (
  method === "POST" &&
  path === "/api/admin/members/status"
) {
  return updateMemberAccountStatus(db, session, data);
}

if (
  method === "POST" &&
  path === "/api/admin/members/delete"
) {
  return softDeleteMemberAccount(db, session, data);
}
  /* -------------------- PRIVATE MEMBER CHAT -------------------- */

  if (
    method === "POST" &&
    [
      "/api/chat/conversations",
      "/api/private-chat/conversations"
    ].includes(path)
  ) {
    return createOrFindPrivateChat(db, session, data);
  }

  if (
    method === "GET" &&
    [
      "/api/chat/conversations",
      "/api/private-chat/conversations"
    ].includes(path)
  ) {
    return {
      success: true,
      conversations: await listPrivateChats(db, session)
    };
  }

  const privateChatMatch = path.match(
    /^\/api\/(?:chat|private-chat)\/conversations\/([^/]+)\/(messages|read)$/
  );

  if (privateChatMatch) {
    const conversationId = privateChatMatch[1];
    const action = privateChatMatch[2];

    if (action === "messages" && method === "GET") {
      return {
        success: true,
        messages: await listPrivateChatMessages(
          db,
          session,
          conversationId
        )
      };
    }

    if (action === "messages" && method === "POST") {
      return sendPrivateChatMessage(
        db,
        session,
        conversationId,
        data
      );
    }

    if (action === "read" && method === "POST") {
      return markPrivateChatRead(
        db,
        session,
        conversationId
      );
    }
  }

  /* -------------------- UNKNOWN ROUTE -------------------- */

  fail(404, "API endpoint not found.");
}

/* =========================================================
   G. CORS, ERRORS AND WORKER EXPORT
   ========================================================= */

const ALLOWED_ORIGIN = "https://wakamundu.github.io";

function workerJson(
  data,
  status = 200,
  origin = ALLOWED_ORIGIN
) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers":
        "Content-Type, Authorization, X-Visitor-Token",
      "Vary": "Origin"
    }
  });
}

function corsPreflight() {
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers":
        "Content-Type, Authorization, X-Visitor-Token",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin"
    }
  });
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");

    if (origin && origin !== ALLOWED_ORIGIN) {
      return workerJson(
        {
          success: false,
          message: "Origin not allowed."
        },
        403
      );
    }

    if (request.method === "OPTIONS") {
      return corsPreflight();
    }

    try {
      if (!env.DB) {
        fail(503, "D1 database binding DB is missing.");
      }
      await ensureCoreTables(env.DB);
      await ensureExtraTables(env.DB);

      const requestPath = new URL(request.url).pathname;

      
      const needsSocialSetup =
        requestPath.startsWith("/api/social/") ||
        requestPath.startsWith("/api/admin/social/");

      const needsMarketplaceSetup =
        requestPath.startsWith("/api/market/") ||
        requestPath.startsWith("/api/admin/marketplace/");
      if (needsMarketplaceSetup) {
        await ensureMarketCompatibilityColumns(env.DB);
        await ensureMarketPaymentTables(env.DB);
      }
      if (needsSocialSetup) {

        await ensureSocialTables(env.DB);
        await ensureSocialCompatibilityColumns(env.DB);
        await ensureSocialCallTables(env.DB);
        await ensureWakaunduLiveTables(env.DB);

        await ensureSocialColumn(env.DB, "wp_social_media", "secure_url", "TEXT");
        await ensureSocialColumn(env.DB, "wp_social_media", "public_id", "TEXT");
        await ensureSocialColumn(env.DB, "wp_social_media", "resource_type", "TEXT");
        await ensureSocialColumn(env.DB, "wp_social_media", "format", "TEXT");
      }

      const result = await handle(request, env);

      return workerJson(
        result,
        200,
        ALLOWED_ORIGIN
      );

    } catch (error) {
      const status =
        error instanceof HttpError
          ? error.status
          : 500;

      const message =
        error instanceof HttpError
          ? error.message
          : "An unexpected server error occurred.";

      if (!(error instanceof HttpError)) {
        console.error("Wakaûndū Pay Worker error:", error);
      }

      return workerJson(
        {
          success: false,
          message
        },
        status,
        ALLOWED_ORIGIN
      );
    }
  }
};

/* =========================================================
   END OF WAKAÛNDŪ PAY NETWORK WORKER
   ========================================================= */
