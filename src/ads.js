const ADS_REWARDED_UNIT = "ca-app-pub-5659609052580285/4421457009";
const SIX_HOURS_MS = 6 * 60 * 60 * 1000;
const SESSION_LIFETIME_MS = 24 * 60 * 60 * 1000;

let cachedKeys = null;
let cachedKeysAt = 0;

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
  }
});

function fsString(value) { return { stringValue: String(value) }; }
function fsInteger(value) { return { integerValue: String(value) }; }
function fsTimestamp(value) { return { timestampValue: new Date(value).toISOString() }; }
function fieldString(fields, key) { return fields?.[key]?.stringValue || ""; }
function fieldNumber(fields, key) { return Number(fields?.[key]?.integerValue || 0); }
function fieldDate(fields, key) {
  const value = fields?.[key]?.timestampValue;
  return value ? Date.parse(value) : 0;
}
function docName(projectId, path) {
  return `projects/${projectId}/databases/(default)/documents/${path}`;
}

function pemToBytes(pem) {
  const clean = pem.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\\s/g, "");
  const binary = atob(clean);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function base64UrlBytes(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function derEcdsaToRaw(der) {
  if (der.length < 8 || der[0] !== 0x30) throw new Error("Invalid ECDSA signature");
  let offset = 2;
  if (der[1] & 0x80) offset += (der[1] & 0x7f);
  if (der[offset++] !== 0x02) throw new Error("Invalid ECDSA R");
  const rLength = der[offset++];
  let r = der.slice(offset, offset + rLength);
  offset += rLength;
  if (der[offset++] !== 0x02) throw new Error("Invalid ECDSA S");
  const sLength = der[offset++];
  let s = der.slice(offset, offset + sLength);
  while (r.length > 32 && r[0] === 0) r = r.slice(1);
  while (s.length > 32 && s[0] === 0) s = s.slice(1);
  if (r.length > 32 || s.length > 32) throw new Error("Invalid ECDSA integer");
  const raw = new Uint8Array(64);
  raw.set(r, 32 - r.length);
  raw.set(s, 64 - s.length);
  return raw;
}

async function getGoogleAccessToken(env) {
  const b64url = data => {
    const bytes = typeof data === "string" ? new TextEncoder().encode(data) : new Uint8Array(data);
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  };
  const pem = env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\\s/g, "");
  const binary = atob(pem);
  const keyBytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64url(JSON.stringify({
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));
  const unsigned = header + "." + claim;
  const privateKey = await crypto.subtle.importKey(
    "pkcs8", keyBytes, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", privateKey, new TextEncoder().encode(unsigned)
  );
  const assertion = unsigned + "." + b64url(signature);
  const result = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });
  const data = await result.json();
  if (!result.ok || !data.access_token) throw new Error("Google access token unavailable");
  return data.access_token;
}

async function verifyFirebaseIdToken(idToken, env) {
  const result = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${env.FIREBASE_WEB_API_KEY}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken })
    }
  );
  const data = await result.json();
  if (!result.ok || !data.users?.[0]?.localId) throw new Error("Invalid Firebase login");
  return data.users[0].localId;
}

async function firestoreGet(path, token, projectId) {
  const result = await fetch(
    `https://firestore.googleapis.com/v1/${docName(projectId, path)}`,
    { headers: { Authorization: `Bearer ${token}` } }
  );
  if (result.status === 404) return null;
  if (!result.ok) throw new Error("Firestore read failed");
  return result.json();
}

async function firestoreCommit(writes, token, projectId) {
  const result = await fetch(
    `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents:commit`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ writes })
    }
  );
  if (!result.ok) {
    const error = new Error("Firestore commit failed");
    error.status = result.status;
    throw error;
  }
  return result.json();
}

async function getAdMobKeys() {
  if (cachedKeys && Date.now() - cachedKeysAt < 60 * 60 * 1000) return cachedKeys;
  const response = await fetch("https://gstatic.com/admob/reward/verifier-keys.json", {
    cf: { cacheTtl: 3600, cacheEverything: true }
  });
  if (!response.ok) throw new Error("Could not load AdMob verification keys");
  const data = await response.json();
  if (!Array.isArray(data.keys) || data.keys.length === 0) throw new Error("AdMob keys unavailable");
  cachedKeys = data.keys;
  cachedKeysAt = Date.now();
  return cachedKeys;
}

async function verifyAdMobCallback(url) {
  const rawQuery = url.search.startsWith("?") ? url.search.slice(1) : url.search;
  const marker = "&signature=";
  const signatureIndex = rawQuery.lastIndexOf(marker);
  if (signatureIndex < 0) throw new Error("Missing signature");
  const signedContent = rawQuery.slice(0, signatureIndex);
  const signatureAndKey = rawQuery.slice(signatureIndex + 1);
  const match = signatureAndKey.match(/^signature=([^&]+)&key_id=([0-9]+)$/);
  if (!match) throw new Error("Invalid signature parameters");

  const signature = base64UrlBytes(match[1]);
  const keyId = Number(match[2]);
  const keys = await getAdMobKeys();
  const keyData = keys.find(item => Number(item.keyId) === keyId);
  if (!keyData?.base64) throw new Error("Unknown AdMob signing key");

  const publicKey = await crypto.subtle.importKey(
    "spki",
    Uint8Array.from(atob(keyData.base64), c => c.charCodeAt(0)),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    derEcdsaToRaw(signature),
    new TextEncoder().encode(signedContent)
  );
  if (!valid) throw new Error("AdMob signature invalid");
  return new URLSearchParams(rawQuery);
}

async function createRewardSession(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const idToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (!idToken) return json({ error: "Login required" }, 401);

  const body = await request.json();
  const batchId = typeof body.batchId === "string" ? body.batchId : "";
  if (!/^[a-zA-Z0-9_-]{1,150}$/.test(batchId)) return json({ error: "Invalid batch" }, 400);

  const uid = await verifyFirebaseIdToken(idToken, env);
  const accessToken = await getGoogleAccessToken(env);
  const progressPath = `users/${encodeURIComponent(uid)}/adUnlockProgress/${encodeURIComponent(batchId)}`;
  const [user, batch, existingProgress] = await Promise.all([
    firestoreGet(`users/${encodeURIComponent(uid)}`, accessToken, env.FIREBASE_PROJECT_ID),
    firestoreGet(`batches/${encodeURIComponent(batchId)}`, accessToken, env.FIREBASE_PROJECT_ID),
    firestoreGet(progressPath, accessToken, env.FIREBASE_PROJECT_ID)
  ]);

  if (fieldString(user?.fields, "role") !== "student") return json({ error: "Student account required" }, 403);
  if (!batch || batch.fields?.isActive?.booleanValue !== true) return json({ error: "Batch unavailable" }, 404);

  const oldSessionId = fieldString(existingProgress?.fields, "sessionId");
  if (oldSessionId && fieldString(existingProgress?.fields, "status") === "active") {
    const oldSession = await firestoreGet(`adRewardSessions/${encodeURIComponent(oldSessionId)}`, accessToken, env.FIREBASE_PROJECT_ID);
    if (oldSession &&
        fieldString(oldSession.fields, "uid") === uid &&
        fieldString(oldSession.fields, "batchId") === batchId &&
        fieldString(oldSession.fields, "status") === "active" &&
        fieldDate(oldSession.fields, "expiresAt") > Date.now()) {
      return json({
        success: true,
        sessionId: oldSessionId,
        batchId,
        rewardCount: fieldNumber(oldSession.fields, "rewardCount"),
        expiresAt: fieldDate(oldSession.fields, "expiresAt")
      });
    }
  }

  const sessionId = crypto.randomUUID();
  const now = Date.now();
  const expiresAt = now + SESSION_LIFETIME_MS;
  const path = `adRewardSessions/${sessionId}`;
  const fields = {
    uid: fsString(uid),
    batchId: fsString(batchId),
    batchName: fsString(fieldString(batch.fields, "name") || "Batch"),
    rewardCount: fsInteger(0),
    status: fsString("active"),
    createdAt: fsTimestamp(now),
    expiresAt: fsTimestamp(expiresAt)
  };
  const progressFields = {
    sessionId: fsString(sessionId),
    rewardCount: fsInteger(0),
    status: fsString("active"),
    sessionExpiresAt: fsTimestamp(expiresAt),
    updatedAt: fsTimestamp(now)
  };
  const writes = [
    {
      update: { name: docName(env.FIREBASE_PROJECT_ID, path), fields },
      currentDocument: { exists: false }
    },
    {
      update: { name: docName(env.FIREBASE_PROJECT_ID, progressPath), fields: progressFields },
      updateMask: { fieldPaths: Object.keys(progressFields) },
      currentDocument: existingProgress?.updateTime
        ? { updateTime: existingProgress.updateTime }
        : { exists: false }
    }
  ];
  await firestoreCommit(writes, accessToken, env.FIREBASE_PROJECT_ID);
  return json({ success: true, sessionId, batchId, rewardCount: 0, expiresAt });
}

async function handleRewardCallback(url, env) {
  const params = await verifyAdMobCallback(url);
  const adUnit = params.get("ad_unit") || "";
  const uid = params.get("user_id") || "";
  const sessionId = params.get("custom_data") || "";
  const transactionId = params.get("transaction_id") || "";
  const timestamp = Number(params.get("timestamp") || 0);

  if (adUnit !== ADS_REWARDED_UNIT) throw new Error("Unexpected ad unit");
  if (!uid || !sessionId || !transactionId || !/^[a-zA-Z0-9_-]{1,150}$/.test(sessionId)) {
    throw new Error("Required reward fields missing");
  }
  if (!/^[a-fA-F0-9]{16,128}$/.test(transactionId)) throw new Error("Invalid transaction ID");
  if (!Number.isFinite(timestamp) || Math.abs(Date.now() - timestamp) > 48 * 60 * 60 * 1000) {
    throw new Error("Reward timestamp outside accepted window");
  }

  const accessToken = await getGoogleAccessToken(env);
  const transactionPath = `adRewardTransactions/${transactionId}`;
  const sessionPath = `adRewardSessions/${sessionId}`;
  const userPath = `users/${encodeURIComponent(uid)}`;
  const [priorTransaction, session, user] = await Promise.all([
    firestoreGet(transactionPath, accessToken, env.FIREBASE_PROJECT_ID),
    firestoreGet(sessionPath, accessToken, env.FIREBASE_PROJECT_ID),
    firestoreGet(userPath, accessToken, env.FIREBASE_PROJECT_ID)
  ]);

  if (priorTransaction) return json({ success: true, duplicate: true });
  if (!session || fieldString(session.fields, "uid") !== uid) throw new Error("Reward session not found");
  if (fieldString(user?.fields, "role") !== "student") throw new Error("Student account not eligible");
  if (fieldString(session.fields, "status") !== "active") throw new Error("Reward session is not active");
  if (fieldDate(session.fields, "expiresAt") < Date.now()) throw new Error("Reward session expired");

  const batchId = fieldString(session.fields, "batchId");
  if (!batchId) throw new Error("Reward session has no batch");
  const batch = await firestoreGet(`batches/${encodeURIComponent(batchId)}`, accessToken, env.FIREBASE_PROJECT_ID);
  if (!batch || batch.fields?.isActive?.booleanValue !== true) throw new Error("Batch unavailable");

  const accessPath = `users/${encodeURIComponent(uid)}/batchAccess/${encodeURIComponent(batchId)}`;
  const progressPath = `users/${encodeURIComponent(uid)}/adUnlockProgress/${encodeURIComponent(batchId)}`;
  const [currentAccess, progress] = await Promise.all([
    firestoreGet(accessPath, accessToken, env.FIREBASE_PROJECT_ID),
    firestoreGet(progressPath, accessToken, env.FIREBASE_PROJECT_ID)
  ]);
  if (fieldString(currentAccess?.fields, "source") === "admin") {
    // Record the verified transaction without replacing permanent administrator access.
    await firestoreCommit([{
      update: {
        name: docName(env.FIREBASE_PROJECT_ID, transactionPath),
        fields: {
          uid: fsString(uid),
          batchId: fsString(batchId),
          sessionId: fsString(sessionId),
          createdAt: fsTimestamp(Date.now())
        }
      },
      currentDocument: { exists: false }
    }], accessToken, env.FIREBASE_PROJECT_ID);
    return json({ success: true, permanentAccess: true });
  }

  const count = fieldNumber(session.fields, "rewardCount") + 1;
  const completed = count >= 6;
  const now = Date.now();
  const sessionFields = {
    rewardCount: fsInteger(completed ? 6 : count),
    status: fsString(completed ? "completed" : "active"),
    lastRewardAt: fsTimestamp(now)
  };
  if (completed) sessionFields.completedAt = fsTimestamp(now);

  if (!progress || fieldString(progress.fields, "sessionId") !== sessionId) {
    throw new Error("Reward progress session mismatch");
  }
  const progressFields = {
    rewardCount: fsInteger(completed ? 6 : count),
    status: fsString(completed ? "completed" : "active"),
    updatedAt: fsTimestamp(now)
  };
  if (completed) progressFields.completedAt = fsTimestamp(now);

  const writes = [
    {
      update: {
        name: docName(env.FIREBASE_PROJECT_ID, transactionPath),
        fields: {
          uid: fsString(uid),
          batchId: fsString(batchId),
          sessionId: fsString(sessionId),
          createdAt: fsTimestamp(now)
        }
      },
      currentDocument: { exists: false }
    },
    {
      update: {
        name: docName(env.FIREBASE_PROJECT_ID, sessionPath),
        fields: sessionFields
      },
      updateMask: { fieldPaths: Object.keys(sessionFields) },
      currentDocument: { updateTime: session.updateTime }
    },
    {
      update: {
        name: docName(env.FIREBASE_PROJECT_ID, progressPath),
        fields: progressFields
      },
      updateMask: { fieldPaths: Object.keys(progressFields) },
      currentDocument: { updateTime: progress.updateTime }
    }
  ];

  if (completed) {
    const accessFields = {
      source: fsString("rewarded_ads"),
      rewardCount: fsInteger(6),
      grantedAt: fsTimestamp(now),
      expiresAt: fsTimestamp(now + SIX_HOURS_MS)
    };
    const accessWrite = {
      update: {
        name: docName(env.FIREBASE_PROJECT_ID, accessPath),
        fields: accessFields
      },
      updateMask: { fieldPaths: Object.keys(accessFields) }
    };
    if (currentAccess?.updateTime) {
      accessWrite.currentDocument = { updateTime: currentAccess.updateTime };
    } else {
      accessWrite.currentDocument = { exists: false };
    }
    writes.push(accessWrite);
  }

  try {
    await firestoreCommit(writes, accessToken, env.FIREBASE_PROJECT_ID);
  } catch (error) {
    // A concurrent duplicate or update conflict is retried by AdMob.
    if (error.status === 409 || error.status === 400) {
      const duplicateCheck = await firestoreGet(transactionPath, accessToken, env.FIREBASE_PROJECT_ID);
      if (duplicateCheck) return json({ success: true, duplicate: true });
    }
    throw error;
  }

  return json({
    success: true,
    rewardCount: completed ? 6 : count,
    unlocked: completed,
    expiresAt: completed ? now + SIX_HOURS_MS : null
  });
}

export async function handleAdsRequest(request, env) {
  const url = new URL(request.url);
  if (!url.pathname.startsWith("/ads/")) return null;

  if (request.method === "OPTIONS") return json({ ok: true });
  try {
    if (url.pathname === "/ads/session" && request.method === "POST") {
      return await createRewardSession(request, env);
    }
    if (url.pathname === "/ads/ssv" && request.method === "GET") {
      return await handleRewardCallback(url, env);
    }
    return json({ error: "Ads endpoint not found" }, 404);
  } catch (error) {
    console.error("TOPRANK ADS ERROR:", error);
    // Non-200 makes AdMob retry a callback that may have failed transiently.
    return json({ success: false, error: "Reward verification failed" }, 500);
  }
}
