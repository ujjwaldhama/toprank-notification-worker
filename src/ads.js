
const ADMOB_REWARDED_AD_UNIT_ID =
  "ca-app-pub-5659609052580285/7270217283";

const SSV_PATH = "/admob/ssv";
const REQUIRED_ADS = 6;
const ACCESS_HOURS = 6;
const GOOGLE_KEYS_URL =
  "https://www.gstatic.com/admob/reward/verifier-keys.json";

let cachedKeys = null;
let cachedKeysAt = 0;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

function base64url(data) {
  const bytes = typeof data === "string"
    ? new TextEncoder().encode(data)
    : new Uint8Array(data);

  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64ToBytes(value) {
  const normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = normalized + "=".repeat(
    (4 - normalized.length % 4) % 4
  );

  const binary = atob(padded);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function pemToBytes(pem) {
  const clean = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(clean);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function readDerLength(bytes, state) {
  let length = bytes[state.index++];

  if (length < 0x80) return length;

  const count = length & 0x7f;
  if (count === 0 || count > 2) {
    throw new Error("Invalid signature length.");
  }

  length = 0;
  for (let i = 0; i < count; i++) {
    length = (length << 8) | bytes[state.index++];
  }

  return length;
}

function derIntegerTo32(bytes) {
  let start = 0;

  while (start < bytes.length - 1 && bytes[start] === 0) {
    start++;
  }

  const value = bytes.slice(start);

  if (value.length > 32) {
    throw new Error("Invalid ECDSA integer.");
  }

  const output = new Uint8Array(32);
  output.set(value, 32 - value.length);
  return output;
}

function derSignatureToRaw(signature) {
  const state = { index: 0 };

  if (signature[state.index++] !== 0x30) {
    throw new Error("Invalid ECDSA signature.");
  }

  const sequenceLength = readDerLength(signature, state);
  if (sequenceLength !== signature.length - state.index) {
    throw new Error("Invalid ECDSA sequence.");
  }

  if (signature[state.index++] !== 0x02) {
    throw new Error("Invalid ECDSA R value.");
  }

  const rLength = readDerLength(signature, state);
  const r = derIntegerTo32(
    signature.slice(state.index, state.index + rLength)
  );
  state.index += rLength;

  if (signature[state.index++] !== 0x02) {
    throw new Error("Invalid ECDSA S value.");
  }

  const sLength = readDerLength(signature, state);
  const s = derIntegerTo32(
    signature.slice(state.index, state.index + sLength)
  );
  state.index += sLength;

  if (state.index !== signature.length) {
    throw new Error("Invalid ECDSA signature ending.");
  }

  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return raw;
}

async function getAdmobKeys() {
  const now = Date.now();

  if (cachedKeys && now - cachedKeysAt < 23 * 60 * 60 * 1000) {
    return cachedKeys;
  }

  const result = await fetch(GOOGLE_KEYS_URL);

  if (!result.ok) {
    throw new Error("Could not fetch AdMob verification keys.");
  }

  const data = await result.json();

  if (!Array.isArray(data.keys) || data.keys.length === 0) {
    throw new Error("AdMob verification keys are unavailable.");
  }

  cachedKeys = data.keys;
  cachedKeysAt = now;

  return cachedKeys;
}

async function verifyAdmobSignature(url) {
  const rawQuery = url.search.slice(1);

  const marker = "&signature=";
  const signatureIndex = rawQuery.indexOf(marker);

  if (signatureIndex < 0) {
    throw new Error("Missing signature.");
  }

  const signedQuery = rawQuery.slice(0, signatureIndex);
  const signatureAndKey = rawQuery.slice(signatureIndex + 1);

  const match = /^signature=([^&]+)&key_id=([0-9]+)$/.exec(
    signatureAndKey
  );

  if (!match) {
    throw new Error("Invalid signature parameters.");
  }

  const signature = base64ToBytes(match[1]);
  const keyId = Number(match[2]);

  const keys = await getAdmobKeys();
  const selectedKey = keys.find(key => Number(key.keyId) === keyId);

  if (!selectedKey) {
    throw new Error("Unknown AdMob verification key.");
  }

  const publicKey = await crypto.subtle.importKey(
    "spki",
    base64ToBytes(selectedKey.base64),
    {
      name: "ECDSA",
      namedCurve: "P-256"
    },
    false,
    ["verify"]
  );

  const rawSignature = derSignatureToRaw(signature);

  const valid = await crypto.subtle.verify(
    {
      name: "ECDSA",
      hash: "SHA-256"
    },
    publicKey,
    rawSignature,
    new TextEncoder().encode(signedQuery)
  );

  if (!valid) {
    throw new Error("AdMob signature verification failed.");
  }

  return true;
}

async function getGoogleAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);

  const header = base64url(JSON.stringify({
    alg: "RS256",
    typ: "JWT"
  }));

  const claim = base64url(JSON.stringify({
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));

  const unsigned = `${header}.${claim}`;

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pemToBytes(env.FIREBASE_PRIVATE_KEY),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(unsigned)
  );

  const assertion = `${unsigned}.${base64url(signature)}`;

  const result = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion
      })
    }
  );

  const data = await result.json();

  if (!result.ok || !data.access_token) {
    throw new Error("Firebase access token generation failed.");
  }

  return data.access_token;
}

function firestoreBase(projectId) {
  return `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents`;
}

async function firestoreGet(path, token, projectId) {
  const result = await fetch(
    `${firestoreBase(projectId)}/${path}`,
    {
      headers: {
        Authorization: `Bearer ${token}`
      }
    }
  );

  if (result.status === 404) return null;

  if (!result.ok) {
    throw new Error(
      `Firestore read failed: ${result.status}`
    );
  }

  return result.json();
}

function firestoreInteger(doc, field) {
  return Number(doc?.fields?.[field]?.integerValue || 0);
}

function firestoreString(doc, field) {
  return doc?.fields?.[field]?.stringValue || "";
}

function firestoreTimestamp(doc, field) {
  return doc?.fields?.[field]?.timestampValue || null;
}

function documentName(projectId, path) {
  return `projects/${projectId}/databases/(default)/documents/${path}`;
}

async function firestoreCommit(writes, token, projectId) {
  const result = await fetch(
    `${firestoreBase(projectId)}:commit`,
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
    const details = await result.text();
    throw new Error(
      `Firestore commit failed (${result.status}): ${details.slice(0, 500)}`
    );
  }

  return result.json();
}

async function processVerifiedReward(params, env) {
  const userId = params.get("user_id") || "";
  const batchId = params.get("custom_data") || "";
  const transactionId = params.get("transaction_id") || "";
  const adUnit = params.get("ad_unit") || "";
  const rewardAmount = Number(params.get("reward_amount"));

  if (!/^[A-Za-z0-9_-]{1,128}$/.test(userId)) {
    throw new Error("Invalid user ID.");
  }

  if (!/^[A-Za-z0-9_-]{1,150}$/.test(batchId)) {
    throw new Error("Invalid batch ID.");
  }

  if (!/^[a-fA-F0-9]{16,128}$/.test(transactionId)) {
    throw new Error("Invalid transaction ID.");
  }

  if (adUnit !== ADMOB_REWARDED_AD_UNIT_ID) {
    throw new Error("Unexpected rewarded ad unit.");
  }

  if (!Number.isSafeInteger(rewardAmount) || rewardAmount <= 0) {
    throw new Error("Invalid reward amount.");
  }

  if (
    !env.FIREBASE_PROJECT_ID ||
    !env.FIREBASE_CLIENT_EMAIL ||
    !env.FIREBASE_PRIVATE_KEY
  ) {
    throw new Error("Firebase Worker secrets are missing.");
  }

  const token = await getGoogleAccessToken(env);
  const projectId = env.FIREBASE_PROJECT_ID;

  const batchPath = `batches/${batchId}`;
  const progressPath =
    `users/${userId}/adProgress/${batchId}`;
  const accessPath =
    `users/${userId}/batchAccess/${batchId}`;
  const rewardPath =
    `adRewardTransactions/${transactionId}`;

  const batch = await firestoreGet(batchPath, token, projectId);

  if (!batch) {
    throw new Error("Batch does not exist.");
  }

  // Retry if another reward updates the same user's count concurrently.
  for (let attempt = 0; attempt < 4; attempt++) {
    const existingReward = await firestoreGet(
      rewardPath,
      token,
      projectId
    );

    if (existingReward) {
      return { success: true, duplicate: true };
    }

    const [progress, access] = await Promise.all([
      firestoreGet(progressPath, token, projectId),
      firestoreGet(accessPath, token, projectId)
    ]);

    const now = new Date();
    const nowIso = now.toISOString();

    const source = firestoreString(access, "source");
    const expiryValue = firestoreTimestamp(access, "expiresAt");
    const expiryTime = expiryValue ? Date.parse(expiryValue) : 0;

    const activeRewardAccess =
      source === "rewarded_ads" &&
      expiryTime > now.getTime();

    const adminAccess = source === "admin";

    let oldCount = firestoreInteger(progress, "count");

    if (oldCount >= REQUIRED_ADS && !activeRewardAccess) {
      oldCount = 0;
    }

    const newCount = Math.min(oldCount + 1, REQUIRED_ADS);

    const rewardDocument = {
      name: documentName(projectId, rewardPath),
      fields: {
        userId: { stringValue: userId },
        batchId: { stringValue: batchId },
        transactionId: { stringValue: transactionId },
        adUnit: { stringValue: adUnit },
        createdAt: { timestampValue: nowIso }
      }
    };

    const progressDocument = {
      name: documentName(projectId, progressPath),
      fields: {
        count: { integerValue: String(newCount) },
        updatedAt: { timestampValue: nowIso }
      }
    };

    const writes = [
      {
        update: rewardDocument,
        currentDocument: { exists: false }
      },
      {
        update: progressDocument,
        updateMask: {
          fieldPaths: ["count", "updatedAt"]
        },
        currentDocument: progress
          ? { updateTime: progress.updateTime }
          : { exists: false }
      }
    ];

    if (
      newCount >= REQUIRED_ADS &&
      !activeRewardAccess &&
      !adminAccess
    ) {
      const expiry = new Date(
        now.getTime() + ACCESS_HOURS * 60 * 60 * 1000
      );

      writes.push({
        update: {
          name: documentName(projectId, accessPath),
          fields: {
            batchId: { stringValue: batchId },
            source: { stringValue: "rewarded_ads" },
            grantedAt: { timestampValue: nowIso },
            expiresAt: { timestampValue: expiry.toISOString() }
          }
        },
        updateMask: {
          fieldPaths: [
            "batchId",
            "source",
            "grantedAt",
            "expiresAt"
          ]
        },
        currentDocument: access
          ? { updateTime: access.updateTime }
          : { exists: false }
      });
    }

    try {
      await firestoreCommit(writes, token, projectId);

      return {
        success: true,
        duplicate: false,
        count: newCount,
        unlocked: newCount >= REQUIRED_ADS
      };
    } catch (error) {
      const rewardAfterFailure = await firestoreGet(
        rewardPath,
        token,
        projectId
      );

      if (rewardAfterFailure) {
        return { success: true, duplicate: true };
      }

      if (attempt === 3) throw error;
    }
  }

  throw new Error("Could not safely process reward.");
}

export async function handleAdsRequest(request, env) {
  const url = new URL(request.url);

  if (url.pathname !== SSV_PATH) {
    return null;
  }

  if (request.method !== "GET") {
    return json({ error: "GET required." }, 405);
  }

  try {
    await verifyAdmobSignature(url);

    const params = url.searchParams;

    const result = await processVerifiedReward(params, env);

    return json(result, 200);
  } catch (error) {
    console.error("TOPRANK ADMOB SSV ERROR:", error.message);

    return json({
      success: false,
      error: error.message || "Reward verification failed."
    }, 400);
  }
}

