
const ADMOB_KEYS_URL =
  "https://www.gstatic.com/admob/reward/verifier-keys.json";

const FIRESTORE_BASE =
  "https://firestore.googleapis.com/v1";

const OAUTH_TOKEN_URL =
  "https://oauth2.googleapis.com/token";

const FIREBASE_SCOPE =
  "https://www.googleapis.com/auth/datastore";

const SSV_PATH = "/admob/ssv";

// Google SSV sends the numeric ad-unit ID (not the full SDK ad-unit string).
const ADMOB_REWARDED_AD_UNIT_ID = "7270217283";

const REQUIRED_ADS = 6;
const ACCESS_HOURS = 6;

let googleKeysCache = null;
let googleKeysCacheTime = 0;

let firebaseTokenCache = null;
let firebaseTokenExpiry = 0;

// --------------------------------------------------
// COMMON HELPERS
// --------------------------------------------------

class InvalidCallbackError extends Error {
  constructor(message) {
    super(message);
    this.name = "InvalidCallbackError";
  }
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

function base64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

function base64UrlToBytes(value) {
  let normalized = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  while (normalized.length % 4 !== 0) {
    normalized += "=";
  }

  return base64ToBytes(normalized);
}

function bytesToBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function encodeBase64Url(text) {
  return bytesToBase64Url(
    new TextEncoder().encode(text)
  );
}

function firestoreDocumentPath(path) {
  return path
    .split("/")
    .map(encodeURIComponent)
    .join("/");
}

function firestoreValue(value) {
  if (typeof value === "string") {
    return { stringValue: value };
  }

  if (typeof value === "number") {
    return { integerValue: String(value) };
  }

  if (value instanceof Date) {
    return { timestampValue: value.toISOString() };
  }

  return { nullValue: null };
}

function readString(document, field) {
  return document?.fields?.[field]?.stringValue ?? "";
}

function readInteger(document, field) {
  const value = document?.fields?.[field]?.integerValue;
  return Number(value ?? 0);
}

// --------------------------------------------------
// GOOGLE ADMOB PUBLIC KEYS
// --------------------------------------------------

async function getGooglePublicKeys(forceRefresh = false) {
  const now = Date.now();

  if (
    !forceRefresh &&
    googleKeysCache &&
    now - googleKeysCacheTime < 23 * 60 * 60 * 1000
  ) {
    return googleKeysCache;
  }

  const response = await fetch(ADMOB_KEYS_URL, {
    headers: {
      Accept: "application/json",
    },
  });

  if (!response.ok) {
    throw new Error("Could not download AdMob verification keys.");
  }

  const data = await response.json();

  if (!Array.isArray(data.keys) || data.keys.length === 0) {
    throw new Error("Google returned no AdMob verification keys.");
  }

  const keys = new Map();

  for (const item of data.keys) {
    if (
      item.keyId === undefined ||
      typeof item.base64 !== "string"
    ) {
      continue;
    }

    keys.set(String(item.keyId), item.base64);
  }

  if (keys.size === 0) {
    throw new Error("No usable AdMob public keys were found.");
  }

  googleKeysCache = keys;
  googleKeysCacheTime = now;

  return keys;
}

// --------------------------------------------------
// ECDSA DER SIGNATURE TO WEBCRYPTO FORMAT
// --------------------------------------------------

function derSignatureToRaw(der) {
  let offset = 0;

  if (der[offset++] !== 0x30) {
    throw new InvalidCallbackError("Invalid AdMob signature format.");
  }

  let sequenceLength = der[offset++];

  if (sequenceLength & 0x80) {
    const lengthBytes = sequenceLength & 0x7f;
    sequenceLength = 0;

    for (let i = 0; i < lengthBytes; i++) {
      sequenceLength =
        (sequenceLength << 8) | der[offset++];
    }
  }

  if (der[offset++] !== 0x02) {
    throw new InvalidCallbackError("Invalid signature R value.");
  }

  const rLength = der[offset++];
  let r = der.slice(offset, offset + rLength);
  offset += rLength;

  if (der[offset++] !== 0x02) {
    throw new InvalidCallbackError("Invalid signature S value.");
  }

  const sLength = der[offset++];
  let s = der.slice(offset, offset + sLength);

  while (r.length > 32 && r[0] === 0) {
    r = r.slice(1);
  }

  while (s.length > 32 && s[0] === 0) {
    s = s.slice(1);
  }

  if (r.length > 32 || s.length > 32) {
    throw new InvalidCallbackError("Invalid ECDSA signature length.");
  }

  const raw = new Uint8Array(64);
  raw.set(r, 32 - r.length);
  raw.set(s, 64 - s.length);

  return raw;
}

// --------------------------------------------------
// ADMOB SIGNATURE VERIFICATION
// --------------------------------------------------

async function verifyAdmobSignature(url) {
  const rawQuery = url.search.startsWith("?")
    ? url.search.substring(1)
    : url.search;

  const signatureIndex = rawQuery.indexOf("&signature=");

  if (signatureIndex === -1) {
    throw new InvalidCallbackError("Missing AdMob signature.");
  }

  const signedData = rawQuery.substring(0, signatureIndex);
  const signatureAndKey = rawQuery.substring(signatureIndex + 1);

  const signatureMatch =
    signatureAndKey.match(/^signature=([^&]+)&key_id=([^&]+)$/);

  if (!signatureMatch) {
    throw new InvalidCallbackError("Invalid AdMob signature parameters.");
  }

  const signatureText = signatureMatch[1];
  const keyId = signatureMatch[2];

  if (!signatureText || !keyId) {
    throw new InvalidCallbackError("Signature or key ID is missing.");
  }

  let publicKeys = await getGooglePublicKeys();

  let publicKeyBase64 = publicKeys.get(keyId);

  // Refresh keys once if Google has rotated its key.
  if (!publicKeyBase64) {
    publicKeys = await getGooglePublicKeys(true);
    publicKeyBase64 = publicKeys.get(keyId);
  }

  if (!publicKeyBase64) {
    throw new InvalidCallbackError("AdMob verification key ID was not found.");
  }

  const publicKey = await crypto.subtle.importKey(
    "spki",
    base64ToBytes(publicKeyBase64),
    {
      name: "ECDSA",
      namedCurve: "P-256",
    },
    false,
    ["verify"]
  );

  const signatureDer = base64UrlToBytes(signatureText);
  const signatureRaw = derSignatureToRaw(signatureDer);

  const valid = await crypto.subtle.verify(
    {
      name: "ECDSA",
      hash: "SHA-256",
    },
    publicKey,
    signatureRaw,
    new TextEncoder().encode(signedData)
  );

  if (!valid) {
    throw new InvalidCallbackError("AdMob signature verification failed.");
  }

  return true;
}

// --------------------------------------------------
// FIREBASE SERVICE ACCOUNT ACCESS TOKEN
// --------------------------------------------------

async function getFirebaseAccessToken(env) {
  if (
    firebaseTokenCache &&
    Date.now() < firebaseTokenExpiry
  ) {
    return firebaseTokenCache;
  }

  const projectId = env.FIREBASE_PROJECT_ID;
  const clientEmail = env.FIREBASE_CLIENT_EMAIL;
  const privateKey = env.FIREBASE_PRIVATE_KEY;

  if (!projectId || !clientEmail || !privateKey) {
    throw new Error("Firebase Worker secrets are missing.");
  }

  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT",
  };

  const payload = {
    iss: clientEmail,
    scope: FIREBASE_SCOPE,
    aud: OAUTH_TOKEN_URL,
    iat: now,
    exp: now + 3600,
  };

  const unsignedToken =
    encodeBase64Url(JSON.stringify(header)) +
    "." +
    encodeBase64Url(JSON.stringify(payload));

  const pem = privateKey.replace(/\\n/g, "\n");

  const keyBody = pem
    .replace("-----BEGIN PRIVATE KEY-----", "")
    .replace("-----END PRIVATE KEY-----", "")
    .replace(/\s/g, "");

  const signingKey = await crypto.subtle.importKey(
    "pkcs8",
    base64ToBytes(keyBody),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256",
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    signingKey,
    new TextEncoder().encode(unsignedToken)
  );

  const assertion =
    unsignedToken + "." + bytesToBase64Url(new Uint8Array(signature));

  const response = await fetch(OAUTH_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }),
  });

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error("Firebase authentication failed.");
  }

  firebaseTokenCache = data.access_token;
  firebaseTokenExpiry =
    Date.now() + Math.max(60, data.expires_in - 120) * 1000;

  return firebaseTokenCache;
}

// --------------------------------------------------
// FIRESTORE REST HELPERS
// --------------------------------------------------

async function firestoreRequest(path, token, options = {}) {
  const response = await fetch(
    `${FIRESTORE_BASE}/${path}`,
    {
      ...options,
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
    }
  );

  const text = await response.text();

  let data = {};

  try {
    data = text ? JSON.parse(text) : {};
  } catch (_) {
    data = {};
  }

  if (!response.ok) {
    const error = new Error(
      data.error?.message || "Firestore request failed."
    );

    error.status = response.status;
    error.code = data.error?.status || "";

    throw error;
  }

  return data;
}

async function getFirestoreDocument(
  projectId,
  documentPath,
  token,
  transaction
) {
  let path =
    `projects/${projectId}/databases/(default)/documents/` +
    firestoreDocumentPath(documentPath);

  if (transaction) {
    path += `?transaction=${encodeURIComponent(transaction)}`;
  }

  try {
    const data = await firestoreRequest(path, token);

    return {
      exists: true,
      data,
    };
  } catch (error) {
    if (error.status === 404) {
      return {
        exists: false,
        data: null,
      };
    }

    throw error;
  }
}

// --------------------------------------------------
// PROCESS VERIFIED REWARD
// --------------------------------------------------

async function processVerifiedReward(params, env) {
  const userId = params.get("user_id") || "";
  const batchId = params.get("custom_data") || "";
  const transactionId = params.get("transaction_id") || "";

  const adUnit = params.get("ad_unit") || "";
  const rewardAmount = Number(params.get("reward_amount") || 0);

  if (!/^[A-Za-z0-9_-]{1,128}$/.test(userId)) {
    throw new InvalidCallbackError("Invalid AdMob user ID.");
  }

  if (!/^[A-Za-z0-9_-]{1,150}$/.test(batchId)) {
    throw new InvalidCallbackError("Invalid batch ID.");
  }

  if (!/^[a-fA-F0-9]{16,128}$/.test(transactionId)) {
    throw new InvalidCallbackError("Invalid AdMob transaction ID.");
  }

  if (adUnit !== ADMOB_REWARDED_AD_UNIT_ID) {
    throw new InvalidCallbackError("Unexpected rewarded ad unit ID.");
  }

  if (
    !Number.isSafeInteger(rewardAmount) ||
    rewardAmount <= 0
  ) {
    throw new InvalidCallbackError("Invalid reward amount.");
  }

  const projectId = env.FIREBASE_PROJECT_ID;

  if (!projectId) {
    throw new Error("Firebase project ID is missing.");
  }

  const token = await getFirebaseAccessToken(env);

  const userPath = `users/${userId}`;
  const batchPath = `batches/${batchId}`;
  const progressPath = `users/${userId}/adProgress/${batchId}`;
  const accessPath = `users/${userId}/batchAccess/${batchId}`;
  const rewardPath = `adRewardTransactions/${transactionId}`;

  // Confirm that the user and batch actually exist.
  const userDocument = await getFirestoreDocument(
    projectId,
    userPath,
    token
  );

  if (!userDocument.exists) {
    throw new InvalidCallbackError("TOPRANK user does not exist.");
  }

  const batchDocument = await getFirestoreDocument(
    projectId,
    batchPath,
    token
  );

  if (!batchDocument.exists) {
    throw new InvalidCallbackError("TOPRANK batch does not exist.");
  }

  // Retry Firestore transaction conflicts.
  for (let attempt = 0; attempt < 5; attempt++) {
    const begin = await firestoreRequest(
      `projects/${projectId}/databases/(default)/documents:beginTransaction`,
      token,
      {
        method: "POST",
        body: JSON.stringify({
          options: {
            readWrite: {},
          },
        }),
      }
    );

    const transaction = begin.transaction;

    if (!transaction) {
      throw new Error("Could not start Firestore transaction.");
    }

    try {
      // All reads happen before writes.
      const previousReward = await getFirestoreDocument(
        projectId,
        rewardPath,
        token,
        transaction
      );

      if (previousReward.exists) {
        await firestoreRequest(
          `projects/${projectId}/databases/(default)/documents:rollback`,
          token,
          {
            method: "POST",
            body: JSON.stringify({ transaction }),
          }
        );

        return {
          success: true,
          duplicate: true,
          message: "This reward transaction was already processed.",
        };
      }

      const progressDocument = await getFirestoreDocument(
        projectId,
        progressPath,
        token,
        transaction
      );

      const accessDocument = await getFirestoreDocument(
        projectId,
        accessPath,
        token,
        transaction
      );

      const currentCount = progressDocument.exists
        ? readInteger(progressDocument.data, "count")
        : 0;

      const nextCount = currentCount + 1;

      const writes = [];

      // Create a unique transaction record.
      writes.push({
        update: {
          name:
            `projects/${projectId}/databases/(default)/documents/` +
            rewardPath,
          fields: {
            userId: firestoreValue(userId),
            batchId: firestoreValue(batchId),
            transactionId: firestoreValue(transactionId),
            rewardAmount: firestoreValue(rewardAmount),
            adUnit: firestoreValue(adUnit),
            createdAt: {
              timestampValue: new Date().toISOString(),
            },
          },
        },
        currentDocument: {
          exists: false,
        },
      });

      // Update progress.
      const progressWrite = {
        update: {
          name:
            `projects/${projectId}/databases/(default)/documents/` +
            progressPath,
          fields: {
            count: firestoreValue(nextCount),
          },
        },
      };

      if (progressDocument.exists) {
        progressWrite.updateMask = {
          fieldPaths: ["count"],
        };

        progressWrite.currentDocument = {
          exists: true,
        };
      } else {
        progressWrite.currentDocument = {
          exists: false,
        };
      }

      writes.push(progressWrite);

      // Grant or refresh access once the required count is reached.
      if (nextCount >= REQUIRED_ADS) {
        const expiresAt = new Date(
          Date.now() + ACCESS_HOURS * 60 * 60 * 1000
        );

        const accessWrite = {
          update: {
            name:
              `projects/${projectId}/databases/(default)/documents/` +
              accessPath,
            fields: {
              source: firestoreValue("rewarded_ads"),
              expiresAt: {
                timestampValue: expiresAt.toISOString(),
              },
            },
          },
        };

        if (accessDocument.exists) {
          accessWrite.updateMask = {
            fieldPaths: ["source", "expiresAt"],
          };

          accessWrite.currentDocument = {
            exists: true,
          };
        } else {
          accessWrite.currentDocument = {
            exists: false,
          };
        }

        writes.push(accessWrite);
      }

      await firestoreRequest(
        `projects/${projectId}/databases/(default)/documents:commit`,
        token,
        {
          method: "POST",
          body: JSON.stringify({
            transaction,
            writes,
          }),
        }
      );

      return {
        success: true,
        duplicate: false,
        count: nextCount,
        requiredAds: REQUIRED_ADS,
        accessGranted: nextCount >= REQUIRED_ADS,
        accessHours: nextCount >= REQUIRED_ADS
          ? ACCESS_HOURS
          : 0,
      };

    } catch (error) {
      // A failed transaction is rolled back if still active.
      try {
        await firestoreRequest(
          `projects/${projectId}/databases/(default)/documents:rollback`,
          token,
          {
            method: "POST",
            body: JSON.stringify({ transaction }),
          }
        );
      } catch (_) {
        // The transaction may already have ended.
      }

      if (
        error.code === "ABORTED" ||
        error.code === "ALREADY_EXISTS"
      ) {
        if (attempt < 4) {
          continue;
        }
      }

      throw error;
    }
  }

  throw new Error("Reward transaction could not be completed.");
}

// --------------------------------------------------
// ADMOB CALLBACK HANDLER
// --------------------------------------------------

export async function handleAdsRequest(request, env) {
  const url = new URL(request.url);

  if (url.pathname !== SSV_PATH) {
    return null;
  }

  if (request.method !== "GET") {
    return json({
      success: false,
      error: "GET method required.",
    }, 405);
  }

  try {
    // Always verify Google's signature first.
    await verifyAdmobSignature(url);

    const params = url.searchParams;

    const userId = params.get("user_id") || "";
    const customData = params.get("custom_data") || "";

    // AdMob dashboard URL verification:
    // Both optional test fields are blank.
    // No Firestore reward is granted here.
    if (!userId && !customData) {
      return json({
        success: true,
        testOnly: true,
        message:
          "AdMob callback signature verified. No reward granted.",
      }, 200);
    }

    // A real callback must contain both fields.
    if (!userId || !customData) {
      throw new InvalidCallbackError(
        "Missing user ID or custom batch ID."
      );
    }

    const result = await processVerifiedReward(params, env);

    return json(result, 200);

  } catch (error) {
    console.error(
      "TOPRANK ADMOB SSV ERROR:",
      error.message
    );

    if (error instanceof InvalidCallbackError) {
      return json({
        success: false,
        error: error.message,
      }, 400);
    }

    // Temporary Google/Firebase/Firestore failures should be retried,
    // rather than acknowledged as permanently invalid callbacks.
    return json({
      success: false,
      error: "Temporary verification service error. Please retry.",
    }, 503);
  }
}
