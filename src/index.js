
import { handleAdsRequest } from "./ads.js";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Content-Type": "application/json"
};

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: cors
  });
}

// FIXED: Supports ArrayBuffer and Uint8Array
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

function pemToBytes(pem) {
  const clean = pem.replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(clean);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function getGoogleAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);

  const header = base64url(JSON.stringify({
    alg: "RS256",
    typ: "JWT"
  }));

  const claim = base64url(JSON.stringify({
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));

  const unsigned = `${header}.${claim}`;

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pemToBytes(env.FIREBASE_PRIVATE_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(unsigned)
  );

  const jwt = `${unsigned}.${base64url(signature)}`;

  const result = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: jwt
      })
    }
  );

  const data = await result.json();

  if (!result.ok || !data.access_token) {
    throw new Error(
      `Google token error (${result.status}): ${JSON.stringify(data)}`
    );
  }

  return data.access_token;
}

async function verifyAdmin(idToken, env) {
  const result = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${env.FIREBASE_WEB_API_KEY}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken })
    }
  );

  const data = await result.json();

  if (!result.ok || !data.users?.[0]?.localId) {
    throw new Error(
      `Login verification failed (${result.status}): ${JSON.stringify(data)}`
    );
  }

  return data.users[0].localId;
}

async function firestoreGet(path, token, projectId) {
  const url =
    `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${path}`;

  const result = await fetch(url, {
    headers: { Authorization: `Bearer ${token}` }
  });

  if (result.status === 404) return null;

  if (!result.ok) {
    throw new Error(
      `Firestore error (${result.status}): ${(await result.text()).slice(0, 800)}`
    );
  }

  return result.json();
}

async function getStudentTokens(token, projectId) {
  const tokens = new Set();
  let pageToken = "";

  do {
    let url =
      `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/users?pageSize=1000`;

    if (pageToken) {
      url += `&pageToken=${encodeURIComponent(pageToken)}`;
    }

    const result = await fetch(url, {
      headers: { Authorization: `Bearer ${token}` }
    });

    if (!result.ok) {
      throw new Error(
        `Student records error (${result.status}): ${(await result.text()).slice(0, 800)}`
      );
    }

    const data = await result.json();

    for (const user of data.documents || []) {
      const fields = user.fields || {};

      if (fields.role?.stringValue !== "student") continue;

      const saved = fields.fcmTokens?.arrayValue?.values || [];

      for (const item of saved) {
        if (item.stringValue) {
          tokens.add(item.stringValue);
        }
      }
    }

    pageToken = data.nextPageToken || "";
  } while (pageToken);

  return [...tokens];
}

async function sendPush(token, announcement, id, accessToken, projectId) {
  const fields = announcement.fields || {};

  const title = fields.title?.stringValue || "TOPRANK";
  const message =
    fields.message?.stringValue || "New study content is available.";

  const result = await fetch(
    `https://fcm.googleapis.com/v1/projects/${projectId}/messages:send`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        message: {
          token,
          notification: {
            title,
            body: message
          },
          data: {
            type: "announcement",
            announcementId: id,
            announcementType:
              fields.type?.stringValue || "announcement",
            batchId: fields.batchId?.stringValue || ""
          },
          android: {
            priority: "HIGH",
            notification: {
              channel_id: "toprank_hourly"
            }
          }
        }
      })
    }
  );

  if (!result.ok) {
    return {
      success: false,
      error: `FCM ${result.status}: ${(await result.text()).slice(0, 500)}`
    };
  }

  return { success: true };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    const adsResponse = await handleAdsRequest(request, env);
    if (adsResponse) return adsResponse;

    if (request.method !== "POST") {
      return response({ error: "POST required" }, 405);
    }

    let stage = "starting";

    try {
      if (
        !env.FIREBASE_PROJECT_ID ||
        !env.FIREBASE_CLIENT_EMAIL ||
        !env.FIREBASE_PRIVATE_KEY ||
        !env.FIREBASE_WEB_API_KEY
      ) {
        throw new Error("Required Worker secrets are missing.");
      }

      stage = "reading request";

      const authorization =
        request.headers.get("Authorization") || "";

      const idToken = authorization.startsWith("Bearer ")
        ? authorization.slice(7)
        : "";

      if (!idToken) {
        return response({ error: "Login token required" }, 401);
      }

      const body = await request.json();
      const id = body.announcementId;

      if (
        typeof id !== "string" ||
        !/^[a-zA-Z0-9_-]{1,150}$/.test(id)
      ) {
        return response({ error: "Invalid announcement ID" }, 400);
      }

      stage = "verifying admin login";
      const uid = await verifyAdmin(idToken, env);

      stage = "generating Google access token";
      const accessToken = await getGoogleAccessToken(env);

      stage = "checking admin role";

      const user = await firestoreGet(
        `users/${encodeURIComponent(uid)}`,
        accessToken,
        env.FIREBASE_PROJECT_ID
      );

      if (user?.fields?.role?.stringValue !== "admin") {
        return response({ error: "Admin access required" }, 403);
      }

      stage = "reading announcement";

      const announcement = await firestoreGet(
        `announcements/${encodeURIComponent(id)}`,
        accessToken,
        env.FIREBASE_PROJECT_ID
      );

      if (!announcement) {
        return response({ error: "Announcement not found" }, 404);
      }

      const fields = announcement.fields || {};

      if (
        fields.createdBy?.stringValue !== uid ||
        fields.targetRole?.stringValue !== "student" ||
        !fields.title?.stringValue
      ) {
        return response(
          { error: "Announcement verification failed" },
          403
        );
      }

      stage = "reading student tokens";

      const tokens = await getStudentTokens(
        accessToken,
        env.FIREBASE_PROJECT_ID
      );

      stage = "sending notifications";

      let sent = 0;
      let failed = 0;
      const failureSamples = [];

      for (let i = 0; i < tokens.length; i += 20) {
        const batch = tokens.slice(i, i + 20);

        const results = await Promise.all(
          batch.map(async token => {
            try {
              return await sendPush(
                token,
                announcement,
                id,
                accessToken,
                env.FIREBASE_PROJECT_ID
              );
            } catch (error) {
              return {
                success: false,
                error: error.message
              };
            }
          })
        );

        for (const item of results) {
          if (item.success) {
            sent++;
          } else {
            failed++;

            if (failureSamples.length < 5) {
              failureSamples.push(item.error);
            }
          }
        }
      }

      return response({
        success: true,
        totalTokens: tokens.length,
        sent,
        failed,
        failureSamples
      });

    } catch (error) {
      console.error("TOPRANK PUSH ERROR:", stage, error);

      return response({
        success: false,
        stage,
        error: error.message || String(error)
      }, 500);
    }
  }
};
