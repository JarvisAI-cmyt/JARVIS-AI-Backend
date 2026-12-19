import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} from "@simplewebauthn/server";

const RP_NAME = "JARVIS AI";

const RP_ID =
  "jarvis-ai-brain.nagabrahmaia8885.workers.dev";

const EXPECTED_ORIGIN =
  "android:apk-key-hash:P-V5Z8Ffge456iubiN2Wp1BsG1uQMmBuy-oEu9sV7jw";

const SESSION_DAYS = 30;

const CORS_HEADERS = {
  "Content-Type": "application/json",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization",
  "Access-Control-Allow-Methods":
    "GET, POST, OPTIONS"
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: CORS_HEADERS
  });

function randomToken() {
  const bytes = crypto.getRandomValues(
    new Uint8Array(32)
  );

  return bytesToBase64URL(bytes);
}

function bytesToBase64URL(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

function base64URLToBytes(value) {
  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const binary = atob(
    base64 + "=".repeat((4 - base64.length % 4) % 4)
  );

  return Uint8Array.from(
    binary,
    char => char.charCodeAt(0)
  );
}

async function hash(value) {
  const data = new TextEncoder().encode(value);

  const digest = await crypto.subtle.digest(
    "SHA-256",
    data
  );

  return Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function getClientChallenge(response) {
  const encoded = response?.response?.clientDataJSON;

  if (!encoded) {
    throw new Error("Client data missing");
  }

  const decoded = new TextDecoder().decode(
    base64URLToBytes(encoded)
  );

  return JSON.parse(decoded).challenge;
}

async function getSession(request, env) {
  const authorization =
    request.headers.get("Authorization") || "";

  if (!authorization.startsWith("Bearer ")) {
    return null;
  }

  const token = authorization.slice(7);

  if (!token) {
    return null;
  }

  const sessionHash = await hash(token);

  const result = await env.DB.prepare(`
    SELECT user_id
    FROM user_sessions
    WHERE session_hash = ?
    AND expires_at > ?
  `).bind(
    sessionHash,
    new Date().toISOString()
  ).first();

  return result || null;
}

async function createSession(userId, env) {
  const token = randomToken();

  const sessionHash = await hash(token);

  const expires = new Date(
    Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000
  ).toISOString();

  await env.DB.prepare(`
    INSERT INTO user_sessions
    (session_hash, user_id, expires_at)
    VALUES (?, ?, ?)
  `).bind(
    sessionHash,
    userId,
    expires
  ).run();

  return {
    token,
    expiresAt: expires
  };
}

async function saveChallenge(
  challenge,
  userId,
  purpose,
  env
) {
  const expires = new Date(
    Date.now() + 5 * 60 * 1000
  ).toISOString();

  await env.DB.prepare(`
    INSERT INTO webauthn_challenges
    (challenge, user_id, purpose, expires_at)
    VALUES (?, ?, ?, ?)
  `).bind(
    challenge,
    userId,
    purpose,
    expires
  ).run();
}

async function getChallenge(
  response,
  purpose,
  env
) {
  const challenge = getClientChallenge(response);

  const result = await env.DB.prepare(`
    SELECT challenge, user_id
    FROM webauthn_challenges
    WHERE challenge = ?
    AND purpose = ?
    AND expires_at > ?
  `).bind(
    challenge,
    purpose,
    new Date().toISOString()
  ).first();

  if (!result) {
    throw new Error("Challenge expired or invalid");
  }

  return result;
}

async function deleteChallenge(challenge, env) {
  await env.DB.prepare(`
    DELETE FROM webauthn_challenges
    WHERE challenge = ?
  `).bind(challenge).run();
}

async function findUser(username, env) {
  return await env.DB.prepare(`
    SELECT id, username
    FROM users
    WHERE username = ?
    LIMIT 1
  `).bind(username).first();
}

// =====================================
// PASSKEY REGISTRATION OPTIONS
// =====================================

async function registerOptions(body, env) {
  const username = String(body.username || "")
    .trim()
    .toLowerCase();

  if (!/^[a-z0-9_-]{3,32}$/.test(username)) {
    return json({
      error: "Username must be 3-32 characters"
    }, 400);
  }

  // Existing username cannot register another Passkey
  const existingUser = await findUser(username, env);

  if (existingUser) {
    return json({
      error: "Username already exists. Please login."
    }, 409);
  }

  const id = crypto.randomUUID();

  await env.DB.prepare(`
    INSERT INTO users (id, username)
    VALUES (?, ?)
  `).bind(id, username).run();

  const user = {
    id,
    username
  };

  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,

    userID: new TextEncoder().encode(user.id),

    userName: username,
    userDisplayName: username,

    attestationType: "none",

    authenticatorSelection: {
      residentKey: "preferred",
      userVerification: "required"
    },

    supportedAlgorithmIDs: [-7, -257],

    excludeCredentials: []
  });

  await saveChallenge(
    options.challenge,
    user.id,
    "registration",
    env
  );

  return json(options);
}

// =====================================
// PASSKEY REGISTRATION VERIFY
// =====================================

async function registerVerify(body, env) {
  const response = body.response;

  if (!response) {
    return json({
      error: "Passkey response missing"
    }, 400);
  }

  const challenge = await getChallenge(
    response,
    "registration",
    env
  );

  const verification = await verifyRegistrationResponse({
    response,
    expectedChallenge: challenge.challenge,
    expectedOrigin: EXPECTED_ORIGIN,
    expectedRPID: RP_ID,
    requireUserVerification: true
  });

  if (!verification.verified) {
    return json({
      error: "Passkey registration failed"
    }, 400);
  }

  const info = verification.registrationInfo;
  const credential = info.credential;

  const alreadyRegistered = await env.DB.prepare(`
    SELECT credential_id
    FROM passkey_credentials
    WHERE credential_id = ?
  `).bind(credential.id).first();

  if (alreadyRegistered) {
    return json({
      error: "This Passkey is already registered"
    }, 409);
  }

  await env.DB.prepare(`
    INSERT INTO passkey_credentials
    (
      credential_id,
      user_id,
      public_key,
      counter,
      transports,
      device_type,
      backed_up
    )
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).bind(
    credential.id,
    challenge.user_id,
    bytesToBase64URL(credential.publicKey),
    credential.counter,
    JSON.stringify(credential.transports || []),
    info.credentialDeviceType,
    info.credentialBackedUp ? 1 : 0
  ).run();

  await deleteChallenge(challenge.challenge, env);

  const session = await createSession(
    challenge.user_id,
    env
  );

  return json({
    success: true,
    message: "JARVIS Passkey registered",
    token: session.token,
    expiresAt: session.expiresAt
  });
}

// =====================================
// PASSKEY LOGIN OPTIONS
// =====================================

async function loginOptions(body, env) {
  const username = String(body.username || "")
    .trim()
    .toLowerCase();

  const user = await findUser(username, env);

  if (!user) {
    return json({
      error: "User not found"
    }, 404);
  }

  const credentials = await env.DB.prepare(`
    SELECT credential_id, transports
    FROM passkey_credentials
    WHERE user_id = ?
  `).bind(user.id).all();

  if (!credentials.results.length) {
    return json({
      error: "No registered Passkey"
    }, 404);
  }

  const options = await generateAuthenticationOptions({
    rpID: RP_ID,

    userVerification: "required",

    allowCredentials: credentials.results.map(item => ({
      id: item.credential_id,
      transports: item.transports
        ? JSON.parse(item.transports)
        : []
    }))
  });

  await saveChallenge(
    options.challenge,
    user.id,
    "authentication",
    env
  );

  return json(options);
}

// =====================================
// PASSKEY LOGIN VERIFY
// =====================================

async function loginVerify(body, env) {
  const response = body.response;

  if (!response) {
    return json({
      error: "Authentication response missing"
    }, 400);
  }

  const challenge = await getChallenge(
    response,
    "authentication",
    env
  );

  const credential = await env.DB.prepare(`
    SELECT *
    FROM passkey_credentials
    WHERE credential_id = ?
    AND user_id = ?
  `).bind(
    response.id,
    challenge.user_id
  ).first();

  if (!credential) {
    return json({
      error: "Passkey not found"
    }, 404);
  }

  const verification = await verifyAuthenticationResponse({
    response,

    expectedChallenge: challenge.challenge,

    expectedOrigin: EXPECTED_ORIGIN,

    expectedRPID: RP_ID,

    credential: {
      id: credential.credential_id,

      publicKey: base64URLToBytes(
        credential.public_key
      ),

      counter: credential.counter,

      transports: credential.transports
        ? JSON.parse(credential.transports)
        : []
    },

    requireUserVerification: true
  });

  if (!verification.verified) {
    return json({
      error: "Passkey login failed"
    }, 401);
  }

  await env.DB.prepare(`
    UPDATE passkey_credentials
    SET counter = ?,
        last_used_at = ?
    WHERE credential_id = ?
  `).bind(
    verification.authenticationInfo.newCounter,
    new Date().toISOString(),
    credential.credential_id
  ).run();

  await deleteChallenge(challenge.challenge, env);

  const session = await createSession(
    challenge.user_id,
    env
  );

  return json({
    success: true,
    message: "JARVIS login successful",
    token: session.token,
    expiresAt: session.expiresAt
  });
}

// =====================================
// CHAT API
// =====================================

async function chat(request, env, body) {
  const session = await getSession(request, env);

  if (!session) {
    return json({
      error: "Login required"
    }, 401);
  }

  const message = String(body.message || "").trim();

  if (!message) {
    return json({
      error: "Message is required"
    }, 400);
  }

  if (message.length > 10000) {
    return json({
      error: "Message is too long"
    }, 400);
  }

  if (!env.GROQ_API_KEY) {
    return json({
      error: "GROQ_API_KEY secret missing"
    }, 500);
  }

  let conversationId = body.conversationId || null;

  if (conversationId) {
    const owned = await env.DB.prepare(`
      SELECT id
      FROM conversations
      WHERE id = ?
      AND user_id = ?
    `).bind(
      conversationId,
      session.user_id
    ).first();

    if (!owned) {
      return json({
        error: "Conversation not found"
      }, 404);
    }
  } else {
    conversationId = crypto.randomUUID();

    await env.DB.prepare(`
      INSERT INTO conversations
      (id, user_id, title)
      VALUES (?, ?, ?)
    `).bind(
      conversationId,
      session.user_id,
      message.slice(0, 70)
    ).run();
  }

  await env.DB.prepare(`
    INSERT INTO messages
    (id, conversation_id, user_id, role, content)
    VALUES (?, ?, ?, 'user', ?)
  `).bind(
    crypto.randomUUID(),
    conversationId,
    session.user_id,
    message
  ).run();

  const now = new Date();

  const currentDate = now.toLocaleString("en-IN", {
    timeZone: "Asia/Kolkata",
    dateStyle: "full",
    timeStyle: "long"
  });

  const currentISO = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).format(now);

  const lowerMessage = message.toLowerCase();

  const searchWords = [
    "latest",
    "today",
    "current",
    "recent",
    "news",
    "weather",
    "price",
    "2026",
    "ఈరోజు",
    "తాజా",
    "ప్రస్తుతం",
    "వార్తలు",
    "ధర",
    "నేటి",
    "లేటెస్ట్",
    "ఇటీవల",
    "ఇంటర్నెట్ లో వెతుకు",
    "ఇంటర్నెట్లో వెతుకు"
  ];

  const needsSearch = searchWords.some(
    word => lowerMessage.includes(word)
  );

  let searchContext = "";
  let searchError = null;
  let searchHttpStatus = null;

  if (needsSearch) {
    if (!env.TAVILY_API_KEY) {
      searchError = "TAVILY_API_KEY missing";
    } else {
      try {
        const searchResponse = await fetch(
          "https://api.tavily.com/search",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              api_key: env.TAVILY_API_KEY,
              query: message,
              search_depth: "advanced",
              max_results: 5
            })
          }
        );

        searchHttpStatus = searchResponse.status;

        if (searchResponse.ok) {
          const result = await searchResponse.json();

          searchContext = (result.results || [])
            .map(item => `
Title: ${item.title}
URL: ${item.url}
Information: ${item.content}
`)
            .join("\n");
        } else {
          searchError = "Internet search failed";
        }
      } catch {
        searchError = "Internet connection failed";
      }
    }
  }

  const systemPrompt = `
You are JARVIS, an intelligent AI assistant.

Current date: ${currentDate}
Current ISO date: ${currentISO}
Timezone: Asia/Kolkata.

Reply in the same language as the user.

Use natural spoken Telugu when the user speaks Telugu.

Be friendly, intelligent and conversational.

Give accurate and useful answers.

Never invent current information.

Use internet search results when provided.

If internet search fails, clearly say that current information
could not be verified.

You are JARVIS AI.
`;

  const userContent = `
User question:
${message}

${searchContext
  ? `INTERNET SEARCH RESULTS:\n${searchContext}`
  : needsSearch
    ? "Internet search was requested but no results were available."
    : ""}
`;

  const groqResponse = await fetch(
    "https://api.groq.com/openai/v1/chat/completions",
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${env.GROQ_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: "openai/gpt-oss-120b",
        messages: [
          {
            role: "system",
            content: systemPrompt
          },
          {
            role: "user",
            content: userContent
          }
        ],
        temperature: 0.4,
        max_completion_tokens: 600
      })
    }
  );

  const data = await groqResponse.json();

  if (!groqResponse.ok) {
    return json({
      error: data.error?.message || "Groq API failed"
    }, groqResponse.status);
  }

  const answer =
    data.choices?.[0]?.message?.content?.trim() ||
    "క్షమించండి, సమాధానం అందలేదు.";

  await env.DB.prepare(`
    INSERT INTO messages
    (id, conversation_id, user_id, role, content)
    VALUES (?, ?, ?, 'assistant', ?)
  `).bind(
    crypto.randomUUID(),
    conversationId,
    session.user_id,
    answer
  ).run();

  await env.DB.prepare(`
    UPDATE conversations
    SET updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
    AND user_id = ?
  `).bind(
    conversationId,
    session.user_id
  ).run();

  return json({
    reply: answer,
    conversationId,
    currentDate: currentISO,
    searched: !!searchContext,
    searchAttempted: needsSearch,
    searchError,
    searchHttpStatus
  });
}

// =====================================
// MAIN WORKER ROUTER
// =====================================

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: CORS_HEADERS
      });
    }

    try {
      // ANDROID APP LINKS
      if (
        request.method === "GET" &&
        path === "/.well-known/assetlinks.json"
      ) {
        return json([{
          relation: [
            "delegate_permission/common.get_login_creds"
          ],
          target: {
            namespace: "android_app",
            package_name: "com.jarvis.aiassistant",
            sha256_cert_fingerprints: [
              "3F:E5:79:67:C1:5F:81:EE:39:EA:2B:9B:88:DD:96:A7:50:6C:1B:5B:90:32:60:6E:CB:EA:04:BB:DB:15:EE:3C"
            ]
          }
        }]);
      }

      // HEALTH CHECK
      if (
        request.method === "GET" &&
        path === "/health"
      ) {
        return json({
          status: "online",
          assistant: "JARVIS AI"
        });
      }

      // SESSION CHECK
      if (
        request.method === "GET" &&
        path === "/auth/session"
      ) {
        const session = await getSession(request, env);

        return json({
          authenticated: !!session,
          userId: session?.user_id || null
        });
      }

      if (request.method === "POST") {
        // Read request body only once
        const body = await request.json();

        if (path === "/auth/register/options") {
          return await registerOptions(body, env);
        }

        if (path === "/auth/register/verify") {
          return await registerVerify(body, env);
        }

        if (path === "/auth/login/options") {
          return await loginOptions(body, env);
        }

        if (path === "/auth/login/verify") {
          return await loginVerify(body, env);
        }

        // LOGOUT
        if (path === "/auth/logout") {
          const session = await getSession(request, env);

          if (session) {
            const token = (
              request.headers.get("Authorization") || ""
            ).slice(7);

            await env.DB.prepare(`
              DELETE FROM user_sessions
              WHERE session_hash = ?
            `).bind(await hash(token)).run();
          }

          return json({
            success: true,
            message: "Logged out"
          });
        }

        // CHAT
        if (path === "/chat" || path === "/") {
          return await chat(request, env, body);
        }

        // CONVERSATION LIST
        if (path === "/history/conversations") {
          const session = await getSession(request, env);

          if (!session) {
            return json({
              error: "Login required"
            }, 401);
          }

          const result = await env.DB.prepare(`
            SELECT id, title, created_at, updated_at
            FROM conversations
            WHERE user_id = ?
            ORDER BY updated_at DESC
            LIMIT 100
          `).bind(session.user_id).all();

          return json({
            conversations: result.results
          });
        }

        // CREATE CONVERSATION
        if (path === "/history/conversation/create") {
          const session = await getSession(request, env);

          if (!session) {
            return json({
              error: "Login required"
            }, 401);
          }

          const id = crypto.randomUUID();

          await env.DB.prepare(`
            INSERT INTO conversations
            (id, user_id, title)
            VALUES (?, ?, ?)
          `).bind(
            id,
            session.user_id,
            String(body.title || "New Chat").slice(0, 70)
          ).run();

          return json({
            success: true,
            conversationId: id
          });
        }

        // CONVERSATION MESSAGES
        if (path === "/history/messages") {
          const session = await getSession(request, env);

          if (!session) {
            return json({
              error: "Login required"
            }, 401);
          }

          const conversationId = body.conversationId;

          if (!conversationId) {
            return json({
              error: "Conversation ID required"
            }, 400);
          }

          const owned = await env.DB.prepare(`
            SELECT id
            FROM conversations
            WHERE id = ?
            AND user_id = ?
          `).bind(
            conversationId,
            session.user_id
          ).first();

          if (!owned) {
            return json({
              error: "Conversation not found"
            }, 404);
          }

          const result = await env.DB.prepare(`
            SELECT id, role, content, created_at
            FROM messages
            WHERE conversation_id = ?
            AND user_id = ?
            ORDER BY created_at ASC
          `).bind(
            conversationId,
            session.user_id
          ).all();

          return json({
            messages: result.results
          });
        }
      }

      return json({
        error: "Route not found"
      }, 404);

    } catch (error) {
      return json({
        error: error.message || "Server error"
      }, 500);
    }
  }
};
