import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";

const GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta";
const DEFAULT_FALLBACK_MODEL = "gemini-3.5-flash-lite";
const MAX_AUDIO_BYTES = 12 * 1024 * 1024; // 後端直抓音訊上限 12 MB
const MODEL_CACHE_MS = 15 * 60 * 1000;
const FETCH_TIMEOUT_MS = 18000;
const GEMINI_TIMEOUT_MS = 45000;

let cachedModels = null;
let cachedModelsAt = 0;

function getEnv(name) {
  const val = globalThis.Netlify?.env?.get?.(name) ?? process.env[name] ?? "";
  return String(val).trim();
}

function getCorsHeaders(req) {
  const allowedRaw = getEnv("ALLOWED_ORIGIN");
  const reqOrigin = req.headers.get("origin") || "";
  let origin = "*";
  if (allowedRaw) {
    const allowedList = allowedRaw
      .split(",")
      .map((s) => s.trim().replace(/\/$/, ""))
      .filter(Boolean);
    const normalizedReq = reqOrigin.replace(/\/$/, "");
    if (allowedList.includes(normalizedReq)) {
      origin = reqOrigin;
    } else if (allowedList.length > 0) {
      origin = allowedList[0];
    }
  }

  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Access-Password",
    "Content-Type": "application/json; charset=utf-8",
    Vary: "Origin",
  };
}

function jsonResponse(req, status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: getCorsHeaders(req),
  });
}

function safeEqual(a, b) {
  const hA = crypto.createHash("sha256").update(String(a || "")).digest();
  const hB = crypto.createHash("sha256").update(String(b || "")).digest();
  return crypto.timingSafeEqual(hA, hB);
}

function isAuthorized(req) {
  const password = getEnv("ACCESS_PASSWORD");
  if (!password) return true;
  const provided = req.headers.get("x-access-password") || "";
  return safeEqual(provided, password);
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

// ---------- SSRF 防護 ----------
function isPrivateIp(rawIp) {
  const ip = String(rawIp || "").replace(/^\[|\]$/g, "").toLowerCase();
  if (ip.startsWith("::ffff:")) {
    return isPrivateIp(ip.slice(7));
  }
  const family = net.isIP(ip);
  if (family === 4) {
    const [a, b] = ip.split(".").map(Number);
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    );
  }
  if (family === 6) {
    return (
      ip === "::" ||
      ip === "::1" ||
      ip.startsWith("fc") ||
      ip.startsWith("fd") ||
      ip.startsWith("fe80:")
    );
  }
  return false;
}

async function assertSafeUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw Object.assign(new Error("無效嘅連結格式。"), { code: "INVALID_URL", status: 400 });
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw Object.assign(new Error("只支援 http / https 連結。"), { code: "INVALID_URL", status: 400 });
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    (net.isIP(host) && isPrivateIp(host))
  ) {
    throw Object.assign(new Error("安全限制：唔容許存取內網或本機網址。"), {
      code: "BLOCKED_URL",
      status: 403,
    });
  }

  if (!net.isIP(host)) {
    try {
      const records = await dns.lookup(host, { all: true });
      if (records.some((r) => isPrivateIp(r.address))) {
        throw Object.assign(new Error("安全限制：目標網址解析到內網 IP。"), {
          code: "BLOCKED_URL",
          status: 403,
        });
      }
    } catch (err) {
      if (err.code === "BLOCKED_URL") throw err;
    }
  }
  return parsed.toString();
}

async function safeFetch(url, options = {}, maxRedirects = 4) {
  let current = await assertSafeUrl(url);
  for (let i = 0; i <= maxRedirects; i++) {
    const res = await fetchWithTimeout(current, {
      ...options,
      redirect: "manual",
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; LyricPulseAuto/1.0)",
        ...(options.headers || {}),
      },
    });
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      if (!location) throw new Error("轉址失敗（缺少 Location）。");
      current = await assertSafeUrl(new URL(location, current).toString());
      continue;
    }
    return { res, finalUrl: current };
  }
  throw new Error("連結轉址次數過多。");
}

// ---------- 動態模型核對（避免寫死失效模型） ----------
async function getAvailableModels(apiKey) {
  const now = Date.now();
  if (cachedModels && now - cachedModelsAt < MODEL_CACHE_MS) return cachedModels;

  const res = await fetchWithTimeout(
    `${GEMINI_BASE}/models?pageSize=200`,
    { headers: { "x-goog-api-key": apiKey } },
    10000
  );
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`無法查詢 Gemini 模型清單 (HTTP ${res.status}): ${errText.slice(0, 180)}`);
  }

  const data = await res.json();
  const models = (data.models || [])
    .filter(
      (m) =>
        Array.isArray(m.supportedGenerationMethods) &&
        m.supportedGenerationMethods.includes("generateContent")
    )
    .map((m) => String(m.name || "").replace(/^models\//, ""))
    .filter(
      (name) =>
        name &&
        !/embedding|imagen|veo|tts|robotics|computer-use|aqa|image|dialog/i.test(name)
    );

  cachedModels = models;
  cachedModelsAt = now;
  return models;
}

function pickBestFlashModel(available) {
  if (available.includes(DEFAULT_FALLBACK_MODEL)) return DEFAULT_FALLBACK_MODEL;
  const flashLite = available.filter((n) => /flash-lite/i.test(n)).sort().reverse();
  if (flashLite.length) return flashLite[0];
  const flash = available.filter((n) => /flash/i.test(n)).sort().reverse();
  if (flash.length) return flash[0];
  return available[0] || DEFAULT_FALLBACK_MODEL;
}

async function resolveModel(apiKey, requestedModel) {
  const envModel = getEnv("GEMINI_MODEL");
  const cleanReq = requestedModel && requestedModel !== "auto" ? String(requestedModel).trim() : "";
  // 優先跟 Netlify 環境變數 GEMINI_MODEL，避免舊前端蓋過
  const candidate = envModel || cleanReq;

  try {
    const available = await getAvailableModels(apiKey);
    if (envModel && available.includes(envModel)) {
      return {
        model: envModel,
        source: "env",
        configuredModel: envModel,
        configuredModelValid: true,
        available,
      };
    }
    if (!envModel && cleanReq && available.includes(cleanReq)) {
      return {
        model: cleanReq,
        source: "request",
        configuredModel: null,
        configuredModelValid: null,
        available,
      };
    }
    const fallback = pickBestFlashModel(available);
    return {
      model: fallback,
      source: "auto-fallback",
      configuredModel: candidate || null,
      configuredModelValid: candidate ? available.includes(candidate) : null,
      available,
    };
  } catch (err) {
    return {
      model: candidate || DEFAULT_FALLBACK_MODEL,
      source: "fallback-no-list",
      configuredModel: envModel || null,
      configuredModelValid: null,
      available: [],
      listError: err.message,
    };
  }
}

async function callGeminiOnce(apiKey, model, requestBody) {
  const res = await fetchWithTimeout(
    `${GEMINI_BASE}/models/${encodeURIComponent(model)}:generateContent`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": apiKey,
      },
      body: JSON.stringify(requestBody),
    },
    GEMINI_TIMEOUT_MS
  );
  const data = await res.json().catch(() => ({}));
  return { res, data };
}

async function callGeminiWithAutoFallback(apiKey, initialModel, requestBody) {
  let { res, data } = await callGeminiOnce(apiKey, initialModel, requestBody);
  if (res.ok) return { data, modelUsed: initialModel, fallbackFrom: null };

  const errMsg = data?.error?.message || `Gemini API 錯誤 (HTTP ${res.status})`;

  // 若遇 404 且 Google 訊息明確提示新模型名，自動切換重試一次
  if (res.status === 404) {
    const match = errMsg.match(/use\s+models\/([a-zA-Z0-9._-]+)/i);
    const suggested = match?.[1];
    if (suggested && suggested !== initialModel) {
      cachedModels = null;
      const retry = await callGeminiOnce(apiKey, suggested, requestBody);
      if (retry.res.ok) {
        return { data: retry.data, modelUsed: suggested, fallbackFrom: initialModel };
      }
      res = retry.res;
      data = retry.data;
    }
  }

  const finalMsg = data?.error?.message || errMsg;
  throw Object.assign(new Error(finalMsg), {
    code: "GEMINI_ERROR",
    status: res.status || 502,
  });
}

// ---------- 連結辨識與音訊擷取 ----------
function extractYouTubeId(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.replace(/^www\./, "").replace(/^m\./, "").toLowerCase();
    if (host === "youtu.be") {
      const id = u.pathname.split("/").filter(Boolean)[0];
      return id && id.length >= 11 ? id.slice(0, 11) : null;
    }
    if (host.includes("youtube.com")) {
      if (u.searchParams.get("v")) return u.searchParams.get("v").slice(0, 11);
      const parts = u.pathname.split("/").filter(Boolean);
      const idx = parts.findIndex((p) => ["shorts", "embed", "live", "v"].includes(p));
      if (idx !== -1 && parts[idx + 1]) return parts[idx + 1].slice(0, 11);
    }
  } catch {}
  return null;
}

function detectLinkType(rawUrl) {
  const u = new URL(rawUrl);
  const host = u.hostname.toLowerCase();
  const path = u.pathname.toLowerCase();

  if (/\.(mp3|m4a|wav|ogg|flac|aac|webm)$/i.test(path)) return "direct_audio";
  if (/(^|\.)(spotify\.com|open\.spotify\.com|music\.apple\.com)$/.test(host)) return "drm";
  if (/(^|\.)(youtube\.com|youtu\.be|music\.youtube\.com)$/.test(host)) return "youtube";
  if (/(^|\.)(suno\.com|suno\.ai|udio\.com)$/.test(host)) return "ai_music_page";
  return "generic_page";
}

function decodeHtmlEntities(str) {
  return String(str || "")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .trim();
}

function unescapeUrl(str) {
  return decodeHtmlEntities(str)
    .replace(/\\u0026/g, "&")
    .replace(/\\\//g, "/")
    .trim();
}

function extractPageTitle(html) {
  const og =
    html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:title["']/i) ||
    html.match(/<title[^>]*>([^<]+)<\/title>/i);
  return og?.[1] ? decodeHtmlEntities(og[1]).slice(0, 120) : "";
}

function extractAudioUrlFromHtml(html, baseUrl) {
  const patterns = [
    /<meta[^>]+property=["']og:audio(?::secure_url)?["'][^>]+content=["']([^"']+)["']/i,
    /<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:audio(?::secure_url)?["']/i,
    /<meta[^>]+name=["']twitter:player:stream["'][^>]+content=["']([^"']+)["']/i,
    /"audio_url"\s*:\s*"(https?:[^"]+)"/i,
    /"media_url"\s*:\s*"(https?:[^"]+\.(?:mp3|m4a|wav|ogg)[^"]*)"/i,
    /"song_path"\s*:\s*"(https?:[^"]+\.(?:mp3|m4a|wav|ogg)[^"]*)"/i,
    /<audio[^>]+src=["']([^"']+)["']/i,
    /<source[^>]+src=["']([^"']+\.(?:mp3|m4a|wav|ogg|flac|aac)[^"']*)["']/i,
    /(https?:\\?\/\\?\/[^"'<>\s]+\.(?:mp3|m4a|wav|ogg|flac|aac)(?:\?[^"'<>\s]*)?)/i,
  ];
  for (const re of patterns) {
    const m = html.match(re);
    if (m?.[1]) {
      const candidate = unescapeUrl(m[1]);
      try {
        return new URL(candidate, baseUrl).toString();
      } catch {}
    }
  }
  return null;
}

function inferMimeType(url, headerType) {
  const cleanHeader = (headerType || "").split(";")[0].trim().toLowerCase();
  if (cleanHeader.startsWith("audio/")) return cleanHeader;
  const lower = String(url || "").toLowerCase();
  if (lower.includes(".m4a")) return "audio/mp4";
  if (lower.includes(".wav")) return "audio/wav";
  if (lower.includes(".ogg")) return "audio/ogg";
  if (lower.includes(".flac")) return "audio/flac";
  if (lower.includes(".aac")) return "audio/aac";
  if (lower.includes(".webm")) return "audio/webm";
  return "audio/mpeg";
}

async function readBytesWithLimit(res, limit) {
  const contentLength = Number(res.headers.get("content-length") || 0);
  if (contentLength > limit) {
    throw Object.assign(
      new Error(`音訊檔案超過大小上限（${Math.round(limit / 1024 / 1024)} MB）。`),
      { code: "TOO_LARGE", status: 413 }
    );
  }
  const reader = res.body?.getReader();
  if (!reader) {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > limit) {
      throw Object.assign(new Error("音訊檔案超過大小上限。"), { code: "TOO_LARGE", status: 413 });
    }
    return buf;
  }
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      throw Object.assign(
        new Error(`音訊檔案超過大小上限（${Math.round(limit / 1024 / 1024)} MB）。`),
        { code: "TOO_LARGE", status: 413 }
      );
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

async function fetchDirectOrPageAudio(safeUrl, linkType) {
  let { res, finalUrl } = await safeFetch(safeUrl);
  if (!res.ok) {
    throw Object.assign(
      new Error(`無法讀取連結（HTTP ${res.status}），可能係私人連結或平台阻擋咗自動存取。`),
      { code: "SOURCE_BLOCKED", status: 422 }
    );
  }

  let pageTitle = "";
  let playableAudioUrl = null;
  const contentType = (res.headers.get("content-type") || "").toLowerCase();
  const looksLikeAudio =
    contentType.startsWith("audio/") ||
    (contentType.includes("octet-stream") && linkType === "direct_audio");

  if (!looksLikeAudio) {
    const html = await res.text();
    pageTitle = extractPageTitle(html);
    const extracted = extractAudioUrlFromHtml(html, finalUrl);
    if (!extracted) {
      throw Object.assign(
        new Error(
          "喺呢條網頁入面搵唔到公開嘅音訊檔網址（可能網站改版、需要登入或有防爬限制）。請改用「上傳音檔」、「即時錄音」或「手動貼上歌詞」。"
        ),
        { code: "AUDIO_NOT_FOUND", status: 422 }
      );
    }
    playableAudioUrl = extracted;
    const second = await safeFetch(extracted);
    if (!second.res.ok) {
      throw Object.assign(
        new Error(`搵到音訊網址但下載失敗（HTTP ${second.res.status}）。`),
        { code: "SOURCE_BLOCKED", status: 422 }
      );
    }
    res = second.res;
    finalUrl = second.finalUrl;
  } else {
    playableAudioUrl = finalUrl;
  }

  const bytes = await readBytesWithLimit(res, MAX_AUDIO_BYTES);
  if (bytes.length < 1024) {
    throw Object.assign(new Error("抓取到嘅音訊內容過細或空白，請確認連結是否有效。"), {
      code: "INVALID_AUDIO",
      status: 422,
    });
  }

  return {
    bytes,
    mimeType: inferMimeType(finalUrl, res.headers.get("content-type")),
    audioUrl: playableAudioUrl,
    pageTitle,
  };
}

function buildListenPrompt(targetLangName, styleDesc, wantRoman) {
  return [
    "Listen carefully to this song audio (it may be an AI-generated song with backing music/drums).",
    "Transcribe the sung vocals line by line accurately in the original sung language, ignoring instrumental-only sections.",
    `Then translate each line into ${targetLangName || "Thai (ภาษาไทย)"}.`,
    `Style requirement: ${styleDesc || "Natural, emotional song lyrics that flow smoothly."}`,
    wantRoman
      ? "Provide helpful romanization of the TRANSLATED text when the target language uses non-Latin script (for Thai use clear RTGS/readable pronunciation; Japanese Romaji; Korean Revised Romanization; Chinese Jyutping/Pinyin)."
      : "Set romanization to empty string.",
    'Include timestamp ("mm:ss") for each line when clear, otherwise empty string.',
    "Return strict JSON matching this exact schema:",
    '{"detectedLanguage":"語言名稱（繁體中文）","lines":[{"time":"mm:ss","original":"原詞","translation":"翻譯","romanization":"拼音或空字串"}]}',
  ].join("\n");
}

function parseJsonLoose(text) {
  const cleaned = String(text || "")
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/, "")
    .trim();
  try {
    return JSON.parse(cleaned);
  } catch {
    const s = cleaned.indexOf("{");
    const e = cleaned.lastIndexOf("}");
    if (s !== -1 && e > s) return JSON.parse(cleaned.slice(s, e + 1));
    throw new Error("AI 回傳格式無法解析");
  }
}

function extractGeminiText(data) {
  return data?.candidates?.[0]?.content?.parts?.map((p) => p.text || "").join("") || "";
}

// ---------- 主入口 ----------
export default async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: getCorsHeaders(req) });
  }

  const apiKey = getEnv("GEMINI_API_KEY");
  const url = new URL(req.url);
  const actionParam = url.searchParams.get("action") || "";

  // 1. 健康檢查（唔會洩露 Key 或密碼）
  if (req.method === "GET" && actionParam === "health") {
    const requiresPassword = Boolean(getEnv("ACCESS_PASSWORD"));
    const hasAudioExtractor = Boolean(getEnv("AUDIO_EXTRACTOR_URL"));
    if (!apiKey) {
      return jsonResponse(req, 200, {
        configured: false,
        requiresPassword,
        hasAudioExtractor,
        message: "Netlify 後端尚未設定 GEMINI_API_KEY 環境變數。",
      });
    }
    const modelInfo = await resolveModel(apiKey);
    return jsonResponse(req, 200, {
      configured: true,
      requiresPassword,
      hasAudioExtractor,
      activeModel: modelInfo.model,
      configuredModel: modelInfo.configuredModel,
      configuredModelValid: modelInfo.configuredModelValid,
      modelSource: modelInfo.source,
      availableModels: modelInfo.available.slice(0, 25),
      ...(modelInfo.listError ? { warning: modelInfo.listError } : {}),
    });
  }

  if (req.method !== "POST") {
    return jsonResponse(req, 405, { error: "只支援 GET (?action=health) 同 POST。" });
  }

  if (!apiKey) {
    return jsonResponse(req, 503, {
      ok: false,
      code: "MISSING_API_KEY",
      error: "Netlify 後端尚未設定 GEMINI_API_KEY，請先喺環境變數加入後重新部署。",
    });
  }

  if (!isAuthorized(req)) {
    return jsonResponse(req, 401, {
      ok: false,
      code: "UNAUTHORIZED",
      error: "存取密碼唔正確或未輸入密碼。",
    });
  }

  let body;
  try {
    body = await req.json();
  } catch {
    return jsonResponse(req, 400, { ok: false, error: "無效嘅 JSON 請求內容。" });
  }

  try {
    const { model } = await resolveModel(apiKey, body.model);
    const action = body.action || "proxy";

    // 2. 連線測試
    if (action === "ping") {
      const result = await callGeminiWithAutoFallback(apiKey, model, {
        contents: [{ role: "user", parts: [{ text: "Reply strictly with: OK" }] }],
      });
      return jsonResponse(req, 200, {
        ok: true,
        model: result.modelUsed,
        fallbackFrom: result.fallbackFrom,
      });
    }

    // 3. 貼連結自動抓音訊／直連聽歌 + 翻譯
    if (action === "transcribe_url") {
      const rawUrl = String(body.url || "").trim();
      if (!rawUrl) return jsonResponse(req, 400, { ok: false, error: "缺少歌曲連結 url。" });

      const safeUrl = await assertSafeUrl(rawUrl);
      const linkType = detectLinkType(safeUrl);

      if (linkType === "drm") {
        throw Object.assign(
          new Error(
            "Spotify／Apple Music 串流受版權加密（DRM）保護，伺服器無法直接抽取整首音訊。請改貼直連音檔／Suno／Udio 公開連結，或改用「上傳音檔／手動貼上歌詞」。"
          ),
          { code: "DRM_PROTECTED", status: 422 }
        );
      }

      const prompt = buildListenPrompt(body.targetLangName, body.styleDesc, body.wantRoman !== false);
      let parts;
      let method = "direct_audio";
      let pageTitle = "";
      let audioUrl = null;

      if (linkType === "youtube") {
        const videoId = extractYouTubeId(safeUrl);
        if (!videoId) {
          throw Object.assign(new Error("未能識別 YouTube 影片 ID，請檢查連結。"), {
            code: "INVALID_URL",
            status: 400,
          });
        }
        const canonicalYt = `https://www.youtube.com/watch?v=${videoId}`;
        const extractorUrl = getEnv("AUDIO_EXTRACTOR_URL");

        if (extractorUrl) {
          const extractorKey = getEnv("AUDIO_EXTRACTOR_KEY");
          const headers = extractorKey ? { Authorization: `Bearer ${extractorKey}` } : {};
          const { res } = await safeFetch(
            `${extractorUrl}${extractorUrl.includes("?") ? "&" : "?"}url=${encodeURIComponent(canonicalYt)}`,
            { headers }
          );
          if (!res.ok) {
            throw Object.assign(
              new Error(`外部音訊擷取服務失敗 (HTTP ${res.status})。`),
              { code: "SOURCE_BLOCKED", status: 422 }
            );
          }
          const bytes = await readBytesWithLimit(res, MAX_AUDIO_BYTES);
          method = "youtube_extractor";
          parts = [
            {
              inlineData: {
                mimeType: inferMimeType(canonicalYt, res.headers.get("content-type")),
                data: bytes.toString("base64"),
              },
            },
            { text: prompt },
          ];
        } else {
          method = "youtube_file_uri";
          parts = [{ fileData: { fileUri: canonicalYt } }, { text: prompt }];
        }
      } else {
        const fetched = await fetchDirectOrPageAudio(safeUrl, linkType);
        pageTitle = fetched.pageTitle;
        audioUrl = fetched.audioUrl;
        method = linkType === "direct_audio" ? "direct_audio" : "page_audio";
        parts = [
          {
            inlineData: {
              mimeType: fetched.mimeType,
              data: fetched.bytes.toString("base64"),
            },
          },
          { text: prompt },
        ];
      }

      let geminiResult;
      try {
        geminiResult = await callGeminiWithAutoFallback(apiKey, model, {
          contents: [{ role: "user", parts }],
          systemInstruction: {
            parts: [{ text: "You are an expert audio transcriber and multilingual song lyricist." }],
          },
          generationConfig: {
            responseMimeType: "application/json",
            temperature: 0.2,
          },
        });
      } catch (err) {
        if (linkType === "youtube" && method === "youtube_file_uri") {
          throw Object.assign(
            new Error(
              `嘗試直接交由 Gemini 讀取呢條 YouTube 連結失敗：${err.message}。呢個情況可能係影片設為私人／受限制，或者當前模型唔支援直讀 YouTube URL；你可以改用「上傳音檔／即時錄音／手動貼上歌詞」，或日後接駁外部 yt-dlp 服務（AUDIO_EXTRACTOR_URL）。`
            ),
            { code: "YOUTUBE_UNSUPPORTED", status: 422 }
          );
        }
        throw err;
      }

      const rawText = extractGeminiText(geminiResult.data);
      if (!rawText) {
        throw Object.assign(new Error("AI 無回傳歌詞內容（可能受過濾限制或音訊太短／太長）。"), {
          code: "EMPTY_RESPONSE",
          status: 502,
        });
      }

      const parsed = parseJsonLoose(rawText);
      const lines = Array.isArray(parsed.lines) ? parsed.lines : [];
      if (!lines.length) {
        throw Object.assign(new Error("AI 喺段音訊入面辨識唔到清晰嘅人聲歌詞。"), {
          code: "NO_LYRICS_DETECTED",
          status: 422,
        });
      }

      return jsonResponse(req, 200, {
        ok: true,
        method,
        model: geminiResult.modelUsed,
        fallbackFrom: geminiResult.fallbackFrom,
        pageTitle,
        audioUrl,
        detectedLanguage: parsed.detectedLanguage || "",
        lines,
      });
    }

    // 4. 上載／錄音音檔聽歌轉歌詞 + 翻譯
    if (action === "transcribe_audio") {
      if (!body.audioBase64) {
        return jsonResponse(req, 400, { ok: false, error: "缺少音訊資料 audioBase64。" });
      }
      const cleanB64 = String(body.audioBase64).replace(/^data:[^;]+;base64,/, "");
      const mimeType = String(body.mimeType || "audio/mpeg");
      const prompt = buildListenPrompt(body.targetLangName, body.styleDesc, body.wantRoman !== false);

      const geminiResult = await callGeminiWithAutoFallback(apiKey, model, {
        contents: [
          {
            role: "user",
            parts: [{ inlineData: { mimeType, data: cleanB64 } }, { text: prompt }],
          },
        ],
        systemInstruction: {
          parts: [{ text: "You are an expert audio transcriber and multilingual song lyricist." }],
        },
        generationConfig: { responseMimeType: "application/json", temperature: 0.2 },
      });

      const rawText = extractGeminiText(geminiResult.data);
      const parsed = parseJsonLoose(rawText);
      return jsonResponse(req, 200, {
        ok: true,
        model: geminiResult.modelUsed,
        fallbackFrom: geminiResult.fallbackFrom,
        detectedLanguage: parsed.detectedLanguage || "",
        lines: Array.isArray(parsed.lines) ? parsed.lines : [],
      });
    }

    // 5. 相容 index.html 原本嘅 { model, payload } 及平鋪 { contents } 代理格式
    const geminiBody = body.payload && typeof body.payload === "object" ? body.payload : body;
    if (!Array.isArray(geminiBody.contents)) {
      return jsonResponse(req, 400, { ok: false, error: "缺少有效嘅 action 或 contents。" });
    }
    const cleanPayload = {
      contents: geminiBody.contents,
      ...(geminiBody.generationConfig ? { generationConfig: geminiBody.generationConfig } : {}),
      ...(geminiBody.systemInstruction ? { systemInstruction: geminiBody.systemInstruction } : {}),
    };
    const geminiResult = await callGeminiWithAutoFallback(apiKey, model, cleanPayload);
    return jsonResponse(req, 200, {
      ...geminiResult.data,
      _modelUsed: geminiResult.modelUsed,
      _fallbackFrom: geminiResult.fallbackFrom,
    });
  } catch (err) {
    return jsonResponse(req, err.status || 422, {
      ok: false,
      code: err.code || "FAILED",
      error: err.message || "處理失敗，請稍後再試。",
    });
  }
};
