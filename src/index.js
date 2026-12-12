/**
 * 🔍 照妖镜 AI · 合同报价避坑 & 文案违禁词去敏神器 (tool-worker)
 * 特性：
 * 1. 支持手机拍照/截图压缩上传识别（Gemini 多模态 + Workers AI Qwen3.8/Gemma4 视觉兜底）
 * 2. 零数据库密码学 VIP 卡密签发与校验系统（HMAC-SHA256 防伪签名）
 * 3. 基于 Cloudflare Cache API 的每日免费额度限制与防并发连点保护
 */

const GEMINI_VISION_MODELS = [
  "gemini-3.5-flash-lite",
  "gemini-3.8-flash",
  "gemini-2.5-flash-lite",
];

const WORKERS_VISION_MODELS = [
  "@cf/qwen/qwen3.8-27b",
  "@cf/google/gemma-4-26b-a4b-it",
];

const WORKERS_TEXT_MODELS = [
  "@cf/zai-org/glm-4.7-flash",
  "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
];

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function parseSafeImage(raw) {
  if (!raw || typeof raw !== "object") return null;
  const mimeType = String(raw.mimeType || "").toLowerCase();
  const data = String(raw.data || "").trim();
  if (!["image/jpeg", "image/png", "image/webp"].includes(mimeType)) return null;
  if (!data || data.length > 650000 || !/^[A-Za-z0-9+/=]+$/.test(data)) return null;
  return { mimeType, data };
}

// =========================================================================
// 1. 零数据库密码学 VIP 卡密签发与核验 (HMAC-SHA256)
// =========================================================================

async function hmacSignHex(secret, payload) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(payload));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 8)
    .toUpperCase();
}

function getSigningSecret(env) {
  return String(env.ADMIN_SECRET || "").trim();
}

async function createVipCode(env, days = 30) {
  const secret = getSigningSecret(env);
  if (!secret) throw new Error("请先在 Cloudflare 后台环境变量配置 ADMIN_SECRET");
  const expMs = Date.now() + Math.max(1, Number(days) || 30) * 86400 * 1000;
  const expB36 = Math.floor(expMs / 60000).toString(36).toUpperCase();
  const nonce = Math.random().toString(36).slice(2, 5).toUpperCase().padEnd(3, "X");
  const sig = await hmacSignHex(secret, `${expB36}|${nonce}`);
  return {
    code: `VIP-${expB36}-${nonce}-${sig}`,
    expiresAt: new Date(expMs).toISOString().slice(0, 10),
    days,
  };
}

async function verifyVipCode(env, rawCode) {
  const secret = getSigningSecret(env);
  if (!secret) return { valid: false, reason: "服务端未配置卡密密钥" };
  const code = String(rawCode || "").trim().toUpperCase();
  const parts = code.split("-");
  if (parts.length !== 4 || parts[0] !== "VIP") {
    return { valid: false, reason: "卡密格式不正确（应为 VIP-XXXX-XXX-XXXXXXXX）" };
  }
  const [, expB36, nonce, sig] = parts;
  const expected = await hmacSignHex(secret, `${expB36}|${nonce}`);
  if (sig !== expected) {
    return { valid: false, reason: "卡密无效或校验不通过" };
  }
  const expMin = parseInt(expB36, 36);
  if (!Number.isFinite(expMin)) {
    return { valid: false, reason: "卡密解析异常" };
  }
  const expMs = expMin * 60000;
  if (Date.now() > expMs) {
    return { valid: false, reason: `该卡密已于 ${new Date(expMs).toISOString().slice(0, 10)} 过期` };
  }
  return {
    valid: true,
    expiresAt: new Date(expMs).toISOString().slice(0, 10),
  };
}

// =========================================================================
// 2. 基于边缘缓存的每日免费次数控制 & 防连点限流
// =========================================================================

function getTodayDateStr() {
  return new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
}

async function getDailyUsedCount(request) {
  try {
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const key = new Request(`https://quota.tool.local/${getTodayDateStr()}/${encodeURIComponent(ip)}`);
    const cached = await caches.default.match(key);
    return cached ? Number(await cached.text()) || 0 : 0;
  } catch {
    return 0;
  }
}

async function incrementDailyUsedCount(request) {
  try {
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const key = new Request(`https://quota.tool.local/${getTodayDateStr()}/${encodeURIComponent(ip)}`);
    const cur = await getDailyUsedCount(request);
    await caches.default.put(
      key,
      new Response(String(cur + 1), { headers: { "Cache-Control": "max-age=86400" } })
    );
    return cur + 1;
  } catch {
    return 1;
  }
}

async function checkCooldown(request, seconds = 4) {
  try {
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const bucket = Math.floor(Date.now() / (seconds * 1000));
    const key = new Request(`https://cool.tool.local/${encodeURIComponent(ip)}/${bucket}`);
    const cached = await caches.default.match(key);
    if (cached) return false;
    await caches.default.put(key, new Response("1", { headers: { "Cache-Control": `max-age=${seconds + 2}` } }));
    return true;
  } catch {
    return true;
  }
}

// =========================================================================
// 3. 提示词与多模态 AI 分析引擎
// =========================================================================

function buildPromptForMode(mode) {
  if (mode === "copywriting") {
    return {
      system: `你是一位精通小红书、抖音、微信公众号审核机制的资深内容合规官与爆款文案专家。请仔细检查用户发来的文案或截图文字，按以下结构输出清晰易读的诊断报告（控制在 500 字以内）：

### 🚨 1. 违禁词 / 限流风险词排查
- 逐一标出文案中的“绝对化用语（如最、第一、绝对）”、“医疗功效诱导”、“导流敏感词”或容易触发平台判罚的词汇，并说明风险原因。如果没问题，直接夸奖一句合规。

### 💡 2. 转化率与吸引力诊断
- 用 1~2 句话指出当前文案哪里太枯燥、缺乏痛点或像硬广。

### ✨ 3. 一键合规爆款改写版
- 直接帮用户改写一版**完全剔除违禁词、但更有情绪价值和网感**的新文案，可以直接复制去发布。`,
      userFallback: "请帮我检查这张截图里的文案有没有违禁词/限流风险，并帮我改写一版合规爆款文案。",
    };
  }

  return {
    system: `你是一位拥有 15 年实战经验的毒舌反诈律师与消费避坑顾问。用户正在签合同、看报价单、或者审查某项协议（文字或照片截图）。请站在保护普通人利益的立场上，狠辣、直白地扒出所有隐藏陷阱（控制在 600 字以内，不要使用 <think> 标签）：

### 🚨 1. 危险系数与核心结论
- 先给出综合评级：【🟢 比较安全】、【🟡 存在模糊坑点】或【🔴 高危霸王条款，建议立刻修改/别签！】，并用一句话概括最大风险。

### 🔍 2. 逐条扒出的坑点与文字游戏
- 挑出最容易让人吃亏的地方（例如：模糊计价、单方免责、自动续费、高额违约金、押金不退条件、漏项增项等），用大白话解释它怎么坑钱的。

### 🛡️ 3. 现场谈判/要求修改的话术
- 直接帮用户写好 2~3 句发给对方（房东/商家/销售）的**高情商修改要求或补充条款**，用户直接复制就能去要对方改合同！`,
    userFallback: "请帮我仔细审查这张截图里的合同/报价/协议条款，找出所有隐藏的坑和霸王条款！",
  };
}

async function runVisionOrTextAI(env, mode, userText, imageData) {
  const { system, userFallback } = buildPromptForMode(mode);
  const finalUserText = (userText || "").trim() || userFallback;
  const hasImage = Boolean(imageData && imageData.data);
  const errors = [];

  // 1. 若有图片：优先走 Gemini 多模态，再走 Workers AI 视觉模型
  if (hasImage) {
    if (env.GEMINI_API_KEY) {
      for (const model of GEMINI_VISION_MODELS) {
        try {
          const res = await fetch(
            `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
            {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "x-goog-api-key": env.GEMINI_API_KEY.trim(),
              },
              body: JSON.stringify({
                systemInstruction: { parts: [{ text: system }] },
                contents: [
                  {
                    role: "user",
                    parts: [
                      { text: finalUserText },
                      { inlineData: { mimeType: imageData.mimeType, data: imageData.data } },
                    ],
                  },
                ],
              }),
              signal: AbortSignal.timeout(22000),
            }
          );
          if (res.ok) {
            const data = await res.json();
            const txt = data?.candidates?.[0]?.content?.parts
              ?.filter((p) => typeof p.text === "string" && !p.thought)
              .map((p) => p.text)
              .join("")
              .trim();
            if (txt) return { reply: txt, engine: `Gemini (${model})` };
          } else {
            errors.push(`${model}: HTTP ${res.status}`);
          }
        } catch (e) {
          errors.push(`${model}: ${e.message}`);
        }
      }
    }

    if (env.AI) {
      const dataUri = `data:${imageData.mimeType};base64,${imageData.data}`;
      for (const model of WORKERS_VISION_MODELS) {
        try {
          const res = await env.AI.run(model, {
            messages: [
              { role: "system", content: system },
              {
                role: "user",
                content: [
                  { type: "text", text: finalUserText },
                  { type: "image_url", image_url: { url: dataUri } },
                ],
              },
            ],
            max_tokens: 1024,
          });
          const txt = (res?.response || res?.choices?.[0]?.message?.content || "")
            .replace(/<think>[\s\S]*?<\/think>/gi, "")
            .trim();
          if (txt) return { reply: txt, engine: `Workers AI 视觉 (${model.split("/").pop()})` };
        } catch (e) {
          errors.push(`${model}: ${e.message}`);
        }
      }
    }

    throw new Error("当前图片识图服务繁忙或未配置识图密钥（" + (errors.join("; ") || "无可用视觉引擎") + "）");
  }

  // 2. 纯文本模式：DeepSeek -> Groq -> Gemini -> Workers AI
  const primary = String(env.AI_PRIMARY || "deepseek").toLowerCase();
  const order = [primary, "deepseek", "groq", "gemini", "workers_ai"].filter((v, i, a) => a.indexOf(v) === i);
  const messages = [
    { role: "system", content: system },
    { role: "user", content: finalUserText },
  ];

  for (const engine of order) {
    try {
      if (engine === "deepseek" && env.DEEPSEEK_API_KEY) {
        const res = await fetch("https://api.deepseek.com/chat/completions", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${env.DEEPSEEK_API_KEY.trim()}`,
          },
          body: JSON.stringify({ model: "deepseek-chat", messages, temperature: 0.5 }),
          signal: AbortSignal.timeout(18000),
        });
        if (res.ok) {
          const d = await res.json();
          const txt = d?.choices?.[0]?.message?.content?.trim();
          if (txt) return { reply: txt, engine: "DeepSeek" };
        }
      }

      if (engine === "groq" && env.GROQ_API_KEY) {
        const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${env.GROQ_API_KEY.trim()}`,
          },
          body: JSON.stringify({ model: "openai/gpt-oss-20b", messages }),
          signal: AbortSignal.timeout(15000),
        });
        if (res.ok) {
          const d = await res.json();
          const txt = d?.choices?.[0]?.message?.content?.replace(/<think>[\s\S]*?<\/think>/gi, "").trim();
          if (txt) return { reply: txt, engine: "Groq" };
        }
      }

      if (engine === "gemini" && env.GEMINI_API_KEY) {
        for (const model of GEMINI_VISION_MODELS) {
          const res = await fetch(
            `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
            {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "x-goog-api-key": env.GEMINI_API_KEY.trim(),
              },
              body: JSON.stringify({
                systemInstruction: { parts: [{ text: system }] },
                contents: [{ role: "user", parts: [{ text: finalUserText }] }],
              }),
              signal: AbortSignal.timeout(15000),
            }
          );
          if (res.ok) {
            const d = await res.json();
            const txt = d?.candidates?.[0]?.content?.parts
              ?.filter((p) => typeof p.text === "string" && !p.thought)
              .map((p) => p.text)
              .join("")
              .trim();
            if (txt) return { reply: txt, engine: `Gemini (${model})` };
          }
        }
      }

      if (engine === "workers_ai" && env.AI) {
        for (const model of WORKERS_TEXT_MODELS) {
          try {
            const res = await env.AI.run(model, { messages, max_tokens: 1024 });
            const txt = (res?.response || res?.choices?.[0]?.message?.content || "")
              .replace(/<think>[\s\S]*?<\/think>/gi, "")
              .trim();
            if (txt) return { reply: txt, engine: `Workers AI (${model.split("/").pop()})` };
          } catch (err) {
            errors.push(`${model}: ${err.message}`);
          }
        }
      }
    } catch (e) {
      errors.push(`${engine}: ${e.message}`);
    }
  }

  throw new Error("所有 AI 引擎暂时不可用：" + (errors.join("; ") || "请检查 API Key 配置"));
}

// =========================================================================
// 4. 前台极简爆款单页 UI & 后台发卡管理页
// =========================================================================

function buildAppHtml(env, freeUsed, dailyLimit) {
  const title = escapeHtml(env.SITE_TITLE || "照妖镜 AI · 避坑与文案神器");
  const payGuide = escapeHtml(env.PAY_GUIDE || "今日免费体验次数已用完，请联系管理员获取 VIP 解锁卡密。");
  const remaining = Math.max(0, dailyLimit - freeUsed);

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
  <title>${title}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f4f6fb; color: #1f2937; min-height: 100vh; padding: 16px 12px 50px; }
    .app { max-width: 680px; margin: 0 auto; }
    .hero { text-align: center; padding: 16px 8px 20px; }
    .hero h1 { font-size: 24px; font-weight: 800; color: #111827; margin-bottom: 6px; }
    .hero p { font-size: 13px; color: #6b7280; }
    .status-pill { display: inline-flex; align-items: center; gap: 6px; margin-top: 10px; padding: 5px 12px; border-radius: 20px; font-size: 12px; font-weight: 600; background: #e0f2fe; color: #0369a1; cursor: pointer; }
    .status-pill.vip { background: #fef3c7; color: #b45309; }
    .mode-tabs { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; background: #e5e7eb; padding: 4px; border-radius: 12px; margin-bottom: 14px; }
    .mode-tab { text-align: center; padding: 10px 8px; border-radius: 9px; font-size: 14px; font-weight: 600; color: #4b5563; cursor: pointer; transition: all 0.2s; }
    .mode-tab.active { background: #fff; color: #2563eb; box-shadow: 0 2px 6px rgba(0,0,0,0.06); }
    .card { background: #fff; border-radius: 16px; padding: 16px; box-shadow: 0 4px 16px rgba(15, 23, 42, 0.05); margin-bottom: 14px; }
    .upload-box { border: 2px dashed #cbd5e1; border-radius: 12px; padding: 16px; text-align: center; cursor: pointer; background: #f8fafc; margin-bottom: 12px; transition: border-color 0.2s; }
    .upload-box:hover { border-color: #3b82f6; }
    .upload-box img { max-width: 100%; max-height: 220px; border-radius: 8px; margin-top: 8px; display: none; margin-left: auto; margin-right: auto; }
    textarea { width: 100%; min-height: 120px; padding: 12px; border: 1px solid #d1d5db; border-radius: 10px; font-size: 14px; font-family: inherit; resize: vertical; outline: none; }
    textarea:focus { border-color: #2563eb; }
    .sample-row { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 14px; align-items: center; }
    .sample-lbl { font-size: 12px; color: #6b7280; }
    .sample-btn { background: #f1f5f9; border: 1px solid #e2e8f0; color: #334155; padding: 4px 10px; border-radius: 14px; font-size: 12px; cursor: pointer; }
    .sample-btn:hover { background: #e2e8f0; }
    .submit-btn { width: 100%; padding: 13px; border: none; border-radius: 10px; background: linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%); color: #fff; font-size: 15px; font-weight: 600; cursor: pointer; box-shadow: 0 4px 12px rgba(37, 99, 235, 0.25); }
    .submit-btn:disabled { opacity: 0.6; cursor: not-allowed; }
    .result-card { display: none; }
    .result-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; padding-bottom: 8px; border-bottom: 1px solid #f1f5f9; }
    .result-body { font-size: 14px; line-height: 1.7; color: #1f2937; white-space: pre-wrap; word-break: break-word; }
    .result-body h3, .result-body h4 { color: #111827; margin: 12px 0 6px; font-size: 15px; }
    .copy-btn { background: #f1f5f9; border: none; color: #334155; padding: 5px 10px; border-radius: 6px; font-size: 12px; cursor: pointer; }
    .modal-mask { position: fixed; inset: 0; background: rgba(0,0,0,0.55); display: none; justify-content: center; align-items: center; padding: 16px; z-index: 99; }
    .modal-mask.open { display: flex; }
    .modal { background: #fff; width: 100%; max-width: 380px; border-radius: 16px; padding: 20px; box-shadow: 0 10px 30px rgba(0,0,0,0.2); }
    .modal h3 { font-size: 17px; margin-bottom: 8px; }
    .modal p { font-size: 13px; color: #6b7280; line-height: 1.5; margin-bottom: 12px; }
    .modal input { width: 100%; padding: 10px 12px; border: 1px solid #d1d5db; border-radius: 8px; font-size: 14px; margin-bottom: 12px; text-transform: uppercase; }
    .modal-actions { display: flex; gap: 8px; }
    .modal-actions button { flex: 1; padding: 10px; border-radius: 8px; border: none; font-size: 14px; font-weight: 600; cursor: pointer; }
  </style>
</head>
<body>
  <div class="app">
    <div class="hero">
      <h1>🔍 ${title}</h1>
      <p>上传截图或粘贴文字，3 秒帮你一眼看穿隐藏陷阱</p>
      <div id="statusPill" class="status-pill" onclick="openVipModal()">
        <span id="statusText">今日剩余免费次数：${remaining}/${dailyLimit} ｜ 🔑 激活VIP</span>
      </div>
    </div>

    <div class="mode-tabs">
      <div class="mode-tab active" id="tabContract" onclick="switchMode('contract')">📄 合同/报价避坑</div>
      <div class="mode-tab" id="tabCopy" onclick="switchMode('copywriting')">✍️ 文案去敏改写</div>
    </div>

    <div class="card">
      <input type="file" id="imgInput" accept="image/*" style="display:none;" onchange="onPickImage(event)" />
      <div class="upload-box" onclick="document.getElementById('imgInput').click()">
        <div id="uploadTip">📷 点击拍照 / 上传合同、报价单或文案截图（可选）</div>
        <img id="imgPreview" alt="预览" />
        <button type="button" id="clearImgBtn" class="copy-btn" style="display:none;margin:8px auto 0;" onclick="clearImage(event)">✕ 移除图片</button>
      </div>

      <textarea id="textInput" placeholder="粘贴合同条款、装修报价单，或直接上传截图即可..."></textarea>

      <div class="sample-row" id="sampleRow">
        <span class="sample-lbl">试一试样例：</span>
        <button class="sample-btn" onclick="fillSample('rent')">🏠 租房霸王条款</button>
        <button class="sample-btn" onclick="fillSample('reno')">🔨 装修报价猫腻</button>
        <button class="sample-btn" onclick="fillSample('ad')">📢 违禁引流文案</button>
      </div>

      <button id="scanBtn" class="submit-btn" onclick="startScan()">⚡ 立即开始 AI 照妖镜扫描</button>
    </div>

    <div class="card result-card" id="resultCard">
      <div class="result-head">
        <strong style="font-size:15px;">📋 AI 深度诊断报告</strong>
        <div style="display:flex;gap:6px;align-items:center;">
          <span id="engineTag" style="font-size:11px;color:#6b7280;"></span>
          <button class="copy-btn" onclick="copyResult()">📋 复制结果</button>
        </div>
      </div>
      <div class="result-body" id="resultBody"></div>
    </div>
  </div>

  <!-- VIP 激活弹窗 -->
  <div class="modal-mask" id="vipModal">
    <div class="modal">
      <h3>👑 激活 VIP 无限畅享卡密</h3>
      <p>${payGuide}</p>
      <input id="vipCodeInput" placeholder="请输入卡密 (如 VIP-XXXXXX-XXX-XXXXXXXX)" />
      <div class="modal-actions">
        <button style="background:#e5e7eb;color:#374151;" onclick="closeVipModal()">取消</button>
        <button style="background:#2563eb;color:#fff;" id="vipBtn" onclick="activateVip()">立即激活</button>
      </div>
    </div>
  </div>

  <script>
    var curMode = 'contract';
    var pendingImage = null;
    var vipCode = localStorage.getItem('tool_vip_code') || '';
    var vipExpires = localStorage.getItem('tool_vip_exp') || '';
    var lastRawResult = '';

    function refreshStatusPill() {
      var pill = document.getElementById('statusPill');
      var txt = document.getElementById('statusText');
      if (vipCode && vipExpires) {
        pill.className = 'status-pill vip';
        txt.textContent = '👑 VIP 畅享中 (有效期至 ' + vipExpires + ')';
      }
    }

    function switchMode(mode) {
      curMode = mode;
      document.getElementById('tabContract').className = mode === 'contract' ? 'mode-tab active' : 'mode-tab';
      document.getElementById('tabCopy').className = mode === 'copywriting' ? 'mode-tab active' : 'mode-tab';
      document.getElementById('textInput').placeholder = mode === 'contract'
        ? '粘贴合同条款、装修报价单，或直接上传截图即可...'
        : '粘贴准备发布的小红书/抖音/朋友圈文案，一键抓违禁词并改写...';
    }

    function fillSample(type) {
      if (type === 'rent') {
        switchMode('contract');
        document.getElementById('textInput').value =
          '租期一年，押一付三。若乙方提前退租，押金全额不退且需额外赔偿两个月房租作为违约金。房屋内所有家电自然损坏均由乙方负责维修承担费用。到期若乙方未提前30天书面通知退租，视为自动续约一年。';
      } else if (type === 'reno') {
        switchMode('contract');
        document.getElementById('textInput').value =
          '水电改造：按实际发生米数结算，预估5000元，最终结算按现场测量为准（未写单价）。乳胶漆：品牌环保漆（未写具体系列型号），涂刷一遍。垃圾清运及管理费：按工程总造价的8%收取。';
      } else {
        switchMode('copywriting');
        document.getElementById('textInput').value =
          '全网第一好用的美白祛斑神器！只要涂三天，绝对让你白成一道光，100%有效根治黄褐斑！想要变美的姐妹赶紧加我微信号 vx123456 领取内部最低价！';
      }
    }

    function onPickImage(ev) {
      var file = ev.target.files && ev.target.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function (e) {
        var img = new Image();
        img.onload = function () {
          var maxDim = 1024, w = img.width, h = img.height;
          if (w > maxDim || h > maxDim) {
            if (w > h) { h = Math.round(h * maxDim / w); w = maxDim; }
            else { w = Math.round(w * maxDim / h); h = maxDim; }
          }
          var canvas = document.createElement('canvas');
          canvas.width = w; canvas.height = h;
          canvas.getContext('2d').drawImage(img, 0, 0, w, h);
          var dataUrl = canvas.toDataURL('image/jpeg', 0.78);
          pendingImage = { mimeType: 'image/jpeg', data: dataUrl.split(',')[1] };
          var pv = document.getElementById('imgPreview');
          pv.src = dataUrl;
          pv.style.display = 'block';
          document.getElementById('clearImgBtn').style.display = 'inline-block';
          document.getElementById('uploadTip').textContent = '已选择图片（可点击更换）';
        };
        img.src = e.target.result;
      };
      reader.readAsDataURL(file);
      ev.target.value = '';
    }

    function clearImage(ev) {
      if (ev) ev.stopPropagation();
      pendingImage = null;
      document.getElementById('imgPreview').style.display = 'none';
      document.getElementById('clearImgBtn').style.display = 'none';
      document.getElementById('uploadTip').textContent = '📷 点击拍照 / 上传合同、报价单或文案截图（可选）';
    }

    function renderSafeMd(raw) {
      var esc = String(raw || '')
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
      esc = esc.replace(/^###\\s+(.*)$/gm, '<h4>$1</h4>');
      esc = esc.replace(/\\*\\*([^*]+)\\*\\*/g, '<strong>$1</strong>');
      return esc;
    }

    async function startScan() {
      var text = document.getElementById('textInput').value.trim();
      var btn = document.getElementById('scanBtn');
      if (!text && !pendingImage) {
        return alert('请先粘贴文字，或者上传一张截图！');
      }

      btn.disabled = true;
      btn.textContent = pendingImage ? '🔍 正在识图深度扫描中（约需 3~8 秒）...' : '⚡ 正在极速分析中...';

      try {
        var res = await fetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: curMode,
            text: text,
            imageData: pendingImage,
            vipCode: vipCode
          })
        });
        var data = await res.json();
        if (!res.ok) {
          if (data.needVip) {
            if (vipCode) {
              vipCode = '';
              vipExpires = '';
              localStorage.removeItem('tool_vip_code');
              localStorage.removeItem('tool_vip_exp');
            }
            openVipModal();
          } else {
            alert(data.error || '分析失败，请稍后重试');
          }
          return;
        }

        lastRawResult = data.reply || '';
        document.getElementById('resultCard').style.display = 'block';
        document.getElementById('engineTag').textContent = '引擎：' + (data.engine || '');
        document.getElementById('resultBody').innerHTML = renderSafeMd(lastRawResult);

        if (!vipCode && data.remaining !== undefined) {
          document.getElementById('statusText').textContent =
            '今日剩余免费次数：' + data.remaining + '/${dailyLimit} ｜ 🔑 激活VIP';
        }
        document.getElementById('resultCard').scrollIntoView({ behavior: 'smooth' });
      } catch (e) {
        alert('网络请求异常：' + e.message);
      } finally {
        btn.disabled = false;
        btn.textContent = '⚡ 立即开始 AI 照妖镜扫描';
      }
    }

    function copyResult() {
      if (!lastRawResult) return;
      if (navigator.clipboard) {
        navigator.clipboard.writeText(lastRawResult).then(function () {
          alert('已复制诊断报告！');
        });
      }
    }

    function openVipModal() {
      document.getElementById('vipCodeInput').value = vipCode || '';
      document.getElementById('vipModal').classList.add('open');
    }
    function closeVipModal() {
      document.getElementById('vipModal').classList.remove('open');
    }

    async function activateVip() {
      var code = document.getElementById('vipCodeInput').value.trim().toUpperCase();
      if (!code) return alert('请输入卡密');
      var btn = document.getElementById('vipBtn');
      btn.disabled = true;
      try {
        var res = await fetch('/api/verify-vip', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ code: code })
        });
        var data = await res.json();
        if (!res.ok || !data.valid) {
          alert(data.reason || '卡密无效');
        } else {
          vipCode = code;
          vipExpires = data.expiresAt;
          localStorage.setItem('tool_vip_code', vipCode);
          localStorage.setItem('tool_vip_exp', vipExpires);
          refreshStatusPill();
          closeVipModal();
          alert('🎉 VIP 激活成功！有效期至 ' + vipExpires);
        }
      } catch (e) {
        alert('校验失败');
      } finally {
        btn.disabled = false;
      }
    }

    refreshStatusPill();
  </script>
</body>
</html>`;
}

function buildAdminMintHtml() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>小工具 · 卡密发卡管理后台</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, sans-serif; background: #f3f5f8; padding: 20px 14px; color: #222; }
    .box { max-width: 480px; margin: 20px auto; background: #fff; border-radius: 14px; padding: 20px; box-shadow: 0 4px 16px rgba(0,0,0,0.06); }
    h2 { font-size: 18px; margin-bottom: 12px; color: #1677ff; }
    label { font-size: 12px; color: #666; display: block; margin-bottom: 4px; }
    input, select { width: 100%; padding: 10px; border: 1px solid #d1d5db; border-radius: 8px; font-size: 14px; margin-bottom: 12px; }
    button { width: 100%; padding: 11px; border: none; border-radius: 8px; background: #1677ff; color: #fff; font-size: 15px; font-weight: 600; cursor: pointer; }
    pre { margin-top: 14px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; font-size: 13px; line-height: 1.7; white-space: pre-wrap; word-break: break-all; }
  </style>
</head>
<body>
  <div class="box">
    <h2>🔑 照妖镜 AI · VIP 卡密发卡台</h2>
    <label>管理员密码 (ADMIN_SECRET)</label>
    <input id="sec" type="password" placeholder="输入你在 Cloudflare 设置的 ADMIN_SECRET" />
    <label>卡密有效期天数</label>
    <select id="days">
      <option value="7">7 天体验卡</option>
      <option value="30" selected>30 天月卡</option>
      <option value="365">365 天年卡</option>
    </select>
    <label>一次生成数量</label>
    <input id="cnt" type="number" value="5" min="1" max="50" />
    <button onclick="gen()">⚡ 立即签发加密卡密</button>
    <pre id="out" style="display:none;"></pre>
  </div>
  <script>
    async function gen() {
      var secret = document.getElementById('sec').value.trim();
      var days = Number(document.getElementById('days').value) || 30;
      var count = Number(document.getElementById('cnt').value) || 5;
      if (!secret) return alert('请输入管理员密码');
      var res = await fetch('/api/admin/mint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ secret: secret, days: days, count: count })
      });
      var d = await res.json();
      var out = document.getElementById('out');
      out.style.display = 'block';
      if (!res.ok) out.textContent = '❌ ' + (d.error || '失败');
      else out.textContent = '✅ 签发成功（有效期至 ' + d.expiresAt + '）：\\n\\n' + d.codes.join('\\n');
    }
  </script>
</body>
</html>`;
}

// =========================================================================
// 5. Worker 请求总路由
// =========================================================================

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const dailyLimit = Math.max(1, parseInt(env.FREE_DAILY_LIMIT || "3", 10) || 3);

    // 1. 前台工具主页
    if (request.method === "GET" && url.pathname === "/") {
      const used = await getDailyUsedCount(request);
      return new Response(buildAppHtml(env, used, dailyLimit), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" },
      });
    }

    // 2. 卡密发卡管理台
    if (request.method === "GET" && url.pathname === "/admin") {
      return new Response(buildAdminMintHtml(), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    // 3. 管理员签发 VIP 卡密接口
    if (request.method === "POST" && url.pathname === "/api/admin/mint") {
      const body = await request.json().catch(() => ({}));
      const adminSecret = getSigningSecret(env);
      if (!adminSecret) {
        return jsonResponse({ error: "服务端尚未在 Variables & Secrets 设置 ADMIN_SECRET" }, 400);
      }
      if (body.secret !== adminSecret) {
        return jsonResponse({ error: "管理员密码错误" }, 401);
      }
      const count = Math.min(50, Math.max(1, parseInt(body.count, 10) || 5));
      const days = Math.min(3650, Math.max(1, parseInt(body.days, 10) || 30));
      const codes = [];
      let expiresAt = "";
      for (let i = 0; i < count; i++) {
        const res = await createVipCode(env, days);
        codes.push(res.code);
        expiresAt = res.expiresAt;
      }
      return jsonResponse({ ok: true, expiresAt, codes });
    }

    // 4. 访客校验卡密接口
    if (request.method === "POST" && url.pathname === "/api/verify-vip") {
      const body = await request.json().catch(() => ({}));
      const check = await verifyVipCode(env, body.code);
      return jsonResponse(check, check.valid ? 200 : 400);
    }

    // 5. AI 核心诊断接口
    if (request.method === "POST" && url.pathname === "/api/analyze") {
      if (!(await checkCooldown(request, 4))) {
        return jsonResponse({ error: "点击太快啦，请等待 4 秒后再试～" }, 429);
      }

      const body = await request.json().catch(() => ({}));
      const mode = body.mode === "copywriting" ? "copywriting" : "contract";
      const text = String(body.text || "").trim().slice(0, 4000);
      const imageData = parseSafeImage(body.imageData);

      if (!text && !imageData) {
        return jsonResponse({ error: "请上传截图或粘贴文字内容" }, 400);
      }

      let isVip = false;
      if (body.vipCode) {
        const vipCheck = await verifyVipCode(env, body.vipCode);
        if (vipCheck.valid) {
          isVip = true;
        } else {
          return jsonResponse({ needVip: true, error: vipCheck.reason }, 402);
        }
      }

      if (!isVip) {
        const used = await getDailyUsedCount(request);
        if (used >= dailyLimit) {
          return jsonResponse(
            {
              needVip: true,
              error: env.PAY_GUIDE || "今日免费额度已用完，请激活 VIP 卡密！",
            },
            402
          );
        }
      }

      try {
        const aiRes = await runVisionOrTextAI(env, mode, text, imageData);
        let remaining = 999;
        if (!isVip) {
          const nextUsed = await incrementDailyUsedCount(request);
          remaining = Math.max(0, dailyLimit - nextUsed);
        }
        return jsonResponse({
          ok: true,
          reply: aiRes.reply,
          engine: aiRes.engine,
          remaining,
        });
      } catch (err) {
        return jsonResponse({ error: String(err.message || err) }, 500);
      }
    }

    return new Response("Not Found", { status: 404 });
  },
};
