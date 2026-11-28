// Trae CN（trae.cn）的登录续期与每日签到请求实现。
//
// 流程：
//   1. 浏览器授权回调拿到 refreshToken + uid（见 login.mjs）；
//   2. 用 refreshToken 在 /trae/api/v3/oauth/ExchangeToken 换取绑定设备的
//      Cloud-IDE-JWT（未绑定设备的 JWT 去签到会被 Trae 拒绝，返回 9074）；
//   3. 用该 JWT 调用 /trae/api/v2/ug/checkin_credits/status 查状态，
//      未签到时调用 /trae/api/v2/ug/checkin_credits/claim 领取积分。
//
// 设备 id / 设备密钥在首次登录时生成并随凭据一起保存，后续每次续期复用。

import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomInt,
  randomUUID,
  sign,
} from "node:crypto"

export const AUTH_HOST = "https://api.trae.cn"
const STATUS_PATH = "/trae/api/v2/ug/checkin_credits/status"
const CLAIM_PATH = "/trae/api/v2/ug/checkin_credits/claim"
const EXCHANGE_PATH = "/trae/api/v3/oauth/ExchangeToken"
const LEGACY_EXCHANGE_PATH = "/cloudide/api/v3/trae/oauth/ExchangeToken"

const APP_ID = "6eefa01c-1036-4c7e-9ca5-d891f63bfcd8"
const CLIENT_ID = "ono9krqynydwx5"
const CLIENT_VERSION = "0.1.69"
const CLIENT_VERSION_CODE = "20260917"
const BRAND = "ASUS TUF Gaming A15 FA507RM_FA507RM"

// 续期时依次尝试的客户端身份（TRAE SOLO CN 优先，其次是 IDE）
const EXCHANGE_CLIENTS = [
  { clientId: "en1oxy7wnw8j9n", platform: "SOLO_PC", version: "0.1.64" },
  { clientId: CLIENT_ID, platform: "IDE_PC", version: "3.3.99" },
]

const randomDigits = (n) =>
  Array.from({ length: n }, (_, i) => (i === 0 ? randomInt(1, 10) : randomInt(0, 10))).join("")

// 登录时生成一次的设备信息：16 位设备 id、32 位十六进制机器码、P-256 设备密钥。
export function newDevice() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  return {
    deviceId: randomDigits(16),
    machineId: randomBytes(16).toString("hex"),
    devicePublicKey: publicKey.export({ type: "spki", format: "pem" }),
    devicePrivateKey: privateKey.export({ type: "pkcs8", format: "pem" }),
  }
}

// 签到使用的 15 位设备 id：Trae CN 只接受 15 位（16/19 位会返回 9074）。
export function ugDevice(auth) {
  const id = String(auth.deviceId ?? "")
  if (/^\d{15}$/.test(id)) return id
  const n = BigInt(
    "0x" + createHash("sha256").update(`trae-cn-device\0${id}\0${auth.uid ?? ""}`).digest("hex").slice(0, 30),
  )
  return String(100_000_000_000_000n + (n % 900_000_000_000_000n))
}

// 签到页请求头：Trae CN 客户端（TRAE SOLO CN）发成长页时的形状。
export function ugHeaders(auth) {
  return {
    "Content-Type": "application/json",
    Accept: "application/json",
    Authorization: `Cloud-IDE-JWT ${auth.token}`,
    "User-Agent": `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) TRAE-SOLO-CN/${CLIENT_VERSION} Chrome/120.0.6099.291 Electron/28.2.10 Safari/537.36`,
    "x-device-id": ugDevice(auth),
    "x-device-brand": BRAND,
    "x-device-type": "Windows",
    "x-os-version": "10.0.22631",
    "x-app-version": CLIENT_VERSION,
  }
}

// 9074 时使用的一次性兜底请求头（无客户端工具用的形状）。
export function clientShapeHeaders(auth) {
  const uid = String(auth.uid ?? "")
  const seeded = (salt, n) => {
    const out = []
    for (let i = 0; out.length < n; i++) {
      const c = Buffer.alloc(4)
      c.writeUInt32BE(i)
      out.push(...createHash("sha256").update(`${salt}:${uid}`).update(c).digest())
    }
    return out.slice(0, n)
  }
  const device = seeded("devid", 15)
    .map((b) => b % 10)
    .join("")
  const b = seeded("market", 16)
  b[6] = (b[6] & 0x0f) | 0x40
  b[8] = (b[8] & 0x3f) | 0x80
  const h = Buffer.from(b).toString("hex")
  return {
    Authorization: `Cloud-IDE-JWT ${auth.token}`,
    Accept: "*/*",
    "Accept-Encoding": "gzip, deflate",
    "Accept-Language": "zh-CN",
    "Content-Type": "application/json",
    "User-Agent": "VSCode 1.107.1 (TRAE SOLO CN)",
    "x-market-client-id": "VSCode 1.107.1",
    "x-market-user-id": `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`,
    "x-user-region": "CN",
    "x-device-id": device,
    "x-lgw-req-sdk-type": "3",
    "package-type": "stable_cn",
    "x-lscbd-aid": "787976",
    "x-lscbd-platform": "windows",
    "app-version": "0.1.45",
    "x-tt-trace-id": `00-${randomBytes(8).toString("hex")}-01`,
    "vscode-sessionid": Buffer.from(seeded("sess", 32)).toString("hex"),
    "x-request-id": randomUUID(),
    "sec-fetch-dest": "empty",
    "sec-fetch-mode": "no-cors",
    "sec-fetch-site": "none",
  }
}

const parseJson = (text) => {
  try {
    const v = JSON.parse(text)
    return v && typeof v === "object" ? v : null
  } catch {
    return null
  }
}

const errorOf = (v) => {
  const e = v?.error && typeof v.error === "object" ? v.error : v ?? {}
  const code = e.code ?? e.Code ?? ""
  const message = e.message ?? e.msg ?? e.Message ?? (typeof v?.error === "string" ? v.error : "")
  return { code: String(code ?? ""), message: String(message ?? "") }
}

async function postJson(path, headers, body) {
  const res = await fetch(AUTH_HOST + path, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(20_000),
  })
  const text = await res.text()
  return { status: res.status, text, json: parseJson(text) }
}

// DeviceProof：用设备私钥对 方法/路径/客户端/refreshToken/时间戳/随机串 做 ECDSA-SHA256 签名。
function proofOf(path, clientId, refresh, privateKey) {
  const at = Math.floor(Date.now() / 1000)
  const nonce = randomBytes(16).toString("hex")
  const text = ["POST", path, clientId, refresh, String(at), nonce].join("\n")
  return {
    Signature: sign("sha256", Buffer.from(text), privateKey).toString("base64"),
    Timestamp: at,
    Nonce: nonce,
  }
}

// 用 refreshToken 换取绑定设备的新 JWT；成功返回新的凭据（含轮换后的 refreshToken）。
// 设备绑定接口失败时退回旧接口（可能仍能签到，只是更容易被 9074 拒绝）。
export async function renewAuth(auth) {
  let lastError = ""
  for (const as of EXCHANGE_CLIENTS) {
    let res
    try {
      res = await fetch(AUTH_HOST + EXCHANGE_PATH, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(auth.token ? { Authorization: `Cloud-IDE-JWT ${auth.token}` } : {}),
        },
        body: JSON.stringify({
          ClientID: as.clientId,
          ClientSecret: "",
          RefreshToken: auth.refresh,
          DeviceInfo: {
            DeviceID: auth.deviceId,
            MachineID: auth.machineId,
            PlatformCode: as.platform,
            DeviceType: "PC",
            DeviceName: "",
            DeviceModel: "",
            ClientVersion: as.version,
            DevicePublicKey: auth.devicePublicKey,
            DeviceBrand: BRAND,
            DeviceCPU: "AMD",
            OSInfo: "Windows",
            OSVersion: "10.0.22631",
          },
          DeviceProof: proofOf(EXCHANGE_PATH, as.clientId, auth.refresh, auth.devicePrivateKey),
          IDEVersion: as.version,
        }),
        signal: AbortSignal.timeout(20_000),
      })
    } catch (e) {
      lastError = e?.message ?? String(e)
      continue
    }
    const text = await res.text()
    const v = parseJson(text)
    const r = v?.Result ?? v?.result ?? {}
    const token = r.Token ?? r.token ?? ""
    if (res.ok && token) {
      return {
        ...auth,
        token,
        refresh: r.RefreshToken ?? r.refreshToken ?? auth.refresh,
        expires: r.TokenExpireAt ?? r.tokenExpireAt ?? 0,
      }
    }
    lastError = errorOf(v).message || text.trim().slice(0, 200) || `${res.status}`
  }

  // 兜底：旧版换 token 接口（不绑定设备）
  try {
    const res = await fetch(AUTH_HOST + LEGACY_EXCHANGE_PATH, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ClientID: CLIENT_ID, RefreshToken: auth.refresh, ClientSecret: "-", UserID: "" }),
      signal: AbortSignal.timeout(20_000),
    })
    const text = await res.text()
    const v = parseJson(text)
    const r = v?.Result ?? v?.result ?? v ?? {}
    const token = r.Token ?? r.token ?? ""
    if (res.ok && token) {
      return {
        ...auth,
        token,
        refresh: r.RefreshToken ?? r.refreshToken ?? auth.refresh,
        expires: r.TokenExpireAt ?? r.tokenExpireAt ?? 0,
      }
    }
    lastError = errorOf(v).message || text.trim().slice(0, 200) || `${res.status}`
  } catch (e) {
    lastError = e?.message ?? String(e)
  }

  throw new Error(`续期失败：${lastError || "未知错误"}（refreshToken 可能已失效，需要重新登录）`)
}

const isLapsed = (status, code) =>
  status === 401 || code === "1001" || code === "401"

// 执行一次签到。返回 { outcome, credit?, message? }，outcome 取值：
//   done       今天已签到
//   claimed    本次领取成功
//   inactive   该账号没有签到活动
//   ineligible 签到未成功（设备/名额等原因）
//   expired    登录态失效
//   failed     其他失败
export async function checkin(auth) {
  const first = await postJson(STATUS_PATH, ugHeaders(auth), { req_source: 1 })
  if (!first.json) {
    return { outcome: "failed", message: `签到状态返回无法解析：${first.text.trim().slice(0, 120) || "(空)"}` }
  }
  const firstCode = errorOf(first.json).code
  if (isLapsed(first.status, firstCode)) {
    return { outcome: "expired", message: "登录态已失效，需要重新授权" }
  }
  if (firstCode && firstCode !== "0") {
    return { outcome: "failed", message: errorOf(first.json).message || `HTTP ${first.status}` }
  }
  if (first.json.checked_in) {
    const credit = Number(first.json.credits) || 0
    return { outcome: "done", credit }
  }
  if (!first.json.enable) {
    return { outcome: "inactive" }
  }

  let claim = await postJson(CLAIM_PATH, ugHeaders(auth), { req_source: 1 })
  let claimError = errorOf(claim.json ?? {})

  // 9074：Trae 不认这台设备，用无客户端工具的形状再试一次（不改设备、不重复领当天积分）。
  if (claimError.code === "9074" && auth.uid) {
    claim = await postJson(CLAIM_PATH, clientShapeHeaders(auth), {})
    claimError = errorOf(claim.json ?? {})
  }

  if (isLapsed(claim.status, claimError.code)) {
    return { outcome: "expired", message: "领取时登录态已失效，需要重新授权" }
  }
  if (claimError.code === "9095") {
    return { outcome: "ineligible", message: "该设备今天已签到" }
  }
  if (claimError.code === "9074") {
    return { outcome: "ineligible", message: "Trae 拒绝了本次签到的设备（9074），未领取" }
  }
  if (claim.status !== 200 || (claimError.code && claimError.code !== "0")) {
    return { outcome: "failed", message: claimError.message || `HTTP ${claim.status}` }
  }

  // 领取接口返回成功不代表当天真的入账，以状态页为准。
  const back = await postJson(STATUS_PATH, ugHeaders(auth), { req_source: 1 })
  if (!back.json || !back.json.checked_in) {
    return { outcome: "ineligible", message: "领取接口返回成功，但状态仍未签到，今天不再重复领取" }
  }
  const n = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0)
  const credit = n(claim.json?.credits) || n(claim.json?.extra_credits) || n(back.json?.credits)
  return { outcome: "claimed", credit }
}
