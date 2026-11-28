#!/usr/bin/env node
// Trae CN 每日自动签到：读取 TRAE_AUTH（JSON），续期登录态，领取当天积分。
//
// TRAE_AUTH 形如：
// {"refresh":"...","uid":"...","deviceId":"...","machineId":"...","devicePublicKey":"...","devicePrivateKey":"..."}
// 首次可用 node trae-checkin/login.mjs 生成。
//
// 续期会轮换 refreshToken。若设置了 RUNNER_TEMP（GitHub Actions 中自动存在）
// 或 TRAE_AUTH_OUT，新的凭据会写到该文件，供工作流回写 Secret。

import { chmodSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { checkin, renewAuth } from "./trae.mjs"

const log = (msg) => console.log(`[trae-checkin] ${msg}`)

function fail(msg) {
  console.error(`[trae-checkin] 失败：${msg}`)
  process.exit(1)
}

function readAuth() {
  const raw = process.env.TRAE_AUTH
  if (!raw) fail("未配置 TRAE_AUTH 环境变量")
  let auth
  try {
    auth = JSON.parse(raw)
  } catch {
    fail("TRAE_AUTH 不是合法 JSON")
  }
  if (!auth.refresh && !auth.token) fail("TRAE_AUTH 里缺少 refresh/token")
  if (!auth.deviceId || !auth.machineId) fail("TRAE_AUTH 里缺少 deviceId/machineId，请用 login.mjs 重新生成")
  return auth
}

function saveRotated(original, updated) {
  if (updated.refresh === original.refresh && updated.token === original.token) return
  const out = process.env.TRAE_AUTH_OUT || (process.env.RUNNER_TEMP ? join(process.env.RUNNER_TEMP, "trae-auth.json") : "")
  if (!out) return
  writeFileSync(out, JSON.stringify(updated), { mode: 0o600 })
  try {
    chmodSync(out, 0o600)
  } catch {}
  log("凭据已轮换，新凭据已写入临时文件（由工作流回写 Secret）")
}

async function main() {
  let auth = readAuth()
  log(`账号 uid=${auth.uid || "(未知)"}`)

  if (auth.refresh) {
    const updated = await renewAuth(auth)
    saveRotated(auth, updated)
    auth = updated
    log("登录态续期成功")
  } else {
    log("未提供 refreshToken，直接使用现有 token")
  }

  const result = await checkin(auth)
  switch (result.outcome) {
    case "done":
      log(`今天已签到${result.credit ? `，当前积分 ${result.credit}` : ""}`)
      break
    case "claimed":
      log(`签到成功${result.credit ? `，领取 ${result.credit} 积分` : ""}`)
      break
    case "inactive":
      log("当前账号没有可用的签到活动，跳过")
      break
    case "ineligible":
      fail(result.message || "本次无法领取")
      break
    case "expired":
      fail(`${result.message || "登录态失效"}，请重新运行 login.mjs 并更新 TRAE_AUTH`)
      break
    default:
      fail(result.message || "未知错误")
  }
}

main().catch((e) => fail(e?.message ?? String(e)))
