#!/usr/bin/env node
// 一次性本地登录工具：打开 Trae CN 授权页，登录后把凭据打印出来。
// 在你的本机运行（不要把账号密码交给任何脚本 / 不要放进仓库）：
//   node trae-checkin/login.mjs
// 把输出的 TRAE_AUTH 整行 JSON 存为仓库 Secret：TRAE_AUTH
//
// 之后 GitHub Actions 每天用 refreshToken 自动续期并签到，refreshToken
// 会在每次续期时轮换，由工作流自动回写 Secret。

import { spawn } from "node:child_process"
import { createServer } from "node:http"
import { randomUUID } from "node:crypto"
import { newDevice, renewAuth } from "./trae.mjs"

const WEB_HOST = "https://www.trae.cn"
const CLIENT_ID = "ono9krqynydwx5"
const IDE_VERSION = "3.3.65"
const BRAND = "ASUS TUF Gaming A15 FA507RM_FA507RM"
const TIMEOUT_MS = 10 * 60 * 1000

const log = (msg) => console.log(`[trae-login] ${msg}`)

const html = (title, text) => `<!doctype html><meta charset="utf-8"><title>${title}</title>
<style>body{font:15px/1.6 -apple-system,system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f6f6f4;color:#222}
main{max-width:460px;padding:24px}h1{font-size:19px;margin:0 0 8px}p{margin:0;opacity:.75;word-break:break-all}</style>
<main><h1>${title}</h1><p>${text}</p></main>`

const parseJson = (text) => {
  try {
    const v = JSON.parse(text)
    return v && typeof v === "object" ? v : null
  } catch {
    return null
  }
}

function openBrowser(url) {
  const cmd = process.platform === "darwin" ? "open" : process.platform === "win32" ? "cmd" : "xdg-open"
  const args = process.platform === "win32" ? ["/c", "start", "", url] : [url]
  try {
    const p = spawn(cmd, args, { stdio: "ignore", detached: true })
    p.on("error", () => {})
    p.unref()
  } catch {}
}

async function main() {
  const device = newDevice()
  const trace = randomUUID()

  let settle
  const done = new Promise((r) => (settle = r))

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1")
    const send = (status, body, type = "text/html; charset=utf-8") => {
      res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store" })
      res.end(body)
    }
    if (url.pathname !== "/authorize") return send(404, "not found", "text/plain")

    const q = url.searchParams
    if (q.get("error")) {
      settle({ error: q.get("error_description") || q.get("error") })
      return send(200, html("授权失败", q.get("error_description") || q.get("error")))
    }
    const jwt = parseJson(q.get("userJwt") ?? "")
    const info = parseJson(q.get("userInfo") ?? "")
    const refresh = jwt?.RefreshToken ?? jwt?.refreshToken ?? q.get("refreshToken") ?? ""
    if (!refresh) {
      settle({ error: `${WEB_HOST} 没有返回 refreshToken，请重新运行` })
      return send(200, html("没有拿到凭据", "页面上没有 refreshToken，请回到终端重新运行 login.mjs。"))
    }
    settle({
      refresh,
      uid: String(info?.UserID ?? info?.userId ?? q.get("userId") ?? ""),
      name: String(info?.ScreenName ?? info?.screenName ?? ""),
      token: jwt?.Token ?? jwt?.token ?? "",
    })
    send(200, html("登录成功", "凭据已交给终端，可以关闭这个页面了。"))
  })

  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", resolve)
  })
  const callback = `http://127.0.0.1:${server.address().port}/authorize`

  const params = new URLSearchParams({
    login_version: "1",
    auth_from: "solo",
    login_channel: "native_ide",
    plugin_version: "2.3.24254",
    auth_type: "local",
    client_id: CLIENT_ID,
    redirect: "0",
    login_trace_id: trace,
    auth_callback_url: callback,
    machine_id: device.machineId,
    device_id: device.deviceId,
    x_device_id: device.deviceId,
    x_machine_id: device.machineId,
    x_device_brand: BRAND,
    x_device_type: "windows",
    x_os_version: "Windows 10 Pro",
    x_env: "",
    x_app_version: IDE_VERSION,
    x_app_type: "stable",
    hide_saas_login: "false",
  })
  const authUrl = `${WEB_HOST}/authorization?${params}`

  log("即将打开浏览器完成 Trae CN 登录（如果没有自动打开，请手动复制下面的链接）：")
  console.log(`\n${authUrl}\n`)
  openBrowser(authUrl)

  const timer = setTimeout(() => settle({ error: "登录超时（10 分钟）" }), TIMEOUT_MS)
  const result = await done
  clearTimeout(timer)
  server.close()

  if (result.error) {
    log(`失败：${result.error}`)
    process.exit(1)
  }

  log(`授权成功${result.name ? `：${result.name}` : ""}${result.uid ? `（uid=${result.uid}）` : ""}`)
  log("正在换取绑定设备的登录态…")

  const auth = await renewAuth({
    ...device,
    uid: result.uid,
    token: result.token,
    refresh: result.refresh,
  })

  const secret = JSON.stringify({
    refresh: auth.refresh,
    uid: auth.uid,
    deviceId: auth.deviceId,
    machineId: auth.machineId,
    devicePublicKey: auth.devicePublicKey,
    devicePrivateKey: auth.devicePrivateKey,
  })

  console.log("\n================= TRAE_AUTH =================")
  console.log(secret)
  console.log("=============================================\n")
  log("把上面整行 JSON 保存为仓库 Secret：TRAE_AUTH")
  log("注意：refreshToken 会轮换，Secret 只保留这一份，且不要提交到代码里")
}

main().catch((e) => {
  log(`失败：${e?.message ?? e}`)
  process.exit(1)
})
