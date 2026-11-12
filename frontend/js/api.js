/**
 * REST client for the local API.
 *
 * The token is read from the page's own meta tag: the server injects it into
 * index.html at serve time. It is never put in a URL, never logged, and never
 * stored in localStorage.
 */

const token =
  document.querySelector('meta[name="splunkth-token"]')?.getAttribute("content") ?? ""
let currentSession

export class ApiError extends Error {
  constructor(message, status, payload) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.payload = payload
  }
}

async function request(path, options = {}) {
  const method = options.method ?? "GET"
  const response = await fetch(path, {
    ...options,
    credentials: "same-origin",
    headers: {
      Accept: "application/json",
      "X-SplunkTH-Token": token,
      ...(method === "GET" || method === "HEAD" || currentSession?.csrfToken === undefined
        ? {}
        : { "X-SplunkTH-CSRF": currentSession.csrfToken }),
      ...(options.body === undefined ? {} : { "Content-Type": "application/json" }),
      ...(options.headers ?? {}),
    },
  })
  const text = await response.text()
  let payload
  try {
    payload = JSON.parse(text)
  } catch {
    throw new ApiError(`non-JSON response from ${path} (HTTP ${response.status})`, response.status, text)
  }
  if (!response.ok) {
    const message = response.status === 403 && typeof payload.capability === "string"
      ? `Your role lacks the capability ${payload.capability}.`
      : payload.error ?? `HTTP ${response.status}`
    if (response.status === 401 && !path.startsWith("/api/auth/")) {
      currentSession = undefined
      window.dispatchEvent(new CustomEvent("splunkth:auth-required"))
    }
    throw new ApiError(message, response.status, payload)
  }
  if (typeof payload !== "object" || payload === null) {
    throw new ApiError(`invalid API response from ${path}`, response.status, payload)
  }
  return payload
}

export const get = (path, options = {}) => request(path, options)
export const post = (path, body, options = {}) => request(path, { ...options, method: "POST", body: JSON.stringify(body) })

export async function loadSession() {
  const payload = await request("/api/auth/session")
  currentSession = payload.data
  return currentSession
}

export async function login(username, password) {
  const payload = await request("/api/auth/login", { method: "POST", body: JSON.stringify({ username, password }) })
  currentSession = payload.data
  return currentSession
}

export async function logout() {
  if (currentSession?.authenticated === true) await request("/api/auth/logout", { method: "POST", body: "{}" })
  currentSession = undefined
}

export async function me() {
  if (currentSession?.authenticated === true) return currentSession
  const session = await loadSession()
  if (session?.authenticated !== true) throw new ApiError("Sign in to continue", 401, session)
  return session
}

export function identity() {
  return currentSession
}

export function can(capability) {
  return currentSession?.authenticated === true && currentSession.capabilities?.includes(capability) === true
}

export async function changePassword(currentPassword, newPassword) {
  return (await post("/api/auth/password", { currentPassword, newPassword })).data
}

/**
 * Fetch a file the API serves as an attachment and hand it to the browser.
 * A plain link cannot carry the token header, so the bytes are fetched here
 * and saved through a short-lived object URL.
 */
export async function download(path) {
  const response = await fetch(path, { credentials: "same-origin", headers: { "X-SplunkTH-Token": token } })
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}))
    throw new ApiError(payload.error ?? `HTTP ${response.status}`, response.status, payload)
  }
  const filename = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") ?? "")?.[1] ?? "export"
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement("a")
  link.href = url
  link.download = filename
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  return filename
}
