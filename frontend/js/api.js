/**
 * REST client for the local API.
 *
 * The token is read from the page's own meta tag: the server injects it into
 * index.html at serve time. It is never put in a URL, never logged, and never
 * stored in localStorage.
 */

const token =
  document.querySelector('meta[name="splunkth-token"]')?.getAttribute("content") ?? ""

export class ApiError extends Error {
  constructor(message, status, payload) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.payload = payload
  }
}

async function request(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      Accept: "application/json",
      "X-SplunkTH-Token": token,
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
    throw new ApiError(payload.error ?? `HTTP ${response.status}`, response.status, payload)
  }
  if (typeof payload !== "object" || payload === null) {
    throw new ApiError(`invalid API response from ${path}`, response.status, payload)
  }
  return payload
}

export const get = (path, options = {}) => request(path, options)
export const post = (path, body, options = {}) => request(path, { ...options, method: "POST", body: JSON.stringify(body) })
