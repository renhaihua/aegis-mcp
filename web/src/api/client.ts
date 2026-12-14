export interface AuthUser {
  id: number
  username: string
  role_id: number
  role_name: string
  must_change_pwd: boolean
  enabled: boolean
  permissions?: string[]
}

export interface SSOProvider {
  name: string
  display_name: string
  type: string
  enabled: boolean
}

const TOKEN_KEY = 'aegis_access_token'
const REFRESH_KEY = 'aegis_refresh_token'
const USER_KEY = 'aegis_user'

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) || ''
}

export function getUser(): AuthUser | null {
  const raw = localStorage.getItem(USER_KEY)
  if (!raw) return null
  try {
    return JSON.parse(raw) as AuthUser
  } catch {
    return null
  }
}

export function setSession(accessToken: string, refreshToken: string, user: AuthUser) {
  localStorage.setItem(TOKEN_KEY, accessToken)
  if (refreshToken) {
    localStorage.setItem(REFRESH_KEY, refreshToken)
  }
  localStorage.setItem(USER_KEY, JSON.stringify(user))
}

export function setTokens(accessToken: string, refreshToken: string) {
  localStorage.setItem(TOKEN_KEY, accessToken)
  if (refreshToken) {
    localStorage.setItem(REFRESH_KEY, refreshToken)
  }
}

export function updateAccessToken(accessToken: string, mustChangePwd = false) {
  localStorage.setItem(TOKEN_KEY, accessToken)
  const u = getUser()
  if (u) {
    u.must_change_pwd = mustChangePwd
    localStorage.setItem(USER_KEY, JSON.stringify(u))
  }
}

export function clearSession() {
  localStorage.removeItem(TOKEN_KEY)
  localStorage.removeItem(REFRESH_KEY)
  localStorage.removeItem(USER_KEY)
}

export class ApiError extends Error {
  status: number
  code?: string
  constructor(message: string, status: number, code?: string) {
    super(message)
    this.status = status
    this.code = code
  }
}

export async function apiFetch<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers || {})
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json')
  }
  const token = getToken()
  if (token) {
    headers.set('Authorization', `Bearer ${token}`)
  }

  const res = await fetch(path, { ...init, headers })
  const text = await res.text()
  let data: any = {}
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = { error: text }
    }
  }

  if (res.status === 401 && !path.startsWith('/api/auth/login')) {
    clearSession()
    if (window.location.pathname !== '/login') {
      window.location.href = '/login'
    }
    throw new ApiError(data.error || '登录已过期，请重新登录', 401)
  }

  if (res.status === 403 && data.code === 'must_change_password') {
    if (window.location.pathname !== '/change-password') {
      window.location.href = '/change-password'
    }
    throw new ApiError(data.error || '首次登录请先修改密码', 403, data.code)
  }

  if (!res.ok) {
    throw new ApiError(data.error || `请求失败 (${res.status})`, res.status, data.code)
  }

  return data as T
}
