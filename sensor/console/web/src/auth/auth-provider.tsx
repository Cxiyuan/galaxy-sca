import * as React from "react"

import {
  ApiError,
  api,
  clearToken,
  describeError,
  getToken,
  saveToken,
  setUnauthorizedHandler,
  type SessionInfo,
} from "@/lib/api"

export type AuthStatus = "loading" | "authenticated" | "anonymous"

interface AuthContextValue {
  status: AuthStatus
  session: SessionInfo | null
  authError: string
  login: (token: string) => Promise<void>
  logout: () => void
  clearAuthError: () => void
}

const AuthContext = React.createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = React.useState<AuthStatus>(() =>
    getToken() ? "loading" : "anonymous"
  )
  const [session, setSession] = React.useState<SessionInfo | null>(null)
  const [authError, setAuthError] = React.useState("")

  React.useEffect(() => {
    setUnauthorizedHandler(() => {
      setSession(null)
      setStatus("anonymous")
      setAuthError("登录状态已失效，请重新输入访问令牌。")
    })
    return () => setUnauthorizedHandler(null)
  }, [])

  React.useEffect(() => {
    let active = true
    const token = getToken()
    if (!token) {
      setStatus("anonymous")
      return
    }
    setStatus("loading")
    void api
      .session(token)
      .then((info) => {
        if (!active) {
          return
        }
        if (!info.authenticated) {
          clearToken()
          setSession(null)
          setStatus("anonymous")
          setAuthError("访问令牌无效或已过期，请重新登录。")
          return
        }
        setSession(info)
        setStatus("authenticated")
        setAuthError("")
      })
      .catch((error: unknown) => {
        if (!active) {
          return
        }
        setSession(null)
        setStatus("anonymous")
        setAuthError(
          error instanceof ApiError && error.status === 401
            ? "访问令牌无效或已过期，请重新登录。"
            : describeError(error)
        )
      })
    return () => {
      active = false
    }
  }, [])

  const login = React.useCallback(async (token: string) => {
    const trimmed = token.trim()
    if (!trimmed) {
      throw new ApiError(400, "empty_token", "请输入访问令牌。")
    }
    const info = await api.session(trimmed)
    if (!info.authenticated) {
      throw new ApiError(401, "unauthenticated", "访问令牌无效，请检查后重试。")
    }
    saveToken(trimmed)
    setSession(info)
    setStatus("authenticated")
    setAuthError("")
  }, [])

  const logout = React.useCallback(() => {
    clearToken()
    setSession(null)
    setStatus("anonymous")
    setAuthError("")
  }, [])

  const clearAuthError = React.useCallback(() => {
    setAuthError("")
  }, [])

  const value = React.useMemo(
    () => ({ status, session, authError, login, logout, clearAuthError }),
    [status, session, authError, login, logout, clearAuthError]
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const context = React.useContext(AuthContext)
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider")
  }
  return context
}
