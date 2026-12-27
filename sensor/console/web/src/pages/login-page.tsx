import * as React from "react"
import { Navigate, useLocation, useNavigate } from "react-router-dom"
import {
  CircleAlertIcon,
  CircleCheckIcon,
  EyeIcon,
  EyeOffIcon,
  LogInIcon,
  RadarIcon,
  RefreshCwIcon,
} from "lucide-react"

import { useAuth } from "@/auth/auth-provider"
import { ThemeToggle } from "@/components/theme-toggle"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { ApiError, api, describeError, type HealthInfo } from "@/lib/api"

function redirectTarget(state: unknown): string {
  if (state && typeof state === "object" && "from" in state) {
    const from = (state as { from?: unknown }).from
    if (
      typeof from === "string" &&
      from.startsWith("/") &&
      !from.startsWith("/login")
    ) {
      return from
    }
  }
  return "/"
}

export function LoginPage() {
  const { status, login, authError, clearAuthError } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const target = redirectTarget(location.state)

  const [token, setToken] = React.useState("")
  const [showToken, setShowToken] = React.useState(false)
  const [submitting, setSubmitting] = React.useState(false)
  const [formError, setFormError] = React.useState("")
  const [health, setHealth] = React.useState<HealthInfo | null>(null)
  const [healthError, setHealthError] = React.useState("")
  const [healthLoading, setHealthLoading] = React.useState(true)

  const checkHealth = React.useCallback(async () => {
    setHealthLoading(true)
    setHealthError("")
    try {
      const info = await api.health()
      setHealth(info)
    } catch (error) {
      setHealth(null)
      setHealthError(describeError(error))
    } finally {
      setHealthLoading(false)
    }
  }, [])

  React.useEffect(() => {
    void checkHealth()
  }, [checkHealth])

  React.useEffect(() => {
    document.title = "登录 · Galaxy SCA 管理端"
  }, [])

  if (status === "authenticated") {
    return <Navigate to={target} replace />
  }

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const candidate = token.trim()
    if (!candidate) {
      setFormError("请输入访问令牌。")
      return
    }
    setSubmitting(true)
    setFormError("")
    clearAuthError()
    try {
      await login(candidate)
      navigate(target, { replace: true })
    } catch (error) {
      setFormError(
        error instanceof ApiError && error.status === 401
          ? "访问令牌无效，请检查后重试。"
          : describeError(error)
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="relative flex min-h-svh flex-col items-center justify-center gap-6 bg-muted/30 p-4">
      <div className="absolute top-4 right-4">
        <ThemeToggle />
      </div>

      <div className="flex flex-col items-center gap-3 text-center">
        <div className="flex size-12 items-center justify-center rounded-xl bg-primary text-primary-foreground">
          <RadarIcon />
        </div>
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold tracking-tight">Galaxy SCA</h1>
          <p className="text-sm text-muted-foreground">传感器管理端</p>
        </div>
      </div>

      <Card className="w-full max-w-md">
        <CardHeader>
          <CardTitle>登录</CardTitle>
          <CardDescription>
            输入 galaxy-console 启动时打印的访问令牌。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {healthLoading ? (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Spinner />
              正在检测管理服务…
            </div>
          ) : healthError ? (
            <Alert variant="destructive">
              <CircleAlertIcon />
              <AlertTitle>管理服务不可达</AlertTitle>
              <AlertDescription>
                <p>{healthError}</p>
                <Button
                  variant="outline"
                  size="sm"
                  className="mt-2"
                  onClick={() => void checkHealth()}
                >
                  <RefreshCwIcon data-icon="inline-start" />
                  重试
                </Button>
              </AlertDescription>
            </Alert>
          ) : health ? (
            <Alert>
              <CircleCheckIcon />
              <AlertTitle>管理服务可达</AlertTitle>
              <AlertDescription>
                <p>
                  服务状态 {health.status} · 版本 {health.version}
                </p>
              </AlertDescription>
            </Alert>
          ) : (
            <Skeleton className="h-16 w-full" />
          )}

          {authError && !formError ? (
            <Alert variant="destructive">
              <CircleAlertIcon />
              <AlertTitle>会话不可用</AlertTitle>
              <AlertDescription>{authError}</AlertDescription>
            </Alert>
          ) : null}

          <form onSubmit={handleSubmit}>
            <FieldGroup>
              <Field data-invalid={Boolean(formError)}>
                <FieldLabel htmlFor="console-token">访问令牌</FieldLabel>
                <InputGroup>
                  <InputGroupInput
                    id="console-token"
                    name="token"
                    type={showToken ? "text" : "password"}
                    value={token}
                    onChange={(event) => {
                      setToken(event.target.value)
                      setFormError("")
                    }}
                    placeholder="粘贴访问令牌"
                    autoComplete="off"
                    spellCheck={false}
                    aria-invalid={Boolean(formError)}
                  />
                  <InputGroupAddon align="inline-end">
                    <InputGroupButton
                      size="icon-sm"
                      aria-label={showToken ? "隐藏令牌" : "显示令牌"}
                      title={showToken ? "隐藏令牌" : "显示令牌"}
                      onClick={() => setShowToken((value) => !value)}
                    >
                      {showToken ? (
                        <EyeOffIcon data-icon="inline-start" />
                      ) : (
                        <EyeIcon data-icon="inline-start" />
                      )}
                    </InputGroupButton>
                  </InputGroupAddon>
                </InputGroup>
                <FieldDescription>
                  令牌仅保存在当前标签页的 sessionStorage 中，关闭标签页后失效。
                </FieldDescription>
                {formError ? <FieldError>{formError}</FieldError> : null}
              </Field>

              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting ? (
                  <Spinner data-icon="inline-start" />
                ) : (
                  <LogInIcon data-icon="inline-start" />
                )}
                {submitting ? "正在验证…" : "登录"}
              </Button>
            </FieldGroup>
          </form>
        </CardContent>
        <CardFooter className="text-xs text-muted-foreground">
          请通过 TLS 反向代理访问管理端，不要直接暴露到公网。
        </CardFooter>
      </Card>
    </div>
  )
}
