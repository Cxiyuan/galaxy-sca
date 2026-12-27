import { Navigate, Outlet, Route, Routes, useLocation } from "react-router-dom"

import { useAuth } from "@/auth/auth-provider"
import { ConsoleLayout } from "@/layouts/console-layout"
import { ConfigPage } from "@/pages/config-page"
import { LoginPage } from "@/pages/login-page"
import { LogsPage } from "@/pages/logs-page"
import { NotFoundPage } from "@/pages/not-found-page"
import { OperationsPage } from "@/pages/operations-page"
import { OverviewPage } from "@/pages/overview-page"
import { RuntimePage } from "@/pages/runtime-page"
import { Spinner } from "@/components/ui/spinner"

function SessionLoading() {
  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-3 text-sm text-muted-foreground">
      <Spinner />
      <span>正在验证会话…</span>
    </div>
  )
}

function RequireAuth() {
  const { status } = useAuth()
  const location = useLocation()

  if (status === "loading") {
    return <SessionLoading />
  }
  if (status !== "authenticated") {
    return (
      <Navigate
        to="/login"
        replace
        state={{ from: `${location.pathname}${location.search}` }}
      />
    )
  }
  return <Outlet />
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<RequireAuth />}>
        <Route path="/" element={<ConsoleLayout />}>
          <Route index element={<OverviewPage />} />
          <Route path="config" element={<ConfigPage />} />
          <Route path="runtime" element={<RuntimePage />} />
          <Route path="logs" element={<LogsPage />} />
          <Route path="operations" element={<OperationsPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Route>
    </Routes>
  )
}
