import { useEffect } from "react"
import { LogOutIcon } from "lucide-react"
import { Outlet, useLocation } from "react-router-dom"

import { useAuth } from "@/auth/auth-provider"
import { AppSidebar } from "@/components/app-sidebar"
import { ThemeToggle } from "@/components/theme-toggle"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import { SidebarInset, SidebarProvider, SidebarTrigger } from "@/components/ui/sidebar"
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"

function pageTitle(pathname: string): string {
  if (pathname === "/") {
    return "总览"
  }
  if (pathname.startsWith("/config")) {
    return "配置"
  }
  if (pathname.startsWith("/runtime")) {
    return "运行"
  }
  if (pathname.startsWith("/logs")) {
    return "日志"
  }
  if (pathname.startsWith("/operations")) {
    return "操作记录"
  }
  return "页面不存在"
}

export function ConsoleLayout() {
  const pathname = useLocation().pathname
  const { logout } = useAuth()

  useEffect(() => {
    document.title = `${pageTitle(pathname)} · Galaxy SCA 管理端`
  }, [pathname])

  return (
    <SidebarProvider>
      <AppSidebar />
      <SidebarInset>
        <header className="flex h-14 shrink-0 items-center gap-2 border-b px-4">
          <SidebarTrigger />
          <Separator orientation="vertical" className="h-4" />
          <span className="text-sm font-medium text-muted-foreground">
            {pageTitle(pathname)}
          </span>
          <div className="ml-auto flex items-center gap-1">
            <ThemeToggle />
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label="退出登录"
                  onClick={logout}
                >
                  <LogOutIcon data-icon="inline-start" />
                </Button>
              </TooltipTrigger>
              <TooltipContent>退出登录</TooltipContent>
            </Tooltip>
          </div>
        </header>
        <div className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-6 p-4 md:p-6">
          <Outlet />
        </div>
      </SidebarInset>
    </SidebarProvider>
  )
}
