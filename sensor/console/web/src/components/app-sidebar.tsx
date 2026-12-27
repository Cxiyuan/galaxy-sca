import {
  HistoryIcon,
  LayoutDashboardIcon,
  LogOutIcon,
  RadarIcon,
  ScrollTextIcon,
  ServerIcon,
  SlidersHorizontalIcon,
  type LucideIcon,
} from "lucide-react"
import { Link, useLocation } from "react-router-dom"

import { useAuth } from "@/auth/auth-provider"
import { Badge } from "@/components/ui/badge"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
} from "@/components/ui/sidebar"

interface NavItem {
  to: string
  label: string
  icon: LucideIcon
}

interface NavGroup {
  label: string
  items: NavItem[]
}

const navGroups: NavGroup[] = [
  {
    label: "监控",
    items: [
      { to: "/", label: "总览", icon: LayoutDashboardIcon },
      { to: "/runtime", label: "运行", icon: ServerIcon },
      { to: "/logs", label: "日志", icon: ScrollTextIcon },
    ],
  },
  {
    label: "管理",
    items: [
      { to: "/config", label: "配置", icon: SlidersHorizontalIcon },
      { to: "/operations", label: "操作记录", icon: HistoryIcon },
    ],
  },
]

export function AppSidebar() {
  const pathname = useLocation().pathname
  const { session, logout } = useAuth()

  const isActive = (to: string) =>
    to === "/" ? pathname === "/" : pathname === to || pathname.startsWith(`${to}/`)

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton size="lg" asChild>
              <Link to="/">
                <div className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground">
                  <RadarIcon />
                </div>
                <div className="flex flex-col gap-0.5 leading-none">
                  <span className="font-semibold">Galaxy SCA</span>
                  <span className="text-xs text-muted-foreground">传感器管理端</span>
                </div>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>

      <SidebarContent>
        {navGroups.map((group) => (
          <SidebarGroup key={group.label}>
            <SidebarGroupLabel>{group.label}</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {group.items.map((item) => {
                  const Icon = item.icon
                  const active = isActive(item.to)
                  return (
                    <SidebarMenuItem key={item.to}>
                      <SidebarMenuButton
                        asChild
                        isActive={active}
                        tooltip={item.label}
                      >
                        <Link
                          to={item.to}
                          aria-current={active ? "page" : undefined}
                        >
                          <Icon />
                          <span>{item.label}</span>
                        </Link>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  )
                })}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        ))}
      </SidebarContent>

      <SidebarFooter>
        <div className="flex flex-col gap-2 rounded-lg border border-sidebar-border p-2 text-xs group-data-[collapsible=icon]:hidden">
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">版本</span>
            <span className="font-mono text-foreground">{session?.version ?? "—"}</span>
          </div>
          <div className="flex flex-wrap gap-1">
            <Badge variant={session?.read_only ? "secondary" : "outline"}>
              {session?.read_only ? "只读模式" : "可写模式"}
            </Badge>
            <Badge variant={session?.actions_enabled ? "outline" : "destructive"}>
              {session?.actions_enabled ? "动作可用" : "动作禁用"}
            </Badge>
          </div>
        </div>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton tooltip="退出登录" onClick={logout}>
              <LogOutIcon />
              <span>退出登录</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>

      <SidebarRail />
    </Sidebar>
  )
}
