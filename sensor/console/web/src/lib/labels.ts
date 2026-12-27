import type { JobAction, JobStatus, LogService } from "@/lib/api"

export type BadgeTone = "default" | "secondary" | "destructive" | "outline"

const jobActionLabels: Record<JobAction, string> = {
  check: "主机预检",
  prepare: "主机准备",
  render: "重新渲染",
  rules: "更新规则",
  up: "启动引擎",
  down: "停止引擎",
  restart: "重启引擎",
}

const jobStatusLabels: Record<JobStatus, string> = {
  running: "运行中",
  succeeded: "已成功",
  failed: "已失败",
  canceled: "已取消",
}

const logServiceLabels: Record<LogService, string> = {
  zeek: "Zeek",
  suricata: "Suricata",
  "rules-sync": "规则同步",
}

export function jobActionLabel(action: JobAction): string {
  return jobActionLabels[action] ?? action
}

export function jobStatusLabel(status: JobStatus): string {
  return jobStatusLabels[status] ?? status
}

export function jobStatusTone(status: JobStatus): BadgeTone {
  switch (status) {
    case "running":
      return "outline"
    case "succeeded":
      return "default"
    case "failed":
      return "destructive"
    case "canceled":
      return "secondary"
    default:
      return "outline"
  }
}

export function logServiceLabel(service: LogService): string {
  return logServiceLabels[service] ?? service
}

export function containerServiceLabel(service: string): string {
  switch (service.toLowerCase()) {
    case "zeek":
      return "Zeek"
    case "suricata":
      return "Suricata"
    case "rules-sync":
      return "规则同步"
    default:
      return service
  }
}

export function containerStateLabel(state: string): string {
  switch (state) {
    case "running":
      return "运行中"
    case "exited":
      return "已退出"
    case "created":
      return "已创建"
    case "restarting":
      return "重启中"
    case "paused":
      return "已暂停"
    case "dead":
      return "异常"
    default:
      return state || "未知"
  }
}

export function containerStateTone(state: string): BadgeTone {
  switch (state) {
    case "running":
      return "default"
    case "restarting":
      return "outline"
    case "exited":
    case "dead":
      return "destructive"
    case "created":
    case "paused":
      return "secondary"
    default:
      return "outline"
  }
}

export function containerHealthLabel(health: string): string {
  switch (health) {
    case "healthy":
      return "健康"
    case "starting":
      return "启动中"
    case "unhealthy":
      return "异常"
    case "":
      return "无检查"
    default:
      return health
  }
}

export function containerHealthTone(health: string): BadgeTone {
  switch (health) {
    case "healthy":
      return "default"
    case "starting":
      return "outline"
    case "unhealthy":
      return "destructive"
    default:
      return "secondary"
  }
}
