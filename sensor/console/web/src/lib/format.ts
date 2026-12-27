const dateTimeFormatter = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
})

const timeFormatter = new Intl.DateTimeFormat("zh-CN", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
})

const numberFormatter = new Intl.NumberFormat("zh-CN")

export function formatDateTime(value: string | Date | null | undefined): string {
  if (!value) {
    return "—"
  }
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) {
    return typeof value === "string" ? value : "—"
  }
  return dateTimeFormatter.format(date)
}

export function formatTime(value: string | Date | null | undefined): string {
  if (!value) {
    return "—"
  }
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) {
    return "—"
  }
  return timeFormatter.format(date)
}

export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—"
  }
  return numberFormatter.format(value)
}

export function formatPercent(
  value: number | null | undefined,
  digits = 2
): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—"
  }
  return `${value.toFixed(digits)}%`
}

export function formatDuration(
  startedAt: string,
  finishedAt: string | null,
  now: number = Date.now()
): string {
  const start = new Date(startedAt).getTime()
  if (Number.isNaN(start)) {
    return "—"
  }
  const end = finishedAt ? new Date(finishedAt).getTime() : now
  if (Number.isNaN(end)) {
    return "—"
  }
  const seconds = Math.floor(Math.max(0, end - start) / 1000)
  if (seconds < 1) {
    return "不足 1 秒"
  }
  if (seconds < 60) {
    return `${seconds} 秒`
  }
  const minutes = Math.floor(seconds / 60)
  const restSeconds = seconds % 60
  if (minutes < 60) {
    return restSeconds > 0 ? `${minutes} 分 ${restSeconds} 秒` : `${minutes} 分钟`
  }
  const hours = Math.floor(minutes / 60)
  const restMinutes = minutes % 60
  return restMinutes > 0 ? `${hours} 小时 ${restMinutes} 分` : `${hours} 小时`
}

export function formatFileMode(mode: number): string {
  if (!Number.isFinite(mode)) {
    return "—"
  }
  return `0${(mode & 0o777).toString(8).padStart(3, "0")}`
}
