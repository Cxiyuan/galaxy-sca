import { useCallback, useEffect, useState } from "react"
import {
  RefreshCwIcon,
  ScrollTextIcon,
  TriangleAlertIcon,
} from "lucide-react"

import { CopyButton } from "@/components/copy-button"
import { ErrorAlert } from "@/components/error-alert"
import { PageHeader } from "@/components/page-header"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import {
  Field,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import { usePolling } from "@/hooks/use-polling"
import {
  api,
  describeError,
  errorDetails,
  type LogService,
} from "@/lib/api"
import { formatTime } from "@/lib/format"
import { logServiceLabel } from "@/lib/labels"

const tailOptions = [100, 200, 500, 1000, 5000, 10000]

export function LogsPage() {
  const [service, setService] = useState<LogService>("zeek")
  const [tail, setTail] = useState(200)
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [content, setContent] = useState("")
  const [error, setError] = useState("")
  const [details, setDetails] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)

  const load = useCallback(
    async (silent: boolean) => {
      if (silent) {
        setRefreshing(true)
      } else {
        setLoading(true)
      }
      try {
        const result = await api.logs(service, tail)
        setContent(result.content)
        setError(result.error)
        setDetails([])
        setUpdatedAt(new Date())
      } catch (loadError) {
        setError(describeError(loadError))
        setDetails(errorDetails(loadError))
      } finally {
        if (silent) {
          setRefreshing(false)
        } else {
          setLoading(false)
        }
      }
    },
    [service, tail]
  )

  useEffect(() => {
    void load(false)
  }, [load])

  usePolling(() => load(true), autoRefresh ? 5000 : null)

  const handleServiceChange = (value: string) => {
    if (value === "zeek" || value === "suricata" || value === "rules-sync") {
      setService(value)
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="日志"
        description="查看 Zeek、Suricata 与规则同步的容器日志尾行。"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <CopyButton value={content} disabled={loading} />
            <Button
              variant="outline"
              size="sm"
              onClick={() => void load(false)}
              disabled={loading}
            >
              <RefreshCwIcon
                data-icon="inline-start"
                className={loading ? "animate-spin" : undefined}
              />
              刷新
            </Button>
          </div>
        }
      />

      <Card>
        <CardHeader>
          <CardTitle>{logServiceLabel(service)} 日志</CardTitle>
          <CardDescription>
            最后 {tail} 行{updatedAt ? ` · 更新于 ${formatTime(updatedAt)}` : ""}
            {refreshing ? " · 正在刷新…" : ""}
          </CardDescription>
          <CardAction>
            <Badge variant={autoRefresh ? "default" : "outline"}>
              {autoRefresh ? "自动刷新中" : "手动刷新"}
            </Badge>
          </CardAction>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <FieldGroup className="flex-row flex-wrap items-end gap-3">
            <Field className="w-full sm:w-44">
              <FieldLabel htmlFor="log-service">服务</FieldLabel>
              <Select value={service} onValueChange={handleServiceChange}>
                <SelectTrigger id="log-service" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="zeek">Zeek</SelectItem>
                    <SelectItem value="suricata">Suricata</SelectItem>
                    <SelectItem value="rules-sync">规则同步</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>

            <Field className="w-full sm:w-36">
              <FieldLabel htmlFor="log-tail">行数</FieldLabel>
              <Select
                value={String(tail)}
                onValueChange={(value) => setTail(Number(value))}
              >
                <SelectTrigger id="log-tail" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {tailOptions.map((option) => (
                      <SelectItem key={option} value={String(option)}>
                        {option} 行
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>

            <Field orientation="horizontal" className="w-auto pb-2">
              <Switch
                id="log-auto-refresh"
                checked={autoRefresh}
                onCheckedChange={setAutoRefresh}
              />
              <FieldLabel htmlFor="log-auto-refresh">自动刷新（5 秒）</FieldLabel>
            </Field>
          </FieldGroup>

          {error ? (
            <ErrorAlert
              title="日志读取失败"
              message={error}
              details={details}
              onRetry={() => void load(false)}
              retrying={loading}
            />
          ) : null}

          {loading ? (
            <Skeleton className="h-[50vh] w-full" aria-busy="true" />
          ) : content ? (
            <pre className="max-h-[60vh] min-h-64 overflow-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">
              {content}
            </pre>
          ) : error ? null : (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <ScrollTextIcon />
                </EmptyMedia>
                <EmptyTitle>暂无日志输出</EmptyTitle>
                <EmptyDescription>
                  {logServiceLabel(service)} 当前没有可显示的日志内容。
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          )}

          {error && content ? (
            <Alert>
              <TriangleAlertIcon />
              <AlertTitle>显示的是上次成功读取的内容</AlertTitle>
              <AlertDescription>
                最近一次刷新失败，最新日志可能尚未显示。
              </AlertDescription>
            </Alert>
          ) : null}
        </CardContent>
        <CardFooter className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
          <span>日志来自容器标准输出，最多 10000 行。</span>
          <span>
            {autoRefresh
              ? "每 5 秒自动刷新，页面隐藏时暂停。"
              : "自动刷新已关闭。"}
          </span>
        </CardFooter>
      </Card>
    </div>
  )
}
