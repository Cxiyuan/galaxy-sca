import { useCallback, useEffect, useState, type ReactNode } from "react"
import { Link } from "react-router-dom"
import {
  CircleCheckIcon,
  HistoryIcon,
  Loader2Icon,
  NetworkIcon,
  RefreshCwIcon,
  ScrollTextIcon,
  ServerIcon,
  SlidersHorizontalIcon,
  TriangleAlertIcon,
} from "lucide-react"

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
import { Progress } from "@/components/ui/progress"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { usePolling } from "@/hooks/use-polling"
import {
  api,
  describeError,
  errorDetails,
  type ConfigSummary,
  type ContainerStatus,
  type HealthReport,
  type Overview,
  type SuricataReport,
  type ZeekReport,
} from "@/lib/api"
import { formatDateTime, formatNumber, formatPercent, formatTime } from "@/lib/format"
import {
  containerHealthLabel,
  containerHealthTone,
  containerServiceLabel,
  containerStateLabel,
  containerStateTone,
  jobActionLabel,
  type BadgeTone,
} from "@/lib/labels"

interface BadgeState {
  label: string
  tone: BadgeTone
}

function healthBadgeState(report: HealthReport | null): BadgeState {
  if (!report) {
    return { label: "未知", tone: "outline" }
  }
  return report.healthy
    ? { label: "正常", tone: "default" }
    : { label: "异常", tone: "destructive" }
}

function zeekBadgeState(
  zeek: ZeekReport | null,
  summary: ConfigSummary | null
): BadgeState {
  if (!zeek || !zeek.available) {
    return { label: "不可用", tone: "outline" }
  }
  if (summary && zeek.percent_lost > summary.capture_loss_crit_pct) {
    return { label: "超过严重阈值", tone: "destructive" }
  }
  if (summary && zeek.percent_lost > summary.capture_loss_warn_pct) {
    return { label: "超过预警阈值", tone: "secondary" }
  }
  return { label: "正常", tone: "default" }
}

function suricataBadgeState(suricata: SuricataReport | null): BadgeState {
  if (!suricata || !suricata.available) {
    return { label: "不可用", tone: "outline" }
  }
  return suricata.kernel_drops > 0
    ? { label: "存在累计丢包", tone: "destructive" }
    : { label: "无丢包", tone: "default" }
}

function SummaryItem({
  label,
  value,
  mono = false,
}: {
  label: string
  value: ReactNode
  mono?: boolean
}) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd
        className={
          mono
            ? "truncate font-mono text-xs text-foreground"
            : "text-sm font-medium break-words text-foreground"
        }
        title={typeof value === "string" ? value : undefined}
      >
        {value}
      </dd>
    </div>
  )
}

function OverviewSkeleton() {
  return (
    <div className="flex flex-col gap-6" aria-busy="true">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((item) => (
          <Card key={item}>
            <CardHeader>
              <Skeleton className="h-4 w-24" />
              <Skeleton className="h-8 w-20" />
            </CardHeader>
            <CardContent>
              <Skeleton className="h-4 w-full" />
            </CardContent>
          </Card>
        ))}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        {[0, 1].map((item) => (
          <Card key={item}>
            <CardHeader>
              <Skeleton className="h-5 w-32" />
              <Skeleton className="h-4 w-48" />
            </CardHeader>
            <CardContent>
              <Skeleton className="h-44 w-full" />
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  )
}

function ContainerBadges({ containers }: { containers: ContainerStatus[] }) {
  return (
    <div className="flex flex-wrap gap-1">
      {containers.map((container) => (
        <Badge key={`${container.service}-${container.name}`} variant={containerStateTone(container.state)}>
          {containerServiceLabel(container.service)} {containerStateLabel(container.state)}
        </Badge>
      ))}
    </div>
  )
}

export function OverviewPage() {
  const [data, setData] = useState<Overview | null>(null)
  const [error, setError] = useState("")
  const [details, setDetails] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)

  const load = useCallback(async (silent: boolean) => {
    if (silent) {
      setRefreshing(true)
    } else {
      setLoading(true)
    }
    try {
      const result = await api.overview()
      setData(result)
      setError("")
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
  }, [])

  useEffect(() => {
    void load(false)
  }, [load])

  usePolling(() => load(true), 10000)

  const report = data?.status ?? null
  const summary = data?.config_summary ?? null
  const zeek = report?.zeek ?? null
  const suricata = report?.suricata ?? null
  const containers = data?.containers ?? []
  const runningContainers = containers.filter((item) => item.state === "running").length
  const problemContainers = containers.filter(
    (item) => item.health === "unhealthy" || item.state === "exited" || item.state === "dead"
  ).length
  const nicDrops = report
    ? Object.entries(report.nic.drops).sort((left, right) => right[1] - left[1])
    : []
  const lossProgress =
    report && summary && summary.capture_loss_crit_pct > 0 && report.zeek.available
      ? Math.min(100, Math.round((report.zeek.percent_lost / summary.capture_loss_crit_pct) * 100))
      : 0

  const healthBadge = healthBadgeState(report)
  const zeekBadge = zeekBadgeState(zeek, summary)
  const suricataBadge = suricataBadgeState(suricata)

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="总览"
        description="传感器运行状态、健康指标与配置摘要。"
        actions={
          <div className="flex items-center gap-2">
            <span className="hidden text-xs text-muted-foreground sm:inline">
              每 10 秒自动刷新
              {updatedAt ? ` · 更新于 ${formatTime(updatedAt)}` : ""}
            </span>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void load(true)}
              disabled={refreshing}
            >
              <RefreshCwIcon
                data-icon="inline-start"
                className={refreshing ? "animate-spin" : undefined}
              />
              刷新
            </Button>
          </div>
        }
      />

      {error ? (
        <ErrorAlert
          title="刷新失败"
          message={error}
          details={details}
          onRetry={() => void load(true)}
          retrying={refreshing}
        />
      ) : null}

      {loading && !data ? <OverviewSkeleton /> : null}

      {data ? (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Card>
              <CardHeader>
                <CardTitle>传感器健康</CardTitle>
                <CardDescription>Zeek、Suricata 与监听网卡</CardDescription>
                <CardAction>
                  <Badge variant={healthBadge.tone}>{healthBadge.label}</Badge>
                </CardAction>
              </CardHeader>
              <CardContent className="flex flex-col gap-2">
                <div className="text-3xl font-semibold tracking-tight">
                  {report ? (report.healthy ? "正常" : "异常") : "未知"}
                </div>
                <p className="text-sm text-muted-foreground">
                  {report
                    ? report.healthy
                      ? "所有健康检查通过。"
                      : `${report.problems.length} 个问题 · ${report.errors.length} 个采集错误`
                    : data.status_error || "状态数据暂不可用。"}
                </p>
              </CardContent>
              <CardFooter className="mt-auto text-xs text-muted-foreground">
                采样时间 {formatDateTime(report?.timestamp)}
              </CardFooter>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Zeek 丢包率</CardTitle>
                <CardDescription>最近 capture_loss 记录</CardDescription>
                <CardAction>
                  <Badge variant={zeekBadge.tone}>{zeekBadge.label}</Badge>
                </CardAction>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <div className="text-3xl font-semibold tracking-tight">
                  {formatPercent(zeek?.percent_lost)}
                </div>
                <Progress value={lossProgress} aria-label="Zeek 丢包率相对严重阈值" />
                <p className="text-sm text-muted-foreground">
                  预警 {formatPercent(summary?.capture_loss_warn_pct)} · 严重{" "}
                  {formatPercent(summary?.capture_loss_crit_pct)}
                </p>
              </CardContent>
              <CardFooter className="mt-auto text-xs text-muted-foreground">
                {zeek?.available
                  ? `Gaps ${formatNumber(zeek.gaps)} · Acks ${formatNumber(zeek.acks)}`
                  : zeek?.err || "Zeek 状态不可用"}
              </CardFooter>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Suricata 丢包</CardTitle>
                <CardDescription>自启动以来累计内核丢包</CardDescription>
                <CardAction>
                  <Badge variant={suricataBadge.tone}>{suricataBadge.label}</Badge>
                </CardAction>
              </CardHeader>
              <CardContent className="flex flex-col gap-2">
                <div className="text-3xl font-semibold tracking-tight">
                  {formatNumber(suricata?.kernel_drops)}
                </div>
                <p className="text-sm text-muted-foreground">
                  内核包数 {formatNumber(suricata?.kernel_packets)}
                </p>
              </CardContent>
              <CardFooter className="mt-auto text-xs text-muted-foreground">
                截断包 {formatNumber(suricata?.trunc_pkt)} · 重组缺口{" "}
                {formatNumber(suricata?.reassembly_gaps)}
              </CardFooter>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>容器状态</CardTitle>
                <CardDescription>Zeek 与 Suricata 容器</CardDescription>
                <CardAction>
                  <Badge variant={problemContainers > 0 ? "destructive" : "outline"}>
                    {problemContainers > 0 ? `${problemContainers} 个异常` : "运行正常"}
                  </Badge>
                </CardAction>
              </CardHeader>
              <CardContent className="flex flex-col gap-2">
                <div className="text-3xl font-semibold tracking-tight">
                  {runningContainers}
                  <span className="text-base font-normal text-muted-foreground">
                    {" "}
                    / {containers.length} 运行中
                  </span>
                </div>
                <p className="text-sm text-muted-foreground">
                  {data.containers_error
                    ? data.containers_error
                    : containers.length === 0
                      ? "尚未发现容器。"
                      : problemContainers > 0
                        ? "存在退出或健康异常的容器。"
                        : "所有容器运行正常。"}
                </p>
              </CardContent>
              <CardFooter className="mt-auto">
                {containers.length > 0 ? (
                  <ContainerBadges containers={containers} />
                ) : (
                  <span className="text-xs text-muted-foreground">无容器数据</span>
                )}
              </CardFooter>
            </Card>
          </div>

          {!data.config_valid ? (
            <Alert variant="destructive">
              <TriangleAlertIcon />
              <AlertTitle>配置无效</AlertTitle>
              <AlertDescription>
                <p>{data.config_error || "collector.yaml 未通过校验。"}</p>
                <Button asChild variant="outline" size="sm" className="mt-2">
                  <Link to="/config">前往配置页面</Link>
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}

          {report && report.problems.length > 0 ? (
            <Alert>
              <TriangleAlertIcon />
              <AlertTitle>健康检查发现问题</AlertTitle>
              <AlertDescription>
                <ul className="flex list-disc flex-col gap-1 pl-4">
                  {report.problems.map((problem) => (
                    <li key={problem}>{problem}</li>
                  ))}
                </ul>
              </AlertDescription>
            </Alert>
          ) : null}

          {report && report.errors.length > 0 ? (
            <Alert variant="destructive">
              <TriangleAlertIcon />
              <AlertTitle>采集错误</AlertTitle>
              <AlertDescription>
                <ul className="flex list-disc flex-col gap-1 pl-4">
                  {report.errors.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              </AlertDescription>
            </Alert>
          ) : null}

          {report && report.healthy === false && report.problems.length === 0 && report.errors.length === 0 ? (
            <Alert variant="destructive">
              <TriangleAlertIcon />
              <AlertTitle>传感器不健康</AlertTitle>
              <AlertDescription>
                健康检查未通过，请查看 Zeek、Suricata 与网卡采集状态。
              </AlertDescription>
            </Alert>
          ) : null}

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>传感器配置</CardTitle>
                <CardDescription className="break-all">{data.config_path}</CardDescription>
                <CardAction>
                  <Badge variant={data.config_valid ? "default" : "destructive"}>
                    {data.config_valid ? "配置有效" : "配置无效"}
                  </Badge>
                </CardAction>
              </CardHeader>
              <CardContent>
                {summary ? (
                  <dl className="grid gap-4 sm:grid-cols-2">
                    <SummaryItem label="传感器名称" value={summary.sensor_name || "—"} />
                    <SummaryItem label="监听网卡" value={summary.monitor_interface || "—"} />
                    <SummaryItem label="管理网卡" value={summary.management_interface || "—"} />
                    <SummaryItem label="MTU" value={formatNumber(summary.mtu)} />
                    <SummaryItem label="Workers" value={formatNumber(summary.workers)} />
                    <SummaryItem
                      label="Fanout ID（Zeek / Suricata）"
                      value={`${formatNumber(summary.zeek_fanout_id)} / ${formatNumber(summary.suricata_fanout_id)}`}
                    />
                    <SummaryItem
                      label="丢包预警 / 严重"
                      value={`${formatPercent(summary.capture_loss_warn_pct)} / ${formatPercent(
                        summary.capture_loss_crit_pct
                      )}`}
                    />
                    <SummaryItem label="Zeek 镜像" value={summary.zeek_image || "—"} mono />
                    <SummaryItem
                      label="Suricata 镜像"
                      value={summary.suricata_image || "—"}
                      mono
                    />
                  </dl>
                ) : (
                  <div className="flex flex-col gap-1 text-sm text-muted-foreground">
                    <p>配置摘要不可用。</p>
                    {data.config_error ? (
                      <p className="text-destructive">{data.config_error}</p>
                    ) : null}
                  </div>
                )}
              </CardContent>
              <CardFooter className="mt-auto text-xs text-muted-foreground">
                状态目录 {summary?.state_dir || "—"} · 日志根目录 {summary?.log_root || "—"}
              </CardFooter>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>NIC 丢包计数</CardTitle>
                <CardDescription>
                  {report?.nic.interface
                    ? `监听网卡 ${report.nic.interface}（累计值）`
                    : "监听网卡 ethtool 统计"}
                </CardDescription>
                <CardAction>
                  <Badge variant="outline">{nicDrops.length} 个计数器</Badge>
                </CardAction>
              </CardHeader>
              <CardContent>
                {!report ? (
                  <Empty>
                    <EmptyHeader>
                      <EmptyMedia variant="icon">
                        <NetworkIcon />
                      </EmptyMedia>
                      <EmptyTitle>状态不可用</EmptyTitle>
                      <EmptyDescription>
                        {data.status_error || "无法读取网卡统计。"}
                      </EmptyDescription>
                    </EmptyHeader>
                  </Empty>
                ) : report.nic.err ? (
                  <Alert variant="destructive">
                    <TriangleAlertIcon />
                    <AlertTitle>网卡统计读取失败</AlertTitle>
                    <AlertDescription>{report.nic.err}</AlertDescription>
                  </Alert>
                ) : nicDrops.length === 0 ? (
                  <Empty>
                    <EmptyHeader>
                      <EmptyMedia variant="icon">
                        <NetworkIcon />
                      </EmptyMedia>
                      <EmptyTitle>暂无丢包计数</EmptyTitle>
                      <EmptyDescription>
                        当前网卡没有报告丢弃类计数器。
                      </EmptyDescription>
                    </EmptyHeader>
                  </Empty>
                ) : (
                  <div className="max-h-72 overflow-y-auto rounded-md border">
                    <Table>
                      <TableHeader className="sticky top-0 bg-card">
                        <TableRow>
                          <TableHead>计数器</TableHead>
                          <TableHead className="text-right">次数</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {nicDrops.map(([name, value]) => (
                          <TableRow key={name}>
                            <TableCell className="font-mono text-xs">{name}</TableCell>
                            <TableCell className="text-right tabular-nums">
                              {formatNumber(value)}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </CardContent>
              <CardFooter className="mt-auto text-xs text-muted-foreground">
                计数器为自网卡或驱动初始化以来的累计值。
              </CardFooter>
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>容器明细</CardTitle>
                <CardDescription>Compose 项目中的 Zeek 与 Suricata</CardDescription>
                <CardAction>
                  <Badge variant="outline">{containers.length} 个容器</Badge>
                </CardAction>
              </CardHeader>
              <CardContent>
                {data.containers_error ? (
                  <Alert variant="destructive">
                    <TriangleAlertIcon />
                    <AlertTitle>容器状态不可用</AlertTitle>
                    <AlertDescription>{data.containers_error}</AlertDescription>
                  </Alert>
                ) : data.containers === null ? (
                  <Empty>
                    <EmptyHeader>
                      <EmptyMedia variant="icon">
                        <ServerIcon />
                      </EmptyMedia>
                      <EmptyTitle>容器数据不可用</EmptyTitle>
                      <EmptyDescription>管理服务未返回容器列表。</EmptyDescription>
                    </EmptyHeader>
                  </Empty>
                ) : containers.length === 0 ? (
                  <Empty>
                    <EmptyHeader>
                      <EmptyMedia variant="icon">
                        <ServerIcon />
                      </EmptyMedia>
                      <EmptyTitle>尚未发现容器</EmptyTitle>
                      <EmptyDescription>
                        使用运行页面的「启动引擎」创建容器。
                      </EmptyDescription>
                    </EmptyHeader>
                  </Empty>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>服务</TableHead>
                        <TableHead>容器名</TableHead>
                        <TableHead>状态</TableHead>
                        <TableHead>健康</TableHead>
                        <TableHead className="text-right">退出码</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {containers.map((container) => (
                        <TableRow key={`${container.service}-${container.name}`}>
                          <TableCell>{containerServiceLabel(container.service)}</TableCell>
                          <TableCell className="max-w-56 truncate font-mono text-xs" title={container.name}>
                            {container.name || "—"}
                          </TableCell>
                          <TableCell>
                            <Badge variant={containerStateTone(container.state)}>
                              {containerStateLabel(container.state)}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge variant={containerHealthTone(container.health)}>
                              {containerHealthLabel(container.health)}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-right tabular-nums">
                            {formatNumber(container.exit_code)}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>快捷操作</CardTitle>
                <CardDescription>常用管理入口与运行中任务</CardDescription>
                <CardAction>
                  <div className="flex flex-wrap justify-end gap-1">
                    <Badge variant={data.read_only ? "secondary" : "outline"}>
                      {data.read_only ? "只读模式" : "可写模式"}
                    </Badge>
                    <Badge variant={data.actions_enabled ? "outline" : "destructive"}>
                      {data.actions_enabled ? "动作可用" : "动作禁用"}
                    </Badge>
                  </div>
                </CardAction>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                {data.running_job ? (
                  <Alert>
                    <Loader2Icon className="animate-spin" />
                    <AlertTitle>任务正在运行</AlertTitle>
                    <AlertDescription>
                      <p>
                        {jobActionLabel(data.running_job.action)} · 开始于{" "}
                        {formatDateTime(data.running_job.started_at)}
                      </p>
                      <Button asChild variant="outline" size="sm" className="mt-2">
                        <Link to="/operations">查看任务</Link>
                      </Button>
                    </AlertDescription>
                  </Alert>
                ) : (
                  <Alert>
                    <CircleCheckIcon />
                    <AlertTitle>当前没有运行中的任务</AlertTitle>
                    <AlertDescription>
                      动作任务会串行执行，可在运行页面提交。
                    </AlertDescription>
                  </Alert>
                )}

                <div className="grid gap-2 sm:grid-cols-2">
                  <Button
                    asChild
                    variant="outline"
                    className="h-auto w-full justify-start gap-3 py-3 text-left whitespace-normal"
                  >
                    <Link to="/runtime">
                      <ServerIcon data-icon="inline-start" />
                      <span className="flex flex-col gap-0.5">
                        <span className="text-sm font-medium">运行管理</span>
                        <span className="text-xs font-normal text-muted-foreground">
                          容器与动作任务
                        </span>
                      </span>
                    </Link>
                  </Button>
                  <Button
                    asChild
                    variant="outline"
                    className="h-auto w-full justify-start gap-3 py-3 text-left whitespace-normal"
                  >
                    <Link to="/logs">
                      <ScrollTextIcon data-icon="inline-start" />
                      <span className="flex flex-col gap-0.5">
                        <span className="text-sm font-medium">查看日志</span>
                        <span className="text-xs font-normal text-muted-foreground">
                          Zeek、Suricata、规则同步
                        </span>
                      </span>
                    </Link>
                  </Button>
                  <Button
                    asChild
                    variant="outline"
                    className="h-auto w-full justify-start gap-3 py-3 text-left whitespace-normal"
                  >
                    <Link to="/config">
                      <SlidersHorizontalIcon data-icon="inline-start" />
                      <span className="flex flex-col gap-0.5">
                        <span className="text-sm font-medium">编辑配置</span>
                        <span className="text-xs font-normal text-muted-foreground">
                          collector.yaml
                        </span>
                      </span>
                    </Link>
                  </Button>
                  <Button
                    asChild
                    variant="outline"
                    className="h-auto w-full justify-start gap-3 py-3 text-left whitespace-normal"
                  >
                    <Link to="/operations">
                      <HistoryIcon data-icon="inline-start" />
                      <span className="flex flex-col gap-0.5">
                        <span className="text-sm font-medium">操作记录</span>
                        <span className="text-xs font-normal text-muted-foreground">
                          任务状态与输出
                        </span>
                      </span>
                    </Link>
                  </Button>
                </div>
              </CardContent>
              <CardFooter className="mt-auto text-xs text-muted-foreground">
                配置路径 {data.config_path || "—"} · 页面数据更新于{" "}
                {formatTime(updatedAt)}
              </CardFooter>
            </Card>
          </div>
        </>
      ) : null}
    </div>
  )
}
