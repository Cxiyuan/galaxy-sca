import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react"
import { Link } from "react-router-dom"
import {
  CircleCheckIcon,
  FileCodeIcon,
  ListChecksIcon,
  Loader2Icon,
  PlayIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ServerIcon,
  SquareIcon,
  TriangleAlertIcon,
  WrenchIcon,
  type LucideIcon,
} from "lucide-react"
import { toast } from "sonner"

import { useAuth } from "@/auth/auth-provider"
import { ErrorAlert } from "@/components/error-alert"
import { PageHeader } from "@/components/page-header"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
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
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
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
  ApiError,
  api,
  describeError,
  errorDetails,
  type ContainerStatus,
  type JobAction,
  type JobSummary,
} from "@/lib/api"
import { formatDateTime, formatNumber } from "@/lib/format"
import {
  containerHealthLabel,
  containerHealthTone,
  containerServiceLabel,
  containerStateLabel,
  containerStateTone,
  jobActionLabel,
} from "@/lib/labels"

interface ActionDefinition {
  action: JobAction
  label: string
  description: string
  icon: LucideIcon
  timeout: string
  confirm?: boolean
  destructive?: boolean
}

const actionDefinitions: ActionDefinition[] = [
  {
    action: "check",
    label: "主机预检",
    description: "检查主机环境、配置渲染与容器运行时是否就绪。",
    icon: CircleCheckIcon,
    timeout: "2 分钟",
  },
  {
    action: "render",
    label: "重新渲染",
    description: "重新生成引擎配置与 Compose 文件。",
    icon: FileCodeIcon,
    timeout: "2 分钟",
  },
  {
    action: "rules",
    label: "更新规则",
    description: "同步 Suricata 规则并重新加载。",
    icon: ListChecksIcon,
    timeout: "10 分钟",
    confirm: true,
  },
  {
    action: "prepare",
    label: "主机准备",
    description: "配置网卡、IRQ 亲和性与 offload，可能影响流量。",
    icon: WrenchIcon,
    timeout: "5 分钟",
    confirm: true,
    destructive: true,
  },
  {
    action: "up",
    label: "启动引擎",
    description: "启动 Zeek 与 Suricata 容器并等待健康检查。",
    icon: PlayIcon,
    timeout: "10 分钟",
  },
  {
    action: "restart",
    label: "重启引擎",
    description: "重启两个采集容器，采集会短暂中断。",
    icon: RotateCcwIcon,
    timeout: "10 分钟",
    confirm: true,
    destructive: true,
  },
  {
    action: "down",
    label: "停止引擎",
    description: "停止 Zeek 与 Suricata 容器，采集将完全中断。",
    icon: SquareIcon,
    timeout: "3 分钟",
    confirm: true,
    destructive: true,
  },
]

function MetaRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-sm break-all text-foreground">{children}</dd>
    </div>
  )
}

function ContainersSkeleton() {
  return (
    <div className="flex flex-col gap-2" aria-busy="true">
      {[0, 1, 2].map((row) => (
        <Skeleton key={row} className="h-10 w-full" />
      ))}
    </div>
  )
}

export function RuntimePage() {
  const { session } = useAuth()
  const [containers, setContainers] = useState<ContainerStatus[] | null>(null)
  const [containersError, setContainersError] = useState("")
  const [containersDetails, setContainersDetails] = useState<string[]>([])
  const [containersLoading, setContainersLoading] = useState(true)
  const [runningJob, setRunningJob] = useState<JobSummary | null>(null)
  const [jobsError, setJobsError] = useState("")
  const [pendingAction, setPendingAction] = useState<JobAction | null>(null)
  const [confirmAction, setConfirmAction] = useState<ActionDefinition | null>(null)
  const previousRunning = useRef<string | null>(null)

  const readOnly = session?.read_only ?? false
  const actionsEnabled = session?.actions_enabled ?? false
  const collectorAvailable = session?.collector_available ?? false

  const loadContainers = useCallback(async (silent = false) => {
    if (!silent) {
      setContainersLoading(true)
    }
    try {
      const result = await api.containers()
      setContainers(result.containers)
      setContainersError(result.error)
      setContainersDetails([])
    } catch (error) {
      setContainersError(describeError(error))
      setContainersDetails(errorDetails(error))
    } finally {
      if (!silent) {
        setContainersLoading(false)
      }
    }
  }, [])

  const loadJobs = useCallback(async () => {
    try {
      const result = await api.listJobs()
      setRunningJob(result.running)
      setJobsError("")
    } catch (error) {
      setJobsError(describeError(error))
    }
  }, [])

  useEffect(() => {
    void loadContainers()
    void loadJobs()
  }, [loadContainers, loadJobs])

  usePolling(loadJobs, 2000)

  useEffect(() => {
    const current = runningJob?.id ?? null
    if (previousRunning.current !== null && previousRunning.current !== current) {
      void loadContainers(true)
    }
    previousRunning.current = current
  }, [runningJob, loadContainers])

  const disabledReason = readOnly
    ? "管理服务处于只读模式，动作已禁用。"
    : !actionsEnabled
      ? "管理服务已禁用动作执行。"
      : !collectorAvailable
        ? "未找到 galaxy-collector 二进制，无法执行动作。"
        : runningJob
          ? `已有任务正在运行（${jobActionLabel(runningJob.action)}），请等待其结束。`
          : ""
  const actionsDisabled = Boolean(disabledReason) || pendingAction !== null

  const submitAction = async (definition: ActionDefinition) => {
    setPendingAction(definition.action)
    try {
      const result = await api.createJob(definition.action)
      setRunningJob(result.job)
      toast.success(`已提交「${definition.label}」任务`, {
        description: "任务开始执行，可在操作记录中查看输出。",
      })
      void loadJobs()
    } catch (error) {
      if (error instanceof ApiError) {
        switch (error.status) {
          case 409:
            toast.error("已有任务正在运行，请等待其结束。")
            void loadJobs()
            break
          case 403:
            toast.error(
              readOnly
                ? "只读模式下无法提交动作。"
                : "管理服务已禁用动作执行。"
            )
            break
          case 503:
            toast.error("Collector 不可用，无法执行动作。")
            break
          default:
            toast.error(describeError(error))
        }
      } else {
        toast.error(describeError(error))
      }
    } finally {
      setPendingAction(null)
    }
  }

  const handleAction = (definition: ActionDefinition) => {
    if (actionsDisabled) {
      return
    }
    if (definition.confirm) {
      setConfirmAction(definition)
      return
    }
    void submitAction(definition)
  }

  const containerRows = containers ?? []
  const actionCount = containerRows.filter((item) => item.state === "running").length

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="运行"
        description="查看容器状态，提交检查、准备、渲染与引擎生命周期动作。"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={readOnly ? "secondary" : "outline"}>
              {readOnly ? "只读模式" : "可写模式"}
            </Badge>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void loadContainers()}
              disabled={containersLoading}
            >
              <RefreshCwIcon
                data-icon="inline-start"
                className={containersLoading ? "animate-spin" : undefined}
              />
              刷新容器
            </Button>
          </div>
        }
      />

      {!collectorAvailable ? (
        <Alert variant="destructive">
          <TriangleAlertIcon />
          <AlertTitle>Collector 不可用</AlertTitle>
          <AlertDescription>
            未找到能力可用的 galaxy-collector 二进制，只读状态仍可查看，动作提交已禁用。
          </AlertDescription>
        </Alert>
      ) : null}

      {jobsError ? (
        <ErrorAlert
          title="任务状态不可用"
          message={jobsError}
          onRetry={() => void loadJobs()}
        />
      ) : null}

      {runningJob ? (
        <Alert>
          <Loader2Icon className="animate-spin" />
          <AlertTitle>任务正在运行</AlertTitle>
          <AlertDescription>
            <p>
              {jobActionLabel(runningJob.action)} · 开始于{" "}
              {formatDateTime(runningJob.started_at)} · ID {runningJob.id}
            </p>
            <Button asChild variant="outline" size="sm" className="mt-2">
              <Link to="/operations">查看任务详情</Link>
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_20rem]">
        <Card>
          <CardHeader>
            <CardTitle>容器</CardTitle>
            <CardDescription>当前 Compose 项目的 Zeek 与 Suricata 状态</CardDescription>
            <CardAction>
              <Badge variant="outline">
                {actionCount} / {containerRows.length} 运行中
              </Badge>
            </CardAction>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {containersError ? (
              <ErrorAlert
                title="容器状态不可用"
                message={containersError}
                details={containersDetails}
                onRetry={() => void loadContainers()}
                retrying={containersLoading}
              />
            ) : null}

            {containersLoading && containers === null ? (
              <ContainersSkeleton />
            ) : containerRows.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyMedia variant="icon">
                    <ServerIcon />
                  </EmptyMedia>
                  <EmptyTitle>尚未发现容器</EmptyTitle>
                  <EmptyDescription>
                    使用下方「启动引擎」动作创建 Zeek 与 Suricata 容器。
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
                  {containerRows.map((container) => (
                    <TableRow key={`${container.service}-${container.name}`}>
                      <TableCell>{containerServiceLabel(container.service)}</TableCell>
                      <TableCell
                        className="max-w-56 truncate font-mono text-xs"
                        title={container.name}
                      >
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
          <CardFooter className="text-xs text-muted-foreground">
            容器状态在手动刷新或动作结束后更新。
          </CardFooter>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>执行器</CardTitle>
            <CardDescription>动作通过 galaxy-collector 执行</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <dl className="flex flex-col gap-4">
              <MetaRow label="Collector 路径">
                <span className="font-mono text-xs">
                  {session?.collector_bin || "未找到"}
                </span>
              </MetaRow>
              <MetaRow label="配置路径">
                <span className="font-mono text-xs">{session?.config_path || "—"}</span>
              </MetaRow>
            </dl>
            <div className="flex flex-wrap gap-1">
              <Badge variant={collectorAvailable ? "outline" : "destructive"}>
                {collectorAvailable ? "Collector 可用" : "Collector 不可用"}
              </Badge>
              <Badge variant={actionsEnabled ? "outline" : "destructive"}>
                {actionsEnabled ? "动作已启用" : "动作已禁用"}
              </Badge>
              <Badge variant={readOnly ? "secondary" : "outline"}>
                {readOnly ? "只读" : "可写"}
              </Badge>
            </div>
          </CardContent>
          <CardFooter className="text-xs text-muted-foreground">
            任务串行执行，同一时刻只允许一个任务。
          </CardFooter>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>引擎动作</CardTitle>
          <CardDescription>
            动作在后台执行，单次超时 2–10 分钟，输出可在操作记录中查看。
          </CardDescription>
          <CardAction>
            {runningJob ? (
              <Badge variant="outline">
                运行中：{jobActionLabel(runningJob.action)}
              </Badge>
            ) : (
              <Badge variant="secondary">空闲</Badge>
            )}
          </CardAction>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {disabledReason ? (
            <Alert>
              <TriangleAlertIcon />
              <AlertTitle>动作不可用</AlertTitle>
              <AlertDescription>{disabledReason}</AlertDescription>
            </Alert>
          ) : null}

          <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
            {actionDefinitions.map((definition) => {
              const Icon = definition.icon
              return (
                <Button
                  key={definition.action}
                  variant="outline"
                  className="h-auto items-start justify-start gap-3 py-3 text-left whitespace-normal"
                  onClick={() => handleAction(definition)}
                  disabled={actionsDisabled}
                >
                  <Icon data-icon="inline-start" />
                  <span className="flex flex-1 flex-col gap-1">
                    <span className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium">{definition.label}</span>
                      <Badge variant="outline" className="font-normal">
                        {definition.timeout}
                      </Badge>
                    </span>
                    <span className="text-xs font-normal text-muted-foreground">
                      {definition.description}
                    </span>
                  </span>
                  {pendingAction === definition.action ? (
                    <Spinner data-icon="inline-end" className="ml-auto" />
                  ) : null}
                </Button>
              )
            })}
          </div>
        </CardContent>
        <CardFooter className="text-xs text-muted-foreground">
          危险动作会先弹出确认对话框；均为异步任务，提交后可关闭页面。
        </CardFooter>
      </Card>

      <AlertDialog
        open={confirmAction !== null}
        onOpenChange={(open) => {
          if (!open) {
            setConfirmAction(null)
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              确认{confirmAction ? confirmAction.label : "执行动作"}？
            </AlertDialogTitle>
            <AlertDialogDescription>
              {confirmAction?.description ?? "该动作会在传感器主机上执行。"}
              {confirmAction ? ` 超时时间 ${confirmAction.timeout}。` : ""}
              {confirmAction?.destructive ? " 此操作会中断采集流量。" : ""}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              variant={confirmAction?.destructive ? "destructive" : "default"}
              onClick={() => {
                if (confirmAction) {
                  void submitAction(confirmAction)
                }
              }}
            >
              确认执行
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
