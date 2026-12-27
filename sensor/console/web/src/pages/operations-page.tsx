import { useCallback, useEffect, useRef, useState, type ReactNode } from "react"
import { Link } from "react-router-dom"
import {
  EyeIcon,
  FileTextIcon,
  HistoryIcon,
  RefreshCwIcon,
  TriangleAlertIcon,
  XIcon,
} from "lucide-react"
import { toast } from "sonner"

import { CopyButton } from "@/components/copy-button"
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
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import { Separator } from "@/components/ui/separator"
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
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
  api,
  describeError,
  errorDetails,
  type Job,
  type JobSummary,
} from "@/lib/api"
import {
  formatDateTime,
  formatDuration,
  formatNumber,
  formatTime,
} from "@/lib/format"
import {
  jobActionLabel,
  jobStatusLabel,
  jobStatusTone,
} from "@/lib/labels"

type LoadMode = "initial" | "manual" | "silent"

function DetailItem({
  label,
  children,
}: {
  label: string
  children: ReactNode
}) {
  return (
    <div className="flex flex-col gap-1">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-sm break-all text-foreground">{children}</dd>
    </div>
  )
}

export function OperationsPage() {
  const [jobs, setJobs] = useState<JobSummary[] | null>(null)
  const [running, setRunning] = useState<JobSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [listError, setListError] = useState("")
  const [listDetails, setListDetails] = useState<string[]>([])
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)

  const [detailId, setDetailId] = useState<string | null>(null)
  const [detail, setDetail] = useState<Job | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailError, setDetailError] = useState("")

  const [cancelTarget, setCancelTarget] = useState<JobSummary | null>(null)
  const [cancelingId, setCancelingId] = useState<string | null>(null)
  const activeDetailId = useRef<string | null>(null)

  const loadJobs = useCallback(async (mode: LoadMode) => {
    if (mode === "initial") {
      setLoading(true)
    }
    if (mode === "manual") {
      setRefreshing(true)
    }
    try {
      const result = await api.listJobs()
      setJobs(result.jobs)
      setRunning(result.running)
      setListError("")
      setListDetails([])
      setUpdatedAt(new Date())
    } catch (error) {
      setListError(describeError(error))
      setListDetails(errorDetails(error))
    } finally {
      if (mode === "initial") {
        setLoading(false)
      }
      if (mode === "manual") {
        setRefreshing(false)
      }
    }
  }, [])

  const loadDetail = useCallback(async (id: string, silent = false) => {
    if (!silent) {
      setDetailLoading(true)
    }
    try {
      const result = await api.getJob(id)
      if (activeDetailId.current !== id) {
        return
      }
      setDetail(result.job)
      setDetailError("")
    } catch (error) {
      if (activeDetailId.current === id) {
        setDetailError(describeError(error))
      }
    } finally {
      if (!silent && activeDetailId.current === id) {
        setDetailLoading(false)
      }
    }
  }, [])

  useEffect(() => {
    void loadJobs("initial")
  }, [loadJobs])

  usePolling(() => loadJobs("silent"), 2000)

  usePolling(
    () => {
      if (detailId) {
        void loadDetail(detailId, true)
      }
    },
    detailId && detail?.status === "running" ? 2000 : null
  )

  const openDetail = (job: JobSummary) => {
    activeDetailId.current = job.id
    setDetailId(job.id)
    setDetail(null)
    setDetailError("")
    void loadDetail(job.id)
  }

  const handleSheetOpenChange = (open: boolean) => {
    if (!open) {
      activeDetailId.current = null
      setDetailId(null)
      setDetail(null)
      setDetailError("")
    }
  }

  const handleCancel = async () => {
    if (!cancelTarget) {
      return
    }
    const target = cancelTarget
    setCancelingId(target.id)
    try {
      await api.cancelJob(target.id)
      toast.success("取消请求已提交", {
        description: `任务 ${target.id} 将被终止并标记为已取消。`,
      })
      void loadJobs("silent")
      if (detailId === target.id) {
        void loadDetail(target.id, true)
      }
    } catch (error) {
      toast.error(describeError(error))
    } finally {
      setCancelingId(null)
      setCancelTarget(null)
    }
  }

  const jobList = jobs ?? []
  const succeededCount = jobList.filter((job) => job.status === "succeeded").length
  const failedCount = jobList.filter((job) => job.status === "failed").length
  const hasRunning = running !== null

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="操作记录"
        description="最近 50 条采集器动作任务，运行中状态每 2 秒自动刷新。"
        actions={
          <div className="flex items-center gap-2">
            <span className="hidden text-xs text-muted-foreground sm:inline">
              {updatedAt ? `更新于 ${formatTime(updatedAt)}` : "尚未同步"}
            </span>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void loadJobs("manual")}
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

      {listError ? (
        <ErrorAlert
          title="任务列表不可用"
          message={listError}
          details={listDetails}
          onRetry={() => void loadJobs("manual")}
          retrying={refreshing}
        />
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>任务列表</CardTitle>
          <CardDescription>
            共 {jobList.length} 条 · 成功 {succeededCount} · 失败 {failedCount}
          </CardDescription>
          <CardAction>
            <Badge variant={hasRunning ? "outline" : "secondary"}>
              {running ? `运行中：${jobActionLabel(running.action)}` : "空闲"}
            </Badge>
          </CardAction>
        </CardHeader>
        <CardContent>
          {loading && jobs === null ? (
            <div className="flex flex-col gap-2" aria-busy="true">
              {[0, 1, 2, 3, 4].map((row) => (
                <Skeleton key={row} className="h-10 w-full" />
              ))}
            </div>
          ) : jobs === null ? (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <HistoryIcon />
                </EmptyMedia>
                <EmptyTitle>任务列表不可用</EmptyTitle>
                <EmptyDescription>
                  {listError || "管理服务未返回任务数据。"}
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : jobList.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <HistoryIcon />
                </EmptyMedia>
                <EmptyTitle>暂无操作记录</EmptyTitle>
                <EmptyDescription>
                  提交检查、渲染或引擎生命周期动作后会显示在这里。
                </EmptyDescription>
              </EmptyHeader>
              <EmptyContent>
                <Button asChild variant="outline" size="sm">
                  <Link to="/runtime">前往运行页面</Link>
                </Button>
              </EmptyContent>
            </Empty>
          ) : (
            <Table className="min-w-[880px]">
              <TableHeader>
                <TableRow>
                  <TableHead>任务 ID</TableHead>
                  <TableHead>动作</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>开始时间</TableHead>
                  <TableHead>耗时</TableHead>
                  <TableHead className="text-right">退出码</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {jobList.map((job) => (
                  <TableRow key={job.id}>
                    <TableCell
                      className="max-w-48 truncate font-mono text-xs"
                      title={job.id}
                    >
                      {job.id}
                    </TableCell>
                    <TableCell>{jobActionLabel(job.action)}</TableCell>
                    <TableCell>
                      <Badge variant={jobStatusTone(job.status)}>
                        {job.status === "running" ? (
                          <Spinner aria-label="运行中" />
                        ) : null}
                        {jobStatusLabel(job.status)}
                      </Badge>
                    </TableCell>
                    <TableCell>{formatDateTime(job.started_at)}</TableCell>
                    <TableCell className="tabular-nums">
                      {formatDuration(job.started_at, job.finished_at)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {job.exit_code === null ? "—" : formatNumber(job.exit_code)}
                    </TableCell>
                    <TableCell>
                      <div className="flex justify-end gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => openDetail(job)}
                        >
                          <EyeIcon data-icon="inline-start" />
                          详情
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setCancelTarget(job)}
                          disabled={
                            job.status !== "running" || cancelingId === job.id
                          }
                        >
                          <XIcon data-icon="inline-start" />
                          取消
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
        <CardFooter className="text-xs text-muted-foreground">
          任务串行执行，输出最多保留 1 MiB；列表每 2 秒刷新一次。
        </CardFooter>
      </Card>

      <Sheet open={detailId !== null} onOpenChange={handleSheetOpenChange}>
        <SheetContent className="w-full sm:max-w-xl">
          <SheetHeader>
            <SheetTitle>任务详情</SheetTitle>
            <SheetDescription className="break-all font-mono text-xs">
              {detailId}
            </SheetDescription>
          </SheetHeader>

          <div className="flex flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4">
            {detailLoading ? (
              <div className="flex flex-col gap-3" aria-busy="true">
                <Skeleton className="h-8 w-48" />
                <Skeleton className="h-24 w-full" />
                <Skeleton className="h-40 w-full" />
              </div>
            ) : detailError ? (
              <ErrorAlert
                title="任务详情加载失败"
                message={detailError}
                onRetry={() => {
                  if (detailId) {
                    void loadDetail(detailId)
                  }
                }}
              />
            ) : detail ? (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={jobStatusTone(detail.status)}>
                    {detail.status === "running" ? (
                      <Spinner aria-label="运行中" />
                    ) : null}
                    {jobStatusLabel(detail.status)}
                  </Badge>
                  <Badge variant="outline">{jobActionLabel(detail.action)}</Badge>
                  {detail.exit_code !== null ? (
                    <Badge variant="outline">
                      退出码 {formatNumber(detail.exit_code)}
                    </Badge>
                  ) : null}
                </div>

                <dl className="grid grid-cols-2 gap-4">
                  <DetailItem label="开始时间">
                    {formatDateTime(detail.started_at)}
                  </DetailItem>
                  <DetailItem label="结束时间">
                    {formatDateTime(detail.finished_at)}
                  </DetailItem>
                  <DetailItem label="耗时">
                    {formatDuration(detail.started_at, detail.finished_at)}
                  </DetailItem>
                  <DetailItem label="退出码">
                    {detail.exit_code === null
                      ? "—"
                      : formatNumber(detail.exit_code)}
                  </DetailItem>
                </dl>

                <Separator />

                {detail.error ? (
                  <Alert variant="destructive">
                    <TriangleAlertIcon />
                    <AlertTitle>任务错误</AlertTitle>
                    <AlertDescription>{detail.error}</AlertDescription>
                  </Alert>
                ) : null}

                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-sm font-medium">任务输出</h3>
                  <CopyButton value={detail.output} label="复制输出" />
                </div>

                {detail.output ? (
                  <pre className="max-h-96 overflow-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">
                    {detail.output}
                  </pre>
                ) : (
                  <Empty>
                    <EmptyHeader>
                      <EmptyMedia variant="icon">
                        <FileTextIcon />
                      </EmptyMedia>
                      <EmptyTitle>暂无输出</EmptyTitle>
                      <EmptyDescription>
                        任务尚未产生标准输出或标准错误内容。
                      </EmptyDescription>
                    </EmptyHeader>
                  </Empty>
                )}
              </>
            ) : null}
          </div>

          <SheetFooter className="flex-row justify-end">
            <SheetClose asChild>
              <Button variant="outline">关闭</Button>
            </SheetClose>
            {detail && detail.status === "running" ? (
              <Button
                variant="destructive"
                onClick={() => setCancelTarget(detail)}
                disabled={cancelingId === detail.id}
              >
                <XIcon data-icon="inline-start" />
                取消任务
              </Button>
            ) : null}
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <AlertDialog
        open={cancelTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setCancelTarget(null)
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>取消任务？</AlertDialogTitle>
            <AlertDialogDescription>
              将终止任务 {cancelTarget?.id ?? ""}（
              {cancelTarget ? jobActionLabel(cancelTarget.action) : "动作"}），状态标记为已取消。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={cancelTarget !== null && cancelingId === cancelTarget.id}>
              返回
            </AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => void handleCancel()}
            >
              确认取消
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
