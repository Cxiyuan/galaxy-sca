import {
  useCallback,
  useEffect,
  useState,
  type ChangeEvent,
  type ReactNode,
} from "react"
import {
  CircleCheckIcon,
  EyeIcon,
  FileCodeIcon,
  InfoIcon,
  LockIcon,
  RefreshCwIcon,
  SaveIcon,
  TriangleAlertIcon,
} from "lucide-react"
import { toast } from "sonner"

import { useAuth } from "@/auth/auth-provider"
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
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"
import {
  Field,
  FieldDescription,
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
import { Separator } from "@/components/ui/separator"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Textarea } from "@/components/ui/textarea"
import {
  ApiError,
  api,
  describeError,
  errorDetails,
  type ConfigResponse,
  type RenderResponse,
  type ValidateResponse,
} from "@/lib/api"
import { formatDateTime, formatFileMode } from "@/lib/format"

function InfoRow({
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

function ConfigSkeleton() {
  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_20rem]" aria-busy="true">
      <Card>
        <CardHeader>
          <Skeleton className="h-5 w-40" />
          <Skeleton className="h-4 w-64" />
        </CardHeader>
        <CardContent>
          <Skeleton className="h-[420px] w-full" />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <Skeleton className="h-5 w-24" />
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {[0, 1, 2, 3, 4].map((item) => (
            <Skeleton key={item} className="h-10 w-full" />
          ))}
        </CardContent>
      </Card>
    </div>
  )
}

export function ConfigPage() {
  const { session } = useAuth()
  const readOnly = session?.read_only ?? false

  const [config, setConfig] = useState<ConfigResponse | null>(null)
  const [yaml, setYaml] = useState("")
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState("")
  const [loadDetails, setLoadDetails] = useState<string[]>([])
  const [validating, setValidating] = useState(false)
  const [rendering, setRendering] = useState(false)
  const [saving, setSaving] = useState(false)
  const [validation, setValidation] = useState<ValidateResponse | null>(null)
  const [renderOpen, setRenderOpen] = useState(false)
  const [renderResult, setRenderResult] = useState<RenderResponse | null>(null)
  const [renderError, setRenderError] = useState("")
  const [selectedArtifact, setSelectedArtifact] = useState("")
  const [saveOpen, setSaveOpen] = useState(false)
  const [reloadOpen, setReloadOpen] = useState(false)

  const loadConfig = useCallback(async () => {
    setLoading(true)
    setLoadError("")
    setLoadDetails([])
    try {
      const result = await api.getConfig()
      setConfig(result)
      setYaml(result.yaml)
      setValidation(null)
      setRenderResult(null)
      setRenderError("")
    } catch (error) {
      setLoadError(describeError(error))
      setLoadDetails(errorDetails(error))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadConfig()
  }, [loadConfig])

  const dirty = config !== null && yaml !== config.yaml
  const lineCount = yaml.length === 0 ? 0 : yaml.split("\n").length
  const artifacts = renderResult?.artifacts ?? []
  const selectedArtifactData =
    artifacts.find((artifact) => artifact.path === selectedArtifact) ??
    artifacts[0] ??
    null
  const defaultPreviewTab =
    artifacts.length === 0 && renderResult?.compose ? "compose" : "artifacts"

  const handleYamlChange = (event: ChangeEvent<HTMLTextAreaElement>) => {
    setYaml(event.target.value)
    if (validation) {
      setValidation(null)
    }
  }

  const handleValidate = async () => {
    if (!yaml.trim() || validating) {
      return
    }
    setValidating(true)
    setValidation(null)
    try {
      const result = await api.validateConfig(yaml)
      setValidation(result)
      if (result.valid) {
        toast.success("配置校验通过")
      } else {
        toast.error("配置校验未通过")
      }
    } catch (error) {
      toast.error(describeError(error))
    } finally {
      setValidating(false)
    }
  }

  const openRenderPreview = async () => {
    if (!yaml.trim() || rendering) {
      return
    }
    setRenderOpen(true)
    setRendering(true)
    setRenderResult(null)
    setRenderError("")
    setSelectedArtifact("")
    try {
      const result = await api.renderConfig(yaml)
      setRenderResult(result)
      if (!result.valid) {
        setRenderError(result.error || "渲染未通过配置校验。")
        return
      }
      const first = result.artifacts?.[0]
      setSelectedArtifact(first?.path ?? "")
    } catch (error) {
      setRenderError(describeError(error))
    } finally {
      setRendering(false)
    }
  }

  const handleSave = async () => {
    if (readOnly) {
      toast.error("只读模式下无法保存配置。")
      return
    }
    setSaving(true)
    try {
      const result = await api.saveConfig(yaml)
      setConfig(result)
      setYaml(result.yaml)
      setValidation(null)
      setSaveOpen(false)
      toast.success("配置已保存", {
        description: result.backup_available
          ? "旧配置已备份为同目录下的 .bak 文件。"
          : "配置已原子写回磁盘。",
      })
      void loadConfig()
    } catch (error) {
      if (error instanceof ApiError && error.status === 422) {
        setValidation({
          valid: false,
          error: error.message,
          details: error.details,
        })
        setSaveOpen(false)
        toast.error("配置校验未通过，未写入磁盘。")
      } else {
        toast.error(describeError(error))
      }
    } finally {
      setSaving(false)
    }
  }

  const handleReloadClick = () => {
    if (dirty) {
      setReloadOpen(true)
      return
    }
    void loadConfig()
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="配置"
        description="编辑 collector.yaml，校验后保存或预览渲染产物。"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={handleReloadClick}
              disabled={loading || saving}
            >
              <RefreshCwIcon data-icon="inline-start" />
              重新加载
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void handleValidate()}
              disabled={validating || loading || !yaml.trim()}
            >
              {validating ? (
                <Spinner data-icon="inline-start" />
              ) : (
                <CircleCheckIcon data-icon="inline-start" />
              )}
              校验
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void openRenderPreview()}
              disabled={rendering || loading || !yaml.trim()}
            >
              {rendering ? (
                <Spinner data-icon="inline-start" />
              ) : (
                <EyeIcon data-icon="inline-start" />
              )}
              渲染预览
            </Button>
            <Button
              size="sm"
              onClick={() => setSaveOpen(true)}
              disabled={!dirty || readOnly || saving}
            >
              {saving ? (
                <Spinner data-icon="inline-start" />
              ) : (
                <SaveIcon data-icon="inline-start" />
              )}
              保存
            </Button>
          </div>
        }
      />

      {loadError ? (
        <ErrorAlert
          title="配置加载失败"
          message={loadError}
          details={loadDetails}
          onRetry={() => void loadConfig()}
          retrying={loading}
        />
      ) : null}

      {readOnly ? (
        <Alert>
          <LockIcon />
          <AlertTitle>只读模式</AlertTitle>
          <AlertDescription>
            当前管理服务以只读模式运行，保存操作已禁用；仍可校验与渲染预览。
          </AlertDescription>
        </Alert>
      ) : null}

      {loading && !config ? <ConfigSkeleton /> : null}

      {config ? (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_20rem]">
          <Card>
            <CardHeader>
              <CardTitle>collector.yaml</CardTitle>
              <CardDescription className="break-all">{config.path}</CardDescription>
              <CardAction>
                <Badge variant={dirty ? "secondary" : "outline"}>
                  {dirty ? "未保存" : "已同步"}
                </Badge>
              </CardAction>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              {validation ? (
                validation.valid ? (
                  <Alert>
                    <CircleCheckIcon />
                    <AlertTitle>校验通过</AlertTitle>
                    <AlertDescription>
                      YAML 解析、配置约束与渲染检查均已通过。
                    </AlertDescription>
                  </Alert>
                ) : (
                  <Alert variant="destructive">
                    <TriangleAlertIcon />
                    <AlertTitle>校验未通过</AlertTitle>
                    <AlertDescription>
                      <p>{validation.error || "配置无效。"}</p>
                      {validation.details && validation.details.length > 0 ? (
                        <ul className="flex list-disc flex-col gap-1 pl-4">
                          {validation.details.map((detail) => (
                            <li key={detail}>{detail}</li>
                          ))}
                        </ul>
                      ) : null}
                    </AlertDescription>
                  </Alert>
                )
              ) : null}

              <FieldGroup>
                <Field data-invalid={validation ? !validation.valid : undefined}>
                  <FieldLabel htmlFor="config-yaml" className="sr-only">
                    collector.yaml 内容
                  </FieldLabel>
                  <Textarea
                    id="config-yaml"
                    value={yaml}
                    onChange={handleYamlChange}
                    spellCheck={false}
                    aria-invalid={validation ? !validation.valid : undefined}
                    className="max-h-[70vh] min-h-[420px] font-mono text-sm leading-relaxed"
                    disabled={loading || saving}
                  />
                  <FieldDescription>
                    编辑后建议先校验并预览渲染结果；保存时会再次校验，写入时先备份为{" "}
                    <code className="font-mono">.bak</code> 并原子替换。
                  </FieldDescription>
                </Field>
              </FieldGroup>
            </CardContent>
            <CardFooter className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <span>
                {lineCount} 行 · 上次更新 {formatDateTime(config.updated_at)}
              </span>
              <span>
                {readOnly
                  ? "只读模式已禁用保存。"
                  : dirty
                    ? "存在未保存的更改。"
                    : "内容与磁盘一致。"}
              </span>
            </CardFooter>
          </Card>

          <div className="flex flex-col gap-4">
            <Card>
              <CardHeader>
                <CardTitle>配置信息</CardTitle>
                <CardDescription>当前磁盘上的 collector.yaml</CardDescription>
                <CardAction>
                  <Badge variant={config.valid ? "default" : "destructive"}>
                    {config.valid ? "有效" : "无效"}
                  </Badge>
                </CardAction>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                <dl className="flex flex-col gap-4">
                  <InfoRow label="文件路径">
                    <span className="font-mono text-xs">{config.path}</span>
                  </InfoRow>
                  <InfoRow label="更新时间">{formatDateTime(config.updated_at)}</InfoRow>
                  <InfoRow label="备份">
                    {config.backup_available ? "存在 .bak 备份" : "暂无备份文件"}
                  </InfoRow>
                  <InfoRow label="访问模式">{readOnly ? "只读" : "可写"}</InfoRow>
                </dl>

                {!config.valid ? (
                  <Alert variant="destructive">
                    <TriangleAlertIcon />
                    <AlertTitle>当前配置无效</AlertTitle>
                    <AlertDescription>
                      {config.error || "磁盘上的配置未通过校验。"}
                    </AlertDescription>
                  </Alert>
                ) : (
                  <Alert>
                    <InfoIcon />
                    <AlertTitle>配置有效</AlertTitle>
                    <AlertDescription>
                      磁盘上的配置已通过 YAML、约束与渲染校验。
                    </AlertDescription>
                  </Alert>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>保存行为</CardTitle>
                <CardDescription>写入与备份策略</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3 text-sm text-muted-foreground">
                <Separator />
                <p>保存前会校验 YAML 结构、配置约束与渲染结果。</p>
                <p>校验失败时返回详细字段错误，不会写入磁盘。</p>
                <p>成功后旧文件备份为同目录下的 .bak，并以原子方式替换。</p>
              </CardContent>
            </Card>
          </div>
        </div>
      ) : null}

      <AlertDialog open={reloadOpen} onOpenChange={setReloadOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>放弃未保存的更改？</AlertDialogTitle>
            <AlertDialogDescription>
              重新加载会从磁盘读取最新内容，当前编辑内容将丢失。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                setReloadOpen(false)
                void loadConfig()
              }}
            >
              放弃并重新加载
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={saveOpen} onOpenChange={setSaveOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>保存配置</AlertDialogTitle>
            <AlertDialogDescription>
              将校验当前 YAML 并覆盖 {config?.path ?? "collector.yaml"}。成功后旧文件会备份为同目录下的 .bak 文件。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void handleSave()} disabled={saving}>
              {saving ? <Spinner data-icon="inline-start" /> : null}
              确认保存
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog open={renderOpen} onOpenChange={setRenderOpen}>
        <DialogContent className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>渲染预览</DialogTitle>
            <DialogDescription>
              基于当前编辑内容生成，不会写入磁盘。
            </DialogDescription>
          </DialogHeader>

          {rendering ? (
            <div className="flex items-center gap-2 py-10 text-sm text-muted-foreground">
              <Spinner />
              正在渲染配置产物…
            </div>
          ) : renderError ? (
            <ErrorAlert title="渲染失败" message={renderError} />
          ) : renderResult && renderResult.valid ? (
            <Tabs defaultValue={defaultPreviewTab} className="gap-4">
              <TabsList>
                <TabsTrigger value="artifacts">配置产物</TabsTrigger>
                <TabsTrigger value="compose">Compose</TabsTrigger>
              </TabsList>
              <TabsContent value="artifacts" className="flex flex-col gap-3">
                {artifacts.length > 0 ? (
                  <>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Select
                        value={selectedArtifactData?.path ?? ""}
                        onValueChange={setSelectedArtifact}
                      >
                        <SelectTrigger
                          className="w-full sm:w-80"
                          aria-label="选择配置产物"
                        >
                          <SelectValue placeholder="选择产物" />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            {artifacts.map((artifact) => (
                              <SelectItem key={artifact.path} value={artifact.path}>
                                {artifact.path}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                      <div className="flex items-center gap-2">
                        <Badge variant="outline">
                          权限 {formatFileMode(selectedArtifactData?.mode ?? 0)}
                        </Badge>
                        <CopyButton value={selectedArtifactData?.content ?? ""} label="复制产物" />
                      </div>
                    </div>
                    <pre className="max-h-80 overflow-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap">
                      {selectedArtifactData?.content || "（空内容）"}
                    </pre>
                  </>
                ) : (
                  <Empty>
                    <EmptyHeader>
                      <EmptyMedia variant="icon">
                        <FileCodeIcon />
                      </EmptyMedia>
                      <EmptyTitle>没有配置产物</EmptyTitle>
                      <EmptyDescription>渲染结果未包含任何 artifacts。</EmptyDescription>
                    </EmptyHeader>
                  </Empty>
                )}
              </TabsContent>
              <TabsContent value="compose" className="flex flex-col gap-3">
                <div className="flex justify-end">
                  <CopyButton value={renderResult.compose} label="复制 Compose" />
                </div>
                <pre className="max-h-80 overflow-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap">
                  {renderResult.compose || "（空内容）"}
                </pre>
              </TabsContent>
            </Tabs>
          ) : (
            <Empty>
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <FileCodeIcon />
                </EmptyMedia>
                <EmptyTitle>渲染结果不可用</EmptyTitle>
                <EmptyDescription>请重新发起渲染预览。</EmptyDescription>
              </EmptyHeader>
            </Empty>
          )}

          <DialogFooter>
            <DialogClose asChild>
              <Button variant="outline">关闭</Button>
            </DialogClose>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
