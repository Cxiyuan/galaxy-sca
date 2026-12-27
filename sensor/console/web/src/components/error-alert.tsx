import { CircleAlertIcon, RefreshCwIcon } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"

interface ErrorAlertProps {
  title?: string
  message: string
  details?: string[]
  onRetry?: () => void
  retrying?: boolean
}

export function ErrorAlert({
  title = "加载失败",
  message,
  details = [],
  onRetry,
  retrying = false,
}: ErrorAlertProps) {
  return (
    <Alert variant="destructive">
      <CircleAlertIcon />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription>
        <p>{message}</p>
        {details.length > 0 ? (
          <ul className="flex list-disc flex-col gap-1 pl-4">
            {details.map((detail) => (
              <li key={detail}>{detail}</li>
            ))}
          </ul>
        ) : null}
        {onRetry ? (
          <Button
            variant="outline"
            size="sm"
            onClick={onRetry}
            disabled={retrying}
            className="mt-2"
          >
            <RefreshCwIcon data-icon="inline-start" />
            重试
          </Button>
        ) : null}
      </AlertDescription>
    </Alert>
  )
}
