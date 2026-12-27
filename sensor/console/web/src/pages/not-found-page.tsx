import { CompassIcon, LayoutDashboardIcon } from "lucide-react"
import { Link } from "react-router-dom"

import { Button } from "@/components/ui/button"
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty"

export function NotFoundPage() {
  return (
    <div className="flex flex-1 items-center justify-center py-16">
      <Empty>
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <CompassIcon />
          </EmptyMedia>
          <EmptyTitle>页面不存在</EmptyTitle>
          <EmptyDescription>
            您访问的页面不存在或已被移动，请检查地址后重试。
          </EmptyDescription>
        </EmptyHeader>
        <EmptyContent>
          <Button asChild variant="outline" size="sm">
            <Link to="/">
              <LayoutDashboardIcon data-icon="inline-start" />
              返回总览
            </Link>
          </Button>
        </EmptyContent>
      </Empty>
    </div>
  )
}
