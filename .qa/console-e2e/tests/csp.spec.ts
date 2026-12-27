import { expect, test, type Page } from "@playwright/test"

const baseURL = process.env.CSP_BASE_URL
const token = process.env.CSP_TOKEN
const cspBaseURL = baseURL ?? ""
const cspToken = token ?? ""

interface CspViolation {
  directive: string
  blockedURI: string
}

function collectBrowserErrors(page: Page): string[] {
  const errors: string[] = []
  page.on("console", (message) => {
    if (message.type() === "error") {
      errors.push(message.text())
    }
  })
  page.on("pageerror", (error) => errors.push(error.message))
  return errors
}

test("real binary CSP allows the embedded app and blocks no required asset", async ({ page }) => {
  test.skip(!cspBaseURL || !cspToken, "CSP_BASE_URL and CSP_TOKEN are required")

  const browserErrors = collectBrowserErrors(page)
  await page.addInitScript(() => {
    const state = window as Window & { __galaxyCspViolations?: CspViolation[] }
    state.__galaxyCspViolations = []
    document.addEventListener("securitypolicyviolation", (event) => {
      const violation = event as SecurityPolicyViolationEvent
      state.__galaxyCspViolations?.push({
        directive: violation.violatedDirective,
        blockedURI: violation.blockedURI,
      })
    })
  })

  const response = await page.goto(`${cspBaseURL}/login`, { waitUntil: "domcontentloaded" })
  expect(response?.status()).toBe(200)
  const csp = response?.headers()["content-security-policy"] ?? ""
  expect(csp).toContain("script-src 'self' 'sha256-")
  expect(csp).not.toMatch(/script-src[^;]*'unsafe-inline'/)
  expect(csp).toContain("style-src 'self' 'unsafe-inline'")
  expect(csp).toContain("frame-ancestors 'none'")

  await expect(page.getByRole("heading", { name: "Galaxy SCA" })).toBeVisible()

  await page.getByLabel("访问令牌").fill(cspToken)
  await page.getByRole("button", { name: "登录", exact: true }).click()
  await expect(page.getByRole("heading", { name: "总览" })).toBeVisible()

  for (const [path, heading] of [
    ["/config", "配置"],
    ["/runtime", "运行"],
    ["/logs", "日志"],
    ["/operations", "操作记录"],
  ] as const) {
    await page.goto(`${cspBaseURL}${path}`, { waitUntil: "domcontentloaded" })
    await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible()

    const violations = await page.evaluate(
      () =>
        (window as Window & { __galaxyCspViolations?: CspViolation[] })
          .__galaxyCspViolations ?? []
    )
    expect(violations).toEqual([])
  }

  expect(browserErrors).toEqual([])
})
