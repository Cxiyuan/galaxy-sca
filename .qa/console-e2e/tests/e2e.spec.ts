import { expect, test, type Page } from "@playwright/test"

const token = process.env.E2E_TOKEN || "demo"

async function login(page: Page) {
  await page.goto("/")
  await expect(page).toHaveURL(/\/login$/)
  await expect(page.getByRole("heading", { name: "Galaxy SCA" })).toBeVisible()
  await expect(page.getByText("管理服务可达")).toBeVisible()

  await page.getByLabel("访问令牌").fill(token)
  await page.getByRole("button", { name: "登录", exact: true }).click()
  await expect(page.getByRole("heading", { name: "总览", exact: true })).toBeVisible()
}

test("login and exercise the console management flow", async ({ page }) => {
  const pageErrors: string[] = []
  page.on("pageerror", (error) => pageErrors.push(error.message))

  await login(page)
  await expect(page.getByText("传感器健康", { exact: true })).toBeVisible()
  await expect(page.getByText("传感器配置", { exact: true })).toBeVisible()
  await expect(page.getByText("Zeek 丢包率", { exact: true })).toBeVisible()

  await page.getByRole("link", { name: "配置", exact: true }).click()
  await expect(page.getByRole("heading", { name: "配置", exact: true })).toBeVisible()

  const editor = page.getByLabel("collector.yaml 内容")
  await expect(editor).toBeVisible()
  await editor.fill(`${await editor.inputValue()}\n# qa-e2e\n`)

  await page.getByRole("button", { name: "校验", exact: true }).click()
  await expect(page.getByText("配置校验通过")).toBeVisible()

  await page.getByRole("button", { name: "渲染预览", exact: true }).click()
  const renderDialog = page.getByRole("dialog")
  await expect(renderDialog.getByRole("heading", { name: "渲染预览" })).toBeVisible()
  await expect(renderDialog.getByText("配置产物", { exact: true })).toBeVisible()
  await renderDialog.getByRole("button", { name: "关闭", exact: true }).first().click()

  await page.getByRole("button", { name: "保存", exact: true }).click()
  const saveDialog = page.getByRole("alertdialog")
  await expect(saveDialog.getByRole("heading", { name: "保存配置" })).toBeVisible()
  await saveDialog.getByRole("button", { name: "确认保存", exact: true }).click()
  await expect(page.getByText("配置已保存")).toBeVisible()

  await page.getByRole("link", { name: "运行", exact: true }).click()
  await expect(page.getByRole("heading", { name: "运行", exact: true })).toBeVisible()
  const checkButton = page.getByRole("button", { name: /主机预检/ })
  await expect(checkButton).toBeEnabled()
  await checkButton.click()
  await expect(page.getByText("已提交「主机预检」任务")).toBeVisible()

  await page.getByRole("link", { name: "日志", exact: true }).click()
  await expect(page.getByRole("heading", { name: "日志", exact: true })).toBeVisible()
  await expect(page.getByText("Zeek 日志", { exact: true })).toBeVisible()
  await expect(page.getByText(/preview zeek/)).toBeVisible()

  await page.getByRole("link", { name: "操作记录", exact: true }).click()
  await expect(page.getByRole("heading", { name: "操作记录", exact: true })).toBeVisible()
  await expect.poll(
    async () => page.getByText("已成功", { exact: true }).count(),
    { timeout: 20_000 }
  ).toBeGreaterThan(0)

  expect(pageErrors).toEqual([])
})

test("deep link survives login redirect", async ({ page }) => {
  await page.goto("/runtime")
  await expect(page).toHaveURL(/\/login$/)

  await page.getByLabel("访问令牌").fill(token)
  await page.getByRole("button", { name: "登录", exact: true }).click()
  await expect(page).toHaveURL(/\/runtime$/)
  await expect(page.getByRole("heading", { name: "运行", exact: true })).toBeVisible()
})

test("logout returns to the login page", async ({ page }) => {
  await login(page)
  await page.getByRole("button", { name: "退出登录", exact: true }).first().click()
  await expect(page).toHaveURL(/\/login$/)
  await expect(page.getByLabel("访问令牌")).toBeVisible()
})
