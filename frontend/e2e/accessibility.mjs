// Isolated UI test. Bundles only the shared controls, without a running service.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import ts from "typescript";
import { chromium } from "playwright-core";

const require = createRequire(import.meta.url);
const { webpack } = require("next/dist/compiled/webpack/webpack");
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ui-controls-"));
let browser;
try {
  const compile = (name, source) => {
    const { outputText } = ts.transpileModule(source, { compilerOptions: {
      target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, jsx: ts.JsxEmit.ReactJSX,
    } });
    fs.writeFileSync(path.join(dir, name), outputText);
  };
  for (const file of ["lib/display.ts", "components/ListDisplay.tsx", "lib/theme.ts", "lib/utils.ts", "components/ThemeToggle.tsx", "components/ui/dialog.tsx", "components/ui/card.tsx",
    "components/ui/button.tsx", "components/ui/input.tsx", "components/ui/help.tsx", "components/ui/misc.tsx", "components/ui/tabs.tsx"]) {
    compile(path.basename(file).split(".")[0] + ".js", fs.readFileSync(file, "utf8"));
  }
  // Render the actual login form without a backend, navigation or image assets.
  compile("login.js", fs.readFileSync("app/login/page.tsx", "utf8"));
  compile("router.js", "export const useRouter = () => null;");
  compile("brand.js", "export default function BrandMark(){return null;}");
  compile("offline.js", "export async function api(){return {authenticated:false};}");
  compile("entry.js", `
    import { useState } from "react";
    import ListDisplay from "./ListDisplay";
    function Records() {
      const [step, setStep] = useState(0);
      const query = {
        data: step === 0 ? null : step === 1 ? [{ label:"Earlier result" }] : [],
        error: step < 2 ? "failed" : null, loading:false, fetching:false,
        updatedAt: 1700000000000, reload: async () => setStep(step + 1),
      };
      return <ListDisplay query={query} empty={<p>Empty collection</p>}>
        {rows => <p>{rows[0].label}</p>}
      </ListDisplay>;
    }
    function Headers() {
      const text = "Runs the same test library against an unprotected and a protected version of an application and measures how many attacks the defense stopped. ".repeat(3);
      return <Card data-testid="headers">
        <CardHeader data-testid="icon-header"><div><CardTitle>With an icon</CardTitle><CardDescription>{text}</CardDescription></div><svg width="16" height="16"/></CardHeader>
        <CardHeader data-testid="button-header"><div><CardTitle>With a button</CardTitle><CardDescription>{text}</CardDescription></div><Button>Action</Button></CardHeader>
      </Card>;
    }
    function Labels() {
      const [late, setLate] = useState(false);
      return <TooltipProvider><div style={{maxWidth:420, margin:"16px auto"}}>
        <div><Label>Project name</Label><Input/></div>
        <div><Label help="Which addresses may be tested.">Signed scope</Label><NativeSelect><option>First</option><option>Second</option></NativeSelect></div>
        <div><Label>Remarks</Label><Textarea rows={2}/></div>
        <div><Label>Two fields</Label><div><Input aria-label="Part A"/><Input aria-label="Part B"/></div></div>
        <div><Label help="Tick to agree.">Agree</Label><input type="checkbox"/></div>
        <div><Label>Late field</Label>{late && <Input/>}</div>
        <button type="button" onClick={() => setLate(true)}>Show late field</button>
      </div></TooltipProvider>;
    }
    import { TooltipProvider } from "./misc";
    import Login from "./login";
    import { createRoot } from "react-dom/client";
    import { Card, CardHeader, CardTitle, CardDescription, CardContent } from "./card";
    import { Button } from "./button";
    import { Input, Label, NativeSelect, Textarea } from "./input";
    import { Tabs, TabsList, TabsTrigger, TabsContent } from "./tabs";
    import Toggle from "./ThemeToggle";
    import { THEME_BOOT } from "./theme";
    Function(THEME_BOOT)();
    import { Dialog, DialogTrigger, DialogTitle, DialogDescription, DialogContent } from "./dialog";
    const controls = <Card style={{maxWidth:460, margin:"16px auto"}}>
      <CardHeader><CardTitle>Preferences</CardTitle></CardHeader>
      <CardContent>
        <Tabs defaultValue="profile">
          <TabsList aria-label="Preferences">
            <TabsTrigger value="profile">Profile</TabsTrigger>
            <TabsTrigger value="personal">Personal preferences</TabsTrigger>
            <TabsTrigger value="additional" disabled>Additional options</TabsTrigger>
          </TabsList>
          <TabsContent value="profile">
            <Label htmlFor="nickname">Display name</Label>
            <Input id="nickname" placeholder="Your name"/>
            <Label htmlFor="notes" style={{marginTop:14}}>Notes</Label>
            <Textarea id="notes" rows={2}/>
            <Button type="button" style={{marginTop:14}}>Save preferences</Button>
          </TabsContent>
          <TabsContent value="personal">
            <Label htmlFor="size">Text size</Label>
            <NativeSelect id="size"><option>Medium</option><option>Large</option></NativeSelect>
            <NativeSelect aria-label="Unavailable" empty="No options available"/>
          </TabsContent>
        </Tabs>
      </CardContent>
    </Card>;
    createRoot(document.getElementById("root")).render(location.search === "?records" ? <Records/> : location.search === "?labels" ? <Labels/> : location.search === "?login" ? <Login/> : location.search === "?headers" ? <Headers/> : location.search ? controls : <>
      <Card style={{maxWidth:420, margin:"24px auto"}}>
      <CardHeader><div><CardTitle>Appearance</CardTitle>
      <CardDescription>Choose a theme or follow your device settings.</CardDescription></div></CardHeader>
      <CardContent><Toggle/></CardContent></Card>
      <Dialog><DialogTrigger>Open</DialogTrigger><DialogContent>
        <DialogTitle>About your display preferences</DialogTitle><DialogDescription>System follows your device settings. If storage is blocked, your selection lasts until you reload this page.</DialogDescription>
      </DialogContent></Dialog>
    </>);
  `);
  await new Promise((resolve, reject) => {
    webpack({
      mode: "production", optimization: { minimize: false },
      entry: path.join(dir, "entry.js"), output: { path: dir, filename: "bundle.js" },
      resolve: { alias: {
        "next/navigation$": path.join(dir, "router.js"),
        "@/components/BrandMark$": path.join(dir, "brand.js"),
        "@/components/ui": dir,
        "@/lib/api$": path.join(dir, "offline.js"),
        "@/lib": dir,
      }, modules: [path.resolve("node_modules"), "node_modules"] },
    }, (error, stats) => {
      if (error) return reject(error);
      if (stats.hasErrors()) return reject(new Error(stats.toString({ all: false, errors: true })));
      resolve();
    });
  });
  const css = path.join(dir, "styles.css");
  execFileSync("node_modules/.bin/tailwindcss", ["-i", "app/globals.css", "-o", css]);
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || "/usr/bin/chromium" });
  const context = await browser.newContext({ reducedMotion: "reduce", colorScheme: "light" });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  page.setDefaultTimeout(4000);
  await page.route("**/*", route => route.fulfill({ contentType: "text/html", body: '<!doctype html><html class="light" style="--font-geist-sans:system-ui"><div id="root"></div></html>' }));
  async function load() {
    await page.goto("http://example.invalid/");
    await page.addStyleTag({path:css});
    await page.addScriptTag({path:path.join(dir, "bundle.js")});
    await page.getByRole("radio", {checked:true}).waitFor();
  }
  for (const width of [320, 390, 768, 1440]) {
    await page.setViewportSize({ width, height:800 });
    await page.goto("http://example.invalid/?login");
    await page.addStyleTag({path:css});
    await page.addScriptTag({path:path.join(dir, "bundle.js")});
    for (const label of ["Username", "Password"]) {
      const input = page.getByLabel(label, {exact:true});
      const caption = page.getByText(label, {exact:true});
      await caption.click();
      assert.ok(await input.evaluate(el => el === document.activeElement), label + " focus");
      assert.ok(await caption.evaluate(el => el.control === document.activeElement), label + " association");
    }
    assert.ok(await page.locator('button[type="submit"]').isDisabled());
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    for (const label of ["Username", "Password"]) {
      assert.ok(await page.getByLabel(label, {exact:true}).evaluate(el => el.required), label + " required");
    }
    // Reduced motion: the card is shown at once, with no entrance animation.
    assert.deepEqual(await page.locator("form").evaluate(el => [getComputedStyle(el).animationName, getComputedStyle(el).opacity]), ["none", "1"]);
    console.log(width, "px login labels, required fields and keyboard focus passed");
  }
  // A phone held sideways: the whole card, Sign in button included, fits without scrolling.
  for (const [width, height] of [[844, 390], [740, 360], [667, 375], [568, 320]]) {
    await page.setViewportSize({ width, height });
    await page.goto("http://example.invalid/?login");
    await page.addStyleTag({path:css});
    await page.addScriptTag({path:path.join(dir, "bundle.js")});
    await page.getByLabel("Password", {exact:true}).fill("x");
    const box = await page.locator('button[type="submit"]').evaluate(el => {
      const r = el.getBoundingClientRect();
      return { top: r.top, bottom: r.bottom, scrollY, wide: document.documentElement.scrollWidth <= innerWidth };
    });
    assert.ok(box.top >= 0 && box.bottom <= height && box.scrollY === 0 && box.wide, `${width}x${height} Sign in visible: ${JSON.stringify(box)}`);
    console.log(`${width}x${height} landscape login fits the screen`);
  }
  await page.goto("http://example.invalid/?records");
  await page.addStyleTag({path:css});
  await page.addScriptTag({path:path.join(dir, "bundle.js")});
  const retry = page.getByRole("button", {name:"Retry"});
  await page.getByText("Data unavailable.", {exact:true}).waitFor();
  assert.equal(await page.getByText("Empty collection").count(), 0);
  await retry.click();
  await page.getByText("Earlier result").waitFor();
  assert.match(await page.getByRole("status").innerText(), /Refresh failed/);
  await retry.click();
  await page.getByText("Empty collection").waitFor();
  assert.equal(await retry.count(), 0);
  assert.equal(await page.getByRole("status").count(), 0);
  console.log("Unavailable, stale and recovered list states passed");
  await page.goto("http://example.invalid/?labels");
  await page.addStyleTag({path:css});
  await page.addScriptTag({path:path.join(dir, "bundle.js")});
  await page.getByText("Project name", {exact:true}).click();
  assert.ok(await page.getByLabel("Project name", {exact:true}).evaluate(el => el.tagName === "INPUT" && el === document.activeElement), "label without an id focuses its field");
  assert.equal(await page.getByRole("combobox", {name:"Signed scope", exact:true}).count(), 1, "the field is named by the label text, not the help text");
  assert.ok(await page.getByLabel("Remarks", {exact:true}).evaluate(el => el.tagName === "TEXTAREA"));
  assert.equal(await page.getByText("Two fields", {exact:true}).evaluate(el => el.control), null, "no guess when two fields follow");
  const agree = page.getByRole("checkbox", {name:"Agree", exact:true});
  await page.getByText("Agree", {exact:true}).locator("..").getByTestId("info-tip").click();
  assert.equal(await agree.isChecked(), false, "clicking the help icon does not tick the box");
  await page.getByText("Agree", {exact:true}).click();
  assert.equal(await agree.isChecked(), true, "clicking the label ticks the box");
  await page.getByRole("button", {name:"Show late field"}).click();
  await page.getByLabel("Late field", {exact:true}).waitFor();
  console.log("Labels tied to their fields without ids passed");
  for (const width of [320, 390, 768, 1440]) {
    await page.setViewportSize({ width, height:800 });
    await page.goto("http://example.invalid/?headers");
    await page.addStyleTag({path:css});
    await page.addScriptTag({path:path.join(dir, "bundle.js")});
    const at = await page.getByTestId("icon-header").evaluate(el => {
      const [text, icon] = [...el.children].map(c => c.getBoundingClientRect());
      return { sameLine: Math.abs(icon.top - text.top) < 2, right: icon.left >= text.right, size: icon.width, wide: document.documentElement.scrollWidth <= innerWidth };
    });
    assert.deepEqual(at, { sameLine: true, right: true, size: 16, wide: true }, width + " px icon stays beside a long header text");
    // Only an icon is kept on the line; a button still gets its own line below a long text.
    assert.ok(await page.getByTestId("button-header").evaluate(el => el.children[1].getBoundingClientRect().top >= el.children[0].getBoundingClientRect().bottom), width + " px button wraps");
  }
  console.log("Card header icons stay beside the title passed");
  const check = async id => assert.equal(await page.getByTestId("theme-" + id).getAttribute("aria-checked"), "true");
  for (const width of [320, 390, 768, 1440]) {
    await page.setViewportSize({width, height:800});
    await load();
    await check("light");
    await page.keyboard.press("Tab");
    await page.keyboard.press("ArrowRight");
    await check("dark");
    assert.equal(await page.evaluate(() => document.activeElement.textContent), "Dark");
    if (width === 390 && process.env.UI_PREVIEW) {
      await page.locator(".glass").screenshot({path:path.join(process.env.UI_PREVIEW,"dark.png")});
    }
    await page.keyboard.press("ArrowDown");
    await check("system");
    await page.emulateMedia({colorScheme:"dark"});
    await page.waitForSelector("html.dark");
    await page.emulateMedia({colorScheme:"light"});
    await page.waitForSelector("html.light");
    await page.keyboard.press("ArrowRight");
    await check("light");
    await page.keyboard.press("Tab");
    if (width === 390 && process.env.UI_PREVIEW) {
      await page.locator(".glass").screenshot({path:path.join(process.env.UI_PREVIEW,"light.png")});
    }
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    assert.ok(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().width <= innerWidth));
    if (width === 320 && process.env.UI_PREVIEW) {
      await dialog.screenshot({path:path.join(process.env.UI_PREVIEW,"dialog.png")});
    }
    await page.keyboard.press("Tab");
    assert.ok(await dialog.evaluate(el => el.contains(document.activeElement)));
    await page.keyboard.press("Escape");
    await dialog.waitFor({state:"hidden"});
    await page.waitForFunction(() => document.activeElement.textContent === "Open");
    await page.getByText("Open", {exact:true}).click();
    await page.getByRole("button", {name:"Close dialog"}).click();
    await dialog.waitFor({state:"hidden"});
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.equal(await page.getByTestId("theme-light").evaluate(el => getComputedStyle(el).transitionDuration), "0s");
    console.log(width, "px keyboard, theme, dialog and overflow passed");
  }
  for (const width of [320, 390, 768, 1440]) {
    await page.setViewportSize({width, height:800});
    for (const theme of ["light","dark"]) {
      await page.goto("http://example.invalid/?controls");
      await page.addStyleTag({path:css});
      await page.addScriptTag({path:path.join(dir, "bundle.js")});
      await page.getByLabel("Display name").waitFor();
      await page.evaluate(t => document.documentElement.className=t, theme);
      await page.getByText("Display name", {exact:true}).click();
      assert.equal(await page.evaluate(() => document.activeElement.id), "nickname");
      await page.keyboard.type("Alex");
      await page.keyboard.press("Tab");
      await page.keyboard.type("Example");
      assert.equal(await page.getByLabel("Notes").inputValue(), "Example");
      await page.keyboard.press("Tab");
      assert.ok(await page.getByRole("button").evaluate(el => el.matches(":focus-visible") && getComputedStyle(el).outlineStyle !== "none"));
      if (process.env.UI_PREVIEW && width === 390) {
        await page.locator(".glass").screenshot({path:path.join(process.env.UI_PREVIEW,"controls-"+theme+".png")});
      }
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await page.getByRole("tab", {name:"Profile"}).focus();
      await page.keyboard.press("ArrowRight");
      await page.getByLabel("Text size").selectOption("Large");
      assert.equal(await page.getByLabel("Text size").inputValue(), "Large");
      assert.ok(await page.getByLabel("Unavailable").isDisabled());
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    console.log(width, "px light and dark form controls passed");
  }
  await load();
  if (process.env.UI_PREVIEW) {
    const output = process.env.UI_PREVIEW;
    await page.setViewportSize({width:560, height:250});
    await load();
    await page.addStyleTag({content: `
      #root { display:grid; place-items:center; height:100vh; }
      #root > .glass { width:420px; }
      #root > button { display:none; }
      html { background-image:radial-gradient(ellipse at top left,rgba(107,109,245,.16),transparent 70%); }
    `});
    const capture = async name => {
      await page.waitForTimeout(120);
      await page.screenshot({path:path.join(output, name + ".png")});
    };
    await capture("appearance-light");
    await page.keyboard.press("Tab");
    await capture("focus-light");
    await page.keyboard.press("ArrowRight");
    await check("dark");
    await capture("appearance-dark");
    await page.emulateMedia({colorScheme:"dark"});
    await page.keyboard.press("ArrowRight");
    await check("system");
    await capture("system-dark");
    await page.emulateMedia({colorScheme:"light"});
    await page.waitForSelector("html.light");
    await capture("system-light");
    await page.keyboard.press("ArrowRight");
    await check("light");
  }
  // Warm up once before comparing the same closed-dialog state.
  const session = await page.context().newCDPSession(page);
  const cycle = async () => {
    const start = performance.now();
    await page.getByRole("button", {name:"Open", exact:true}).click();
    await page.getByRole("dialog").waitFor();
    await page.keyboard.press("Escape");
    await page.getByRole("dialog").waitFor({state:"detached"});
    await page.waitForFunction(() => document.activeElement.textContent === "Open");
    return performance.now() - start;
  };
  const snapshot = async () => {
    await session.send("HeapProfiler.collectGarbage");
    const counters = await session.send("Memory.getDOMCounters");
    const heap = await session.send("Runtime.getHeapUsage");
    return {elements:await page.locator("*").count(), listeners:counters.jsEventListeners,
      heapKiB: Math.round(heap.usedSize / 1024)};
  };
  await load();
  await cycle();
  const before = await snapshot();
  const timings = [];
  for (let i=0; i<20; i++) timings.push(await cycle());
  const after = await snapshot();
  timings.sort((a,b) => a-b);
  console.log("20 dialog cycles", {before, after, medianMs:Math.round((timings[9]+timings[10])/2), p95Ms:Math.round(timings[18])});
  assert.equal(after.elements, before.elements);
  if (process.env.UI_EXTENDED === "1") {
    for (const cycles of [40, 60, 80, 100]) {
      for (let i=0; i<20; i++) await cycle();
      const current = await snapshot();
      console.log(cycles, "dialog cycles", current);
      assert.equal(current.elements, before.elements);
    }
  }
  await session.detach();
  await page.getByTestId("theme-dark").click();
  await load();
  await check("dark");
  await page.waitForSelector("html.dark");
  const other = await page.context().newPage();
  await other.route("**/*", route => route.fulfill({contentType:"text/html",body:"<!doctype html>"}));
  await other.goto("http://example.invalid/");
  await other.evaluate(() => localStorage.clear());
  await page.waitForSelector("html.light");
  await check("light");
  await other.close();
  console.log("Cross-tab reset passed");
  await page.addInitScript(() => Object.defineProperty(window, "localStorage", {get(){throw new Error("Storage blocked");}}));
  await load();
  await page.getByTestId("theme-dark").click();
  await check("dark");
  await page.waitForSelector("html.dark");
  assert.deepEqual(errors, []);
  console.log("Saved choice and blocked storage passed");
} finally {
  await browser?.close();
  fs.rmSync(dir, { recursive:true, force:true });
}
