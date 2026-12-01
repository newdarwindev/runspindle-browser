/* global require, __dirname, document, innerWidth, devicePixelRatio, getComputedStyle, HTMLElement */
const fs = require("node:fs"),
  path = require("node:path"),
  os = require("node:os"),
  crypto = require("node:crypto");
const { pathToFileURL } = require("node:url");

const assert = require("node:assert/strict");
const [chromePath, playwrightPath, umbrellaPage, outputPath] =
  process.argv.slice(2);
if (!outputPath || process.argv.length !== 6) {
  throw new Error(
    "usage: node zoom-review.cjs CHROME PLAYWRIGHT UMBRELLA_HTML NEW_OUTPUT_DIR",
  );
}
const repo = path.resolve(__dirname, "../../..");
const root = path.resolve(outputPath);
const exe = fs.realpathSync(chromePath);
const playwright = fs.realpathSync(playwrightPath);
assert.equal(require(path.join(playwright, "package.json")).version, "1.58.2");
const { chromium } = require(playwright);
const toolchain = require("./toolchain.json");
/** @param {string} file */
function fileHash(file) {
  return crypto
    .createHash("sha256")
    .update(fs.readFileSync(file))
    .digest("hex");
}
assert.equal(fileHash(exe), toolchain.browser_launcher_sha256);
assert.equal(fileHash(process.execPath), toolchain.node_sha256);
assert.equal(
  fileHash(
    path.resolve(
      path.dirname(exe),
      "../Frameworks/Google Chrome Framework.framework/Versions/Current/Google Chrome Framework",
    ),
  ),
  toolchain.chrome_framework_sha256,
);
for (const [name, digest] of Object.entries(toolchain.local_fonts)) {
  assert.equal(fileHash(path.join("/System/Library/Fonts", name)), digest);
}
assert.equal(os.arch(), toolchain.os.arch);
assert.equal(
  require("node:child_process")
    .execFileSync("/usr/bin/sw_vers", ["-buildVersion"], { encoding: "utf8" })
    .trim(),
  toolchain.os.build,
);
const subjects = {
  reference: path.join(repo, "docs/visual/browser-reference.html"),
  canonical: path.join(repo, "docs/product/browser.html"),
  umbrella: fs.realpathSync(umbrellaPage),
};
/** @type {Record<string, string>} */
const pins = {
  canonical: "cb3850490c4cd430ef58490ad997c0d205205d170869c937d757eaed12a13da7",
  reference: "b4ce70e9a6c0d3f319bf396e4d2cb456a53e0ee6eda8d5d76a52429c3604fe2d",
  umbrella: "e6e37c380d3ba0dfd24c5f3f5d7b61c454e20b05b5a7682cf750c3ecae08a053",
};
for (const [subject, file] of Object.entries(subjects)) {
  assert.equal(
    crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex"),
    pins[subject],
  );
}
fs.mkdirSync(root);
const results = [];
(async () => {
  for (const width of [640, 1440]) {
    const prof = fs.mkdtempSync(
      path.join(os.tmpdir(), "runspindle-static-audit-"),
    );
    const sub = path.join(prof, "Default");
    fs.mkdirSync(sub);
    fs.writeFileSync(
      path.join(sub, "Preferences"),
      JSON.stringify({
        partition: { default_zoom_level: { x: Math.log(2) / Math.log(1.2) } },
      }),
    );
    const ctx = await chromium.launchPersistentContext(prof, {
      headless: true,
      chromiumSandbox: true,
      executablePath: exe,
      viewport: null,
      offline: true,
      javaScriptEnabled: false,
      locale: "en-US",
      timezoneId: "UTC",
      reducedMotion: "reduce",
      colorScheme: "light",
      args: [
        "--window-size=" + width + ",900",
        "--disable-gpu",
        "--disable-background-networking",
        "--host-resolver-rules=MAP * ~NOTFOUND",
      ],
    });
    try {
      const page = ctx.pages()[0];
      for (const [subject, file] of Object.entries(subjects)) {
        const allowed = pathToFileURL(file).href;
        /** @type {string[]} */
        const deny = [];
        /** @param {{request(): {url(): string, resourceType(): string}, continue(): Promise<void>, abort(): Promise<void>}} route */
        const checkRequest = (route) => {
          if (route.request().url() === allowed) return route.continue();
          deny.push(route.request().resourceType());
          return route.abort();
        };
        await ctx.route("**/*", checkRequest);
        await page.goto(allowed, { waitUntil: "load" });
        await page.evaluate(() => document.fonts.ready);
        const api = await ctx.newCDPSession(page);
        assert.equal(ctx.browser().version(), "158.0.8127.38");
        const metrics = await api.send("Page.getLayoutMetrics");
        assert.equal(metrics.visualViewport.zoom, 2);
        const base = await page.evaluate(() => {
          const container =
            document.querySelector("#architecture-island") ||
            document.querySelector("#roles");
          if (!(container instanceof HTMLElement)) {
            throw new Error("Architecture content missing");
          }
          const check = [
            ...container.querySelectorAll("h2,h3,li,p,dt,dd,figcaption"),
          ]
            .filter((n) => n instanceof HTMLElement)
            .filter((n) => n.getBoundingClientRect().width);
          return {
            width: innerWidth,
            dpr: devicePixelRatio,
            scrollWidth: document.documentElement.scrollWidth,
            rows: check.map((n) => n.innerText.trim()).filter(Boolean).length,
            media: document.querySelectorAll(
              "img,svg,img[srcset],video,object,canvas,iframe,script[src],link[rel=stylesheet]",
            ).length,
            text: container.innerText,
          };
        });
        assert.equal(base.width, width / 2);
        assert.equal(base.dpr, 2);
        assert.equal(base.scrollWidth, base.width);
        assert.ok(base.rows >= 5);
        assert.equal(base.media, 0);
        await page.keyboard.press("Tab");
        const focus = await page.evaluate(() => {
          const link = document.activeElement;
          if (!(link instanceof HTMLElement))
            throw new Error("Skip focus missing");
          return {
            name: link.innerText,
            outline: getComputedStyle(link).outlineStyle,
            kind: link.tagName,
            href: link.getAttribute("href"),
          };
        });
        assert.equal(focus.kind, "A");
        assert.ok(!["", "none"].includes(focus.outline));
        await page.keyboard.press("Enter");
        assert.equal(new URL(page.url()).hash, focus.href);
        const long = await page.evaluate(() => {
          const target =
            document.querySelector("#map-entry h3") ||
            document.querySelector("#roles h3") ||
            document.querySelector("#roles strong");
          const card = target?.parentElement;
          if (!target || !card) return { absent: true };
          target.textContent +=
            " — synthetic extended ownership and observation boundary for the same authorized workspace and selected session";
          target.scrollIntoView({ block: "center" });
          const a = target.getBoundingClientRect(),
            b = card.getBoundingClientRect();
          const range = document.createRange();
          range.selectNodeContents(target);
          let fg = getComputedStyle(target).color;
          /** @type {Element | null} */
          let n = target;
          let bg;
          while (n) {
            let v = getComputedStyle(n).backgroundColor;
            if (v != "rgba(0, 0, 0, 0)" && v != "transparent") {
              bg = v;
              break;
            }
            n = n.parentElement;
          }
          /** @param {string} v */
          const lum = (v) => {
            const channels = v.match(/[0-9.]+/g);
            if (!channels || channels.length < 3)
              throw new Error("Invalid RGB color");
            return channels
              .slice(0, 3)
              .map((x) => Number(x) / 255)
              .map((x) =>
                x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4,
              )
              .reduce((a, x, i) => a + x * [0.2126, 0.7152, 0.0722][i], 0);
          };
          const cs = [lum(fg), lum(bg || "rgb(255,255,255)")].sort(
            (a, b) => b - a,
          );
          const glyphs = [...range.getClientRects()].every(
            (r) => r.left >= b.left - 0.5 && r.right <= b.right + 0.5,
          );
          return {
            glyphs,
            contrast: (cs[0] + 0.05) / (cs[1] + 0.05),
            left: a.left >= b.left - 0.5,
            right: a.right <= b.right + 0.5,
            scrollWidth: document.documentElement.scrollWidth,
            width: innerWidth,
            lines: a.height / parseFloat(getComputedStyle(target).lineHeight),
          };
        });
        assert.ok(!long.absent);
        assert.ok(long.glyphs);
        assert.ok(long.contrast >= 4.5);
        assert.equal(long.scrollWidth, long.width);
        assert.ok(long.left && long.right);
        const fonts = await (async () => {
          await api.send("DOM.enable");
          await api.send("CSS.enable");
          const doc = await api.send("DOM.getDocument");
          const node = await api.send("DOM.querySelector", {
            nodeId: doc.root.nodeId,
            selector: "h1",
          });
          return (
            await api.send("CSS.getPlatformFontsForNode", {
              nodeId: node.nodeId,
            })
          ).fonts;
        })();
        await new Promise((resolve) => setTimeout(resolve, 100));
        const shot = await api.send("Page.captureScreenshot", {
          format: "png",
          captureBeyondViewport: false,
          fromSurface: true,
        });
        const img = Buffer.from(shot.data, "base64");
        assert.equal(img.readUInt32BE(16), width);
        assert.ok(img.readUInt32BE(20) > 500);
        fs.writeFileSync(
          path.join(root, subject + "-" + width + "-zoom-long.png"),
          img,
        );
        assert.deepEqual(deny, []);
        await ctx.unroute("**/*");
        results.push({
          subject,
          width,
          zoom: 2,
          base: {
            ...base,
            text_sha256: crypto
              .createHash("sha256")
              .update(base.text)
              .digest("hex"),
            text: undefined,
          },
          focus,
          long,
          fonts,
          png: crypto.createHash("sha256").update(img).digest("hex"),
        });
        await api.detach();
      }
    } finally {
      await ctx.close();
      fs.rmSync(prof, { recursive: true, force: true });
    }
  }
  fs.writeFileSync(
    path.join(root, "observations.json"),
    JSON.stringify(results, null, 2),
  );
  console.log(
    "Verified six native zoom, long-label, no-script and offline-resource cases.",
  );
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
