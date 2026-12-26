"""Capture the README screenshots of the lab web UIs with headless Chrome (DevTools Protocol).

usage: python capture-screenshots.py [NAME ...] [--out DIR] [--list]

Logs in with the credentials in ../.env, opens each view, waits for it to render and saves a PNG
(default docs/img/ui-<name>.png). Chrome must be installed; nothing else is needed (websockets + Pillow).
Review every image before committing it: the pages show lab IPs and account names, never passwords, but a
view can change between versions. The matching VM must be running:
  Kibana views  -> SOC-ELK01     Splunk and MISP views -> SOC-SVC01
"""
import asyncio
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import websockets

sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
W, H = 1600, 900

ELK = "https://10.20.30.10:5601"
SPLUNK = "https://10.20.30.20:8000"
MISP = "https://10.20.30.20:8443"


def env():
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


class Page:
    def __init__(self, ws):
        self.ws, self.n, self.events = ws, 0, []

    async def call(self, method, **params):
        self.n += 1
        mid = self.n
        await self.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        while True:
            msg = json.loads(await asyncio.wait_for(self.ws.recv(), 60))
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            self.events.append(msg)

    async def js(self, expr, await_promise=True):
        r = await self.call("Runtime.evaluate", expression=expr, awaitPromise=await_promise, returnByValue=True)
        return r.get("result", {}).get("value")

    async def goto(self, url, settle=4.0):
        await self.call("Page.navigate", url=url)
        await self.wait_for("document.readyState === 'complete'", 30)
        await asyncio.sleep(settle)

    async def wait_for(self, expr, timeout=30):
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                if await self.js(f"(()=>{{try{{return !!({expr})}}catch(e){{return false}}}})()", False):
                    return True
            except Exception:  # noqa: BLE001 (page navigating)
                pass
            await asyncio.sleep(0.5)
        return False

    async def fill(self, selector, value):
        # React/Vue inputs ignore plain .value assignment: use the native setter and fire input events
        await self.js(f"""(()=>{{const el=document.querySelector({json.dumps(selector)});
            const set=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
            set.call(el,{json.dumps(value)});el.dispatchEvent(new Event('input',{{bubbles:true}}));
            el.dispatchEvent(new Event('change',{{bubbles:true}}));return true}})()""", False)

    async def click_text(self, text):
        return await self.js(f"""(()=>{{const t={json.dumps(text)};
            const el=[...document.querySelectorAll('a,button,span,label,div')]
              .find(x=>x.textContent.trim()===t); if(el){{el.click();return true}} return false}})()""", False)

    async def shot(self, path):
        r = await self.call("Page.captureScreenshot", format="png", captureBeyondViewport=False)
        with open(path, "wb") as f:
            f.write(base64.b64decode(r["data"]))
        print("saved", os.path.relpath(path, REPO))


# ---------- Kibana (SOC-ELK01) ----------

# a wide absolute window so the Phase-4 threat-intel alerts are in range
TR = ("(global:(linkTo:!(timeline),timerange:(from:'2026-12-01T00:00:00.000Z',"
      "fromStr:now-30d,kind:relative,to:'2026-12-31T23:59:59.999Z',toStr:now)))")


async def kibana_login(p, e):
    await p.goto(ELK + "/login", 4)
    if await p.wait_for("document.querySelector(\"input[data-test-subj='loginUsername']\")", 30):
        await p.fill("input[data-test-subj='loginUsername']", "elastic")
        await p.fill("input[data-test-subj='loginPassword']", e["ELASTIC_PASSWORD"])
        await p.js("document.querySelector(\"button[data-test-subj='loginSubmit']\").click()", False)
        await p.wait_for("!location.pathname.endsWith('/login')", 40)
        await asyncio.sleep(4)


async def v_kibana_alerts(p, e, out):
    await kibana_login(p, e)
    await p.goto(f"{ELK}/s/mssp-soc/app/security/alerts?timerange={TR}", 14)
    await p.shot(out)


async def v_kibana_rules(p, e, out):
    await kibana_login(p, e)
    await p.goto(f"{ELK}/s/mssp-soc/app/security/rules/management", 12)
    await p.shot(out)


# ---------- Splunk (SOC-SVC01) ----------

async def splunk_login(p, e):
    await p.goto(SPLUNK + "/en-US/account/login", 4)
    if await p.wait_for("document.querySelector(\"input[name='username']\")", 30):
        await p.fill("input[name='username']", "admin")
        await p.fill("input[name='password']", e["SPLUNK_ADMIN_PASSWORD"])
        await p.js("""(()=>{const b=document.querySelector("input[type='submit'],button[type='submit'],"
                   + "button.splButton-primary");if(b)b.click()})()""", False)
        await p.wait_for("!location.pathname.includes('/login')", 40)
        await asyncio.sleep(4)


async def v_splunk_dashboard(p, e, out):
    await splunk_login(p, e)
    await p.goto(SPLUNK + "/en-US/app/search/mssp_soc_overview", 16)
    await p.shot(out)


# the deployed ti_dns rule, run over all time to show the MISP-enriched DNS->C2 match
TI_SPL = ('index=lotus_sysmon sourcetype=XmlWinEventLog '
          'source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=22 '
          '| eval q=lower(QueryName) '
          '| lookup misp_iocs indicator AS q OUTPUT ioc_type misp_event category tags comment '
          '| where ioc_type=="domain" AND isnotnull(misp_event) '
          '| eval tenant="lotus", technique="T1071.004" '
          '| stats count min(_time) AS first max(_time) AS last values(Image) AS process '
          'BY Computer QueryName misp_event tags '
          '| eval first=strftime(first,"%F %T"), last=strftime(last,"%F %T")')


async def splunk_dismiss(p):
    # first-run tour modal + dim backdrop + "AI Assistant" toast overlay the search app.
    # The dialog and the dim are separate elements, so remove both, close the toast,
    # and give the search a moment to settle.
    await asyncio.sleep(1)
    await p.js("""(()=>{
        document.querySelectorAll('.modal,[role=dialog],.modal-backdrop,[class*=backdrop],[class*=Backdrop]')
            .forEach(x=>x.remove());
        const c=[...document.querySelectorAll('button')]
            .find(b=>/close|dismiss/i.test(b.getAttribute('aria-label')||''));if(c)c.click();
        document.body.style.overflow='';})()""", False)
    await asyncio.sleep(1.5)


async def v_splunk_ti_search(p, e, out):
    import urllib.parse
    await splunk_login(p, e)
    url = (SPLUNK + "/en-US/app/search/search?q=" + urllib.parse.quote("search " + TI_SPL)
           + "&earliest=0&latest=now&display.page.search.mode=smart"
           + "&display.page.search.tab=statistics")
    await p.goto(url, 16)
    await splunk_dismiss(p)
    await p.shot(out)


# ---------- MISP (SOC-SVC01) ----------

async def misp_login(p, e):
    await p.goto(MISP + "/users/login", 4)
    if await p.wait_for("document.querySelector('input#UserEmail')", 30):
        await p.fill("input#UserEmail", e["MISP_ADMIN_EMAIL"])
        await p.fill("input#UserPassword", e["MISP_ADMIN_PASSWORD"])
        await p.js("""(()=>{const b=document.querySelector("button[type='submit'],input[type='submit']");
                   if(b)b.click()})()""", False)
        await p.wait_for("!location.pathname.includes('/login')", 40)
        await asyncio.sleep(4)


async def v_misp_event(p, e, out):
    await misp_login(p, e)
    await p.goto(MISP + "/events/view/1", 8)
    # dismiss the first-run "Getting around" orientation tour if it pops up
    for t in ("Skip tutorial", "Skip section", "Skip this part"):
        if await p.click_text(t):
            break
    await p.js("(()=>{const x=document.querySelector('.introjs-skipbutton,.shepherd-cancel-icon');"
               "if(x)x.click()})()", False)
    await asyncio.sleep(2)
    await p.shot(out)


VIEWS = {
    "kibana-alerts": v_kibana_alerts,
    "kibana-rules": v_kibana_rules,
    "splunk-dashboard": v_splunk_dashboard,
    "splunk-ti-search": v_splunk_ti_search,
    "misp-event": v_misp_event,
}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def run(names, outdir):
    e = env()
    port = free_port()
    prof = tempfile.mkdtemp(prefix="mssp-shot-")
    proc = subprocess.Popen([CHROME, "--headless=new", f"--remote-debugging-port={port}", f"--user-data-dir={prof}",
                             "--ignore-certificate-errors", f"--window-size={W},{H}", "--hide-scrollbars",
                             "--no-first-run", "--no-default-browser-check", "--lang=en-US", "about:blank"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        tabs = None
        for _ in range(50):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json"))
                break
            except OSError:
                time.sleep(0.2)
        page_ws = next(t["webSocketDebuggerUrl"] for t in tabs if t["type"] == "page")
        async with websockets.connect(page_ws, max_size=64 * 1024 * 1024) as ws:
            p = Page(ws)
            await p.call("Page.enable")
            await p.call("Emulation.setDeviceMetricsOverride", width=W, height=H, deviceScaleFactor=1, mobile=False)
            for name in names:
                try:
                    await VIEWS[name](p, e, os.path.join(outdir, f"ui-{name}.png"))
                except Exception as ex:  # noqa: BLE001
                    print(f"FAILED {name}: {type(ex).__name__}: {ex}")
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(prof, ignore_errors=True)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--list" in sys.argv:
        print("\n".join(VIEWS))
        return 0
    outdir = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else os.path.join(REPO, "docs", "img")
    if "--out" in sys.argv:
        args = [a for a in args if a != outdir]
    os.makedirs(outdir, exist_ok=True)
    asyncio.run(run(args or list(VIEWS), outdir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
