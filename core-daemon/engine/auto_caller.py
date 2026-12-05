"""Auto-Caller Code Generator & Integration Snippets (Patchright, Playwright, Browser-Use, SDK, MCP)."""
from __future__ import annotations

from typing import Any


def generate_auto_call_snippets(
    api_url: str,
    profile_id: str,
    profile_name: str,
    api_token_placeholder: str = "<YOUR_API_TOKEN>",
) -> dict[str, str]:
    base = api_url.rstrip("/")

    patchright_py = f'''"""Auto-call profile '{profile_name}' via Patchright (CDP-Stealth — Khuyên dùng)."""
import httpx
from patchright.sync_api import sync_playwright

API = "{base}"
HEADERS = {{"Authorization": "Bearer {api_token_placeholder}"}}
PROFILE_ID = "{profile_id}"

# 1. Core Daemon tự bật Go Net-Daemon + Kill-Switch + C++ Kernel và mở cổng CDP
session = httpx.post(
    f"{{API}}/api/v1/profiles/{{PROFILE_ID}}/start",
    headers=HEADERS,
    json={{"enable_cdp": True, "start_url": "about:blank"}},
    timeout=30,
).json()
cdp_url = f"http://127.0.0.1:{{session['cdp_port']}}"

try:
    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(cdp_url)
        context = browser.contexts[0]
        page = context.pages[0] if context.pages else context.new_page()
        page.goto("https://browserleaks.com/canvas", wait_until="domcontentloaded")
        print("Title:", page.title())
finally:
    httpx.post(f"{{API}}/api/v1/profiles/{{PROFILE_ID}}/stop", headers=HEADERS, json={{"auto_clean_cache": True}})
'''

    browser_use_py = f'''"""Auto-call profile '{profile_name}' bằng AI Agent (browser-use + Gemini/OpenAI/Ollama)."""
import asyncio, httpx
from browser_use import Agent, Browser, BrowserConfig
from langchain_openai import ChatOpenAI

API = "{base}"
HEADERS = {{"Authorization": "Bearer {api_token_placeholder}"}}
PROFILE_ID = "{profile_id}"

async def run_ai_agent():
    async with httpx.AsyncClient(timeout=30) as c:
        sess = (await c.post(f"{{API}}/api/v1/profiles/{{PROFILE_ID}}/start", headers=HEADERS, json={{"enable_cdp": True}})).json()
    cdp_url = f"http://127.0.0.1:{{sess['cdp_port']}}"
    browser = Browser(config=BrowserConfig(cdp_url=cdp_url))
    try:
        agent = Agent(
            task="Mở trang sản phẩm và trích xuất giá + tình trạng còn hàng thành JSON",
            llm=ChatOpenAI(model="gpt-4o-mini"),
            browser=browser,
        )
        result = await agent.run()
        print(result)
    finally:
        await browser.close()
        async with httpx.AsyncClient(timeout=15) as c:
            await c.post(f"{{API}}/api/v1/profiles/{{PROFILE_ID}}/stop", headers=HEADERS, json={{"auto_clean_cache": True}})

asyncio.run(run_ai_agent())
'''

    sdk_py = f'''"""Gọi siêu gọn bằng SDK tích hợp sẵn (sdk/antidetect_sdk.py)."""
from sdk.antidetect_sdk import AntiDetectClient

with AntiDetectClient(base_url="{base}", api_token="{api_token_placeholder}") as ad:
    # Kiểm định & tự sửa trước khi mở
    audit = ad.audit_profile("{profile_id}")
    if audit["trust_score"] < 85:
        ad.autofix_profile("{profile_id}")

    # Mở profile & lấy cdp_url (tự đóng + dọn cache khi thoát block)
    with ad.profile_session("{profile_id}", enable_cdp=True) as sess:
        print("Ready CDP:", sess["cdp_url"], "| Proxy:", sess["proxy_listen"])
'''

    node_playwright = f'''// Auto-call profile '{profile_name}' từ Node.js (Playwright / Rebrowser-Playwright)
import {{ chromium }} from 'playwright'; // hoặc 'rebrowser-playwright'

const API = '{base}';
const HEADERS = {{ 'Authorization': 'Bearer {api_token_placeholder}', 'Content-Type': 'application/json' }};
const PROFILE_ID = '{profile_id}';

const res = await fetch(`${{API}}/api/v1/profiles/${{PROFILE_ID}}/start`, {{
  method: 'POST', headers: HEADERS, body: JSON.stringify({{ enable_cdp: true }}),
}});
const sess = await res.json();
const browser = await chromium.connectOverCDP(`http://127.0.0.1:${{sess.cdp_port}}`);
try {{
  const page = browser.contexts()[0].pages()[0] || await browser.contexts()[0].newPage();
  await page.goto('https://example.com');
  console.log('Loaded:', await page.title());
}} finally {{
  await browser.close();
  await fetch(`${{API}}/api/v1/profiles/${{PROFILE_ID}}/stop`, {{
    method: 'POST', headers: HEADERS, body: JSON.stringify({{ auto_clean_cache: true }}),
  }});
}}
'''

    return {
        "patchright_python": patchright_py,
        "browser_use_ai_agent": browser_use_py,
        "python_sdk": sdk_py,
        "nodejs_playwright": node_playwright,
    }
