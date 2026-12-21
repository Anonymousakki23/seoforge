import aiohttp, asyncio, hmac, json, os, re, socket, time, urllib.parse
from html import escape, unescape
from collections import Counter
from pathlib import Path
from datetime import datetime
from ipaddress import ip_address
from bs4 import BeautifulSoup
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.units import inch

# All AI calls route through a local OmniRoute gateway (free providers,
# zero paid API usage). Example: OMNIROUTE_URL=http://localhost:20128/v1
# OMNIROUTE_MODEL defaults to "auto" (OmniRoute picks a free route).
# There is intentionally no fallback to a paid key: if the gateway is
# unreachable, AI features return an error instead of billing anything.
OMNIROUTE_URL = os.environ.get("OMNIROUTE_URL", "").rstrip("/")
OMNIROUTE_MODEL = os.environ.get("OMNIROUTE_MODEL", "auto")
OMNIROUTE_KEY = os.environ.get("OMNIROUTE_API_KEY", "")
PORT = int(os.environ.get("SEOFORGE_PORT", os.environ.get("PORT", 8888)))
HOST = "0.0.0.0"
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("SEOFORGE_DATA_DIR", BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
SCANS_DIR = DATA_DIR / "scans"
SCANS_DIR.mkdir(parents=True, exist_ok=True)
SCHEDULE_FILE = DATA_DIR / "schedule.json"
EMAIL_SCHEDULE_FILE = DATA_DIR / "email_schedule.json"
STATIC_DIR = (BASE_DIR / "static").resolve()

# ============================================================
# SECURITY / REQUEST HELPERS
# ============================================================
FAKE_IP_NET = None
try:
    from ipaddress import ip_network
    FAKE_IP_NET = ip_network("198.18.0.0/15")  # benchmarking range, used by fake-IP DNS
except Exception:
    pass

def _proxy_configured():
    return any(os.environ.get(k) for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"))

def host_is_public(url):
    """Reject URLs that resolve to non-public IPs (SSRF guard).

    Behind an egress proxy with fake-IP DNS (e.g. this VM), every public
    hostname resolves into 198.18.0.0/15 and the actual fetch goes through
    the proxy, so that range is allowed only when a proxy is configured.
    IP literals, localhost and *.local are always blocked when non-global,
    and any other non-global resolution is blocked regardless of proxy.
    """
    try:
        host = urllib.parse.urlparse(url).hostname
        if not host:
            return False
        host = host.rstrip(".").lower()
        if host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
            return False
        try:
            return ip_address(host).is_global  # IP literal: no DNS involved
        except ValueError:
            pass
        for _fam, _typ, _proto, _cname, sockaddr in socket.getaddrinfo(host, None):
            ip = ip_address(sockaddr[0])
            if ip.is_global:
                continue
            if FAKE_IP_NET and ip in FAKE_IP_NET and _proxy_configured():
                continue
            return False
        return True
    except Exception:
        return False

SSRF_ERROR = {"error": "URL resolves to a private/internal address and is blocked"}

async def get_json(request):
    """Parse JSON body; returns (data, None) or (None, error_response)."""
    if request.content_length and request.content_length > 262144:
        return None, web.json_response({"error": "Body too large"}, status=413)
    try:
        data = await request.json()
        if not isinstance(data, dict):
            return None, web.json_response({"error": "JSON object required"}, status=400)
        return data, None
    except Exception:
        return None, web.json_response({"error": "Invalid JSON body"}, status=400)

def slugify(text, maxlen=80):
    return re.sub(r"[^a-zA-Z0-9.-]+", "_", text or "").strip("_")[:maxlen] or "scan"

def safe_report_filename(url, prefix="seo-report", maxlen=40):
    host = urllib.parse.urlparse(url).hostname or "report"
    slug = re.sub(r"[^a-zA-Z0-9.-]+", "-", host).strip("-.")[:maxlen] or "report"
    return f"{prefix}-{slug}.pdf"

# ============================================================
# AI
# ============================================================
async def ask_ai(prompt, temperature=0.3, max_tokens=2048):
    if not OMNIROUTE_URL:
        return "Error: OMNIROUTE_URL is not set. Start the OmniRoute gateway and set OMNIROUTE_URL (e.g. http://localhost:20128/v1). No paid API fallback is configured by design."
    # OmniRoute gateway: OpenAI-compatible API, free providers, no paid usage.
    # Uses aiohttp so long AI calls never stall the event loop.
    payload = {"model": OMNIROUTE_MODEL,
               "messages": [{"role": "user", "content": prompt}],
               "temperature": temperature, "max_tokens": max_tokens}
    headers = {"Content-Type": "application/json"}
    if OMNIROUTE_KEY:
        headers["Authorization"] = "Bearer " + OMNIROUTE_KEY
    try:
        async with aiohttp.ClientSession(trust_env=True) as session:
            async with session.post(OMNIROUTE_URL + "/chat/completions", json=payload,
                                   headers=headers, timeout=aiohttp.ClientTimeout(total=120)) as resp:
                data = await resp.json()
        return data["choices"][0]["message"]["content"]
    except Exception as e:
        return f"Error: {e}"

async def ai_json(prompt):
    reply = await ask_ai(prompt, 0.3, 2048)
    for pattern in (r'```json\s*([\s\S]*?)```', r'\{[\s\S]*\}'):
        match = re.search(pattern, reply)
        if match:
            try:
                return json.loads(match.group(1 if match.groups() else 0))
            except Exception:
                continue
    return {"raw": reply}

# ============================================================
# CRAWLER
# ============================================================
HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"}

async def fetch_url(url, session):
    # Manual redirects: re-run SSRF guard on every hop (a public URL must
    # not redirect into a private address). Body capped at 2 MB.
    try:
        current = url
        for _ in range(6):
            if urllib.parse.urlparse(current).scheme not in ("http", "https") or not host_is_public(current):
                return 0, "Blocked redirect to non-public address", {}, current
            async with session.get(current, headers=HEADERS, timeout=aiohttp.ClientTimeout(total=15), allow_redirects=False) as resp:
                if resp.status in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                    current = urllib.parse.urljoin(current, resp.headers["Location"])
                    continue
                body = b""
                async for chunk in resp.content.iter_chunked(65536):
                    body += chunk
                    if len(body) > 2_000_000:
                        break
                return resp.status, body.decode(resp.charset or "utf-8", errors="replace"), dict(resp.headers), str(resp.url)
        return 0, "Too many redirects", {}, current
    except Exception as e:
        return 0, str(e), {}, url

# ============================================================
# SEO ANALYZER
# ============================================================
def analyze_seo(url, status, html, headers, elapsed, final_url="", profile=""):
    soup = BeautifulSoup(html, "lxml") if html and status == 200 else None
    r = {"url":url,"final_url":final_url,"status_code":status,"response_time_ms":round(elapsed*1000),"content_length":len(html) if html else 0,"checks":[],"score":0,"meta":{},"timestamp":datetime.now().isoformat()}
    if not soup:
        r["checks"].append({"name":"Connection","status":"error","message":f"Failed: {html[:200]}","score":0,"max":10}); return r

    title = soup.find("title"); r["meta"]["title"] = title.get_text(strip=True) if title else ""
    md = soup.find("meta", attrs={"name":re.compile("description",re.I)}); r["meta"]["description"] = md.get("content","") if md else ""
    r["meta"]["canonical"] = (soup.find("link",rel="canonical") or {}).get("href","")
    vp = soup.find("meta", attrs={"name": "viewport"})
    r["meta"]["viewport"] = vp.get("content","") if vp else ""
    html_tag = soup.find("html"); r["meta"]["lang"] = html_tag.get("lang","") if html_tag else ""
    og_tags = {t.get("property",""):t.get("content","") for t in soup.find_all("meta",property=re.compile("^og:"))}
    r["meta"]["og"] = og_tags
    tw_tags = {t.get("name",""):t.get("content","") for t in soup.find_all("meta",attrs={"name":re.compile("^twitter:",re.I)})}
    r["meta"]["twitter"] = tw_tags
    jsonld = soup.find_all("script",type="application/ld+json")
    r["meta"]["jsonld_count"] = len(jsonld)
    r["meta"]["jsonld"] = [j.string for j in jsonld if j.string]
    h1s = soup.find_all("h1")
    h_tags = {f"h{i}":len(soup.find_all(f"h{i}")) for i in range(1,7)}
    imgs = soup.find_all("img")
    no_alt = [i for i in imgs if not i.get("alt","").strip()]
    links = soup.find_all("a",href=True)
    def _host(u):
        h = urllib.parse.urlparse(u).hostname or ""
        return h[4:] if h.startswith("www.") else h
    site_host = _host(final_url or url)
    internal, external = [], []
    for l in links:
        href = (l.get("href","") or "").strip()
        if not href or href.startswith(("#","tel:","mailto:","javascript:")):
            continue
        lh = _host(urllib.parse.urljoin(final_url or url, href))
        (internal if lh == site_host else external).append(l)
    word_count = len(soup.get_text().split())
    r["meta"].update({"word_count":word_count,"h1_count":len(h1s),"h1_text":h1s[0].get_text(strip=True)[:100] if h1s else "","heading_structure":{k:v for k,v in h_tags.items() if v>0},"total_images":len(imgs),"images_no_alt":len(no_alt),"total_links":len(links),"internal_links":len(internal),"external_links":len(external)})

    def add(name, status, msg, score, mx=10):
        r["checks"].append({"name":name,"status":status,"message":msg,"score":score,"max":mx})

    t = r["meta"]["title"]
    if not t: add("Title Tag","error","Missing",0)
    elif len(t)<30: add("Title Tag","warning",f"Too short ({len(t)} chars). Aim 50-60.",5)
    elif len(t)>60: add("Title Tag","warning",f"Too long ({len(t)} chars).",7)
    else: add("Title Tag","pass",f"Good ({len(t)} chars)",10)
    d = r["meta"]["description"]
    if not d: add("Meta Description","error","Missing",0)
    elif len(d)<70: add("Meta Description","warning",f"Too short ({len(d)}). Aim 120-160.",5)
    elif len(d)>160: add("Meta Description","warning",f"Too long ({len(d)}).",7)
    else: add("Meta Description","pass",f"Good ({len(d)} chars)",10)
    can = r["meta"]["canonical"]
    if not can: add("Canonical URL","warning","Missing",3)
    elif can.startswith("http://"): add("Canonical URL","warning","Canonical uses http://, should be https://",5)
    else: add("Canonical URL","pass","Set",10)
    if len(h1s)==0: add("H1 Tag","error","No H1",0)
    elif len(h1s)>1: add("H1 Tag","warning",f"Multiple H1 ({len(h1s)})",5)
    else: add("H1 Tag","pass",f"H1: \"{h1s[0].get_text(strip=True)[:80]}\"",10)
    og_needed=["og:title","og:description","og:image","og:url"]
    og_found=[o for o in og_needed if o in og_tags]
    if len(og_found)<4: add("Open Graph","warning",f"Missing: {', '.join([o for o in og_needed if o not in og_tags])}",round(10*len(og_found)/len(og_needed)))
    else: add("Open Graph","pass","All OG present",10)
    if not tw_tags: add("Twitter Card","warning","Missing",2)
    else: add("Twitter Card","pass",f"Present ({len(tw_tags)})",10)
    if r["meta"]["jsonld_count"]==0: add("JSON-LD Schema","warning","No structured data",0)
    else: add("JSON-LD Schema","pass",f"Found ({r['meta']['jsonld_count']})",10)
    if not r["meta"]["lang"] or r["meta"]["lang"]=="zxx": add("HTML Lang","error",f"Invalid: \"{r['meta']['lang']}\"",0)
    else: add("HTML Lang","pass",f"Lang: {r['meta']['lang']}",10)
    if imgs:
        alt_pct = round((len(imgs)-len(no_alt))/len(imgs)*100)
        if no_alt: add("Image Alt","warning",f"{len(no_alt)}/{len(imgs)} missing ({100-alt_pct}%)",max(0,10-len(no_alt)*2))
        else: add("Image Alt","pass",f"All {len(imgs)} have alt",10)
    total_h = sum(h_tags.values())
    if total_h<3: add("Heading Structure","warning",f"Only {total_h} headings",4)
    else: add("Heading Structure","pass",f"Good: {' > '.join([f'{k}({v})' for k,v in h_tags.items() if v>0])}",10)
    if len(links)==0: add("Links","warning","No links",2)
    else: add("Links","pass",f"{len(links)}: {len(internal)} int, {len(external)} ext",8)
    if not r["meta"].get("viewport"): add("Viewport","warning","Missing",0)
    else: add("Viewport","pass","Present",10)
    if (final_url or url).startswith("https://"): add("HTTPS","pass","Yes",10)
    else: add("HTTPS","error","No HTTPS!",0)
    rt = elapsed*1000
    if rt>3000: add("Speed","error",f"{round(rt)}ms",2)
    elif rt>1000: add("Speed","warning",f"{round(rt)}ms",6)
    else: add("Speed","pass",f"{round(rt)}ms",10)
    if word_count<300: add("Content","warning",f"{word_count} words. Aim 1000+.",4)
    elif word_count<1000: add("Content","warning",f"{word_count} words. Aim 1000+.",7)
    else: add("Content","pass",f"{word_count} words",10)

    if profile == "restaurant":
        r["profile"] = "restaurant"
        hrefs = [(l.get("href","") or "") for l in links]
        link_text = " ".join((l.get_text(" ", strip=True) + " " + (l.get("href","") or "")) for l in links).lower()
        page_text = soup.get_text(" ", strip=True)
        def rcheck(name, ok, ok_msg, bad_msg, warn_score=2):
            add(name, "pass" if ok else "warning", ok_msg if ok else bad_msg, 10 if ok else warn_score)
        rcheck("Menu Link", bool(re.search(r"\b(menu|karta dań|jadłospis)\b", link_text)),
               "Menu linked from homepage", "No menu link found on homepage")
        rcheck("Reservation Link", bool(re.search(r"rezerw|reserv|book|mojstolik|thefork|opentable|dish\.co", link_text)),
               "Reservation link present", "No reservation/booking link found")
        rcheck("Tap to Call", any(h.startswith("tel:") for h in hrefs),
               "tel: link present", "No tap-to-call (tel:) link; phone is plain text or missing")
        rcheck("Address on Page", bool(re.search(r"\b\d{2}-\d{3}\b", page_text)),
               "Postal code/address found", "No postal-code address found on homepage")
        rcheck("Opening Hours", bool(re.search(r"godziny otwarcia|opening hours|\b\d{1,2}[:.]\d{2}\s*[-–]\s*\d{1,2}[:.]\d{2}\b", page_text, re.I)),
               "Opening hours found", "No opening hours found on homepage")
        rcheck("Google Maps / Profile Link", bool(re.search(r"google\.[a-z.]+/maps|maps\.app\.goo|goo\.gl/maps|g\.page", link_text)),
               "Google Maps/profile linked", "No Google Maps/Business Profile link")
        rcheck("Social Links", bool(re.search(r"facebook\.com|instagram\.com|tiktok\.com", link_text)),
               "Social profile linked", "No Facebook/Instagram link found")
        schema_text = " ".join(r["meta"].get("jsonld") or [])
        rcheck("Restaurant Schema", bool(re.search(r'"@type"\s*:\s*"(Restaurant|LocalBusiness|FoodEstablishment|CafeOrCoffeeShop|BarOrPub)"', schema_text)),
               "Restaurant/LocalBusiness schema present", "No Restaurant schema; Google cannot read cuisine, hours, price range", warn_score=0)
        rcheck("Online Ordering", bool(re.search(r"zamów|order online|pyszne|glovo|wolt|ubereats|uber eats|bolt food", link_text)),
               "Online ordering linked", "No online-ordering link found", warn_score=4)

    total_score = sum(c.get("score",0) for c in r["checks"])
    total_max = sum(c.get("max",10) for c in r["checks"])
    r["score"] = round(total_score/total_max*100) if total_max>0 else 0
    return r

# ============================================================
# PDF REPORT GENERATOR
# ============================================================
def generate_pdf_report(results, fixes=None):
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=30, bottomMargin=30)
    styles = getSampleStyleSheet()
    story = []
    score = results.get("score", 0)
    color = colors.green if score >= 80 else colors.orange if score >= 50 else colors.red

    # Title
    story.append(Paragraph(f"SEO Audit Report", styles["Title"]))
    story.append(Paragraph(f"URL: {results.get('url','')} | Score: {score}/100", styles["Normal"]))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')} | Tool: SEOForge v2.0", styles["Normal"]))
    story.append(Spacer(1, 12))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#00d4ff")))
    story.append(Spacer(1, 12))

    # Score
    story.append(Paragraph(f"Overall Score: {score}/100", styles["Heading1"]))
    meta = results.get("meta", {})
    info_data = [
        ["Status Code", str(results.get("status_code",""))],
        ["Response Time", f"{results.get('response_time_ms',0)}ms"],
        ["Page Size", f"{round(results.get('content_length',0)/1024,1)}KB"],
        ["Word Count", str(meta.get("word_count",0))],
        ["Title", meta.get("title","N/A")[:80]],
        ["Description", meta.get("description","N/A")[:80]],
        ["H1", meta.get("h1_text","N/A")[:80]],
        ["Images", f"{meta.get('total_images',0)} ({meta.get('images_no_alt',0)} missing alt)"],
        ["Links", f"{meta.get('total_links',0)}: {meta.get('internal_links',0)} int, {meta.get('external_links',0)} ext"],
    ]
    t = Table(info_data, colWidths=[120, 380])
    t.setStyle(TableStyle([("BACKGROUND", (0,0), (0,-1), colors.HexColor("#1a1d27")), ("TEXTCOLOR", (0,0), (0,-1), colors.HexColor("#00d4ff")), ("FONTSIZE", (0,0), (-1,-1), 9), ("PADDING", (0,0), (-1,-1), 6), ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#2a2d3a"))]))
    story.append(t)
    story.append(Spacer(1, 16))

    # Checks
    story.append(Paragraph("SEO Checks", styles["Heading1"]))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#2a2d3a")))
    story.append(Spacer(1, 8))
    check_data = [["Check", "Status", "Score", "Message"]]
    for c in results.get("checks", []):
        s = c.get("status","")
        sc = f"{c.get('score',0)}/{c.get('max',10)}"
        msg = c.get("message","")[:60]
        check_data.append([c.get("name",""), s.upper(), sc, msg])
    t2 = Table(check_data, colWidths=[100, 60, 50, 290])
    t2.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,0), colors.HexColor("#00d4ff")), ("TEXTCOLOR", (0,0), (-1,0), colors.white), ("FONTSIZE", (0,0), (-1,-1), 8), ("PADDING", (0,0), (-1,-1), 4), ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#2a2d3a"))]))
    story.append(t2)
    story.append(Spacer(1, 16))

    # AI Fixes
    if fixes and fixes.get("fixes"):
        story.append(Paragraph("AI-Generated Fixes", styles["Heading1"]))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#00d4ff")))
        story.append(Spacer(1, 8))
        for fix in fixes["fixes"]:
            story.append(Paragraph(f"<b>[{fix.get('priority','').upper()}]</b> {fix.get('title','')}", styles["Normal"]))
            story.append(Paragraph(f"{fix.get('description','')}", styles["Normal"]))
            if fix.get("code_fix"):
                story.append(Paragraph(f"<font color='#00d4ff' size='7'>{fix['code_fix'][:200]}</font>", styles["Normal"]))
            story.append(Spacer(1, 6))
        story.append(Spacer(1, 12))

    # Report
    if fixes and fixes.get("seo_report"):
        story.append(Paragraph("SEO Summary", styles["Heading1"]))
        story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#00d4ff")))
        story.append(Spacer(1, 8))
        story.append(Paragraph(escape(str(fixes["seo_report"])), styles["Normal"]))

    doc.build(story)
    return buf.getvalue()

# ============================================================
# DOMAIN AUTHORITY CHECKER
# ============================================================
async def check_domain_authority(url, session):
    base_domain = url.split("//")[-1].split("/")[0].lower()
    result = {"domain": base_domain, "url": url, "metrics": {}, "analysis": {}}
    # Fetch main page
    start = time.time()
    status, html, headers, final_url = await fetch_url(url, session)
    elapsed = time.time() - start
    result["metrics"]["response_time_ms"] = round(elapsed * 1000)
    result["metrics"]["status_code"] = status
    if status != 200 or not html:
        result["analysis"]["score"] = 0
        result["analysis"]["verdict"] = "Site unreachable"
        return result

    soup = BeautifulSoup(html, "lxml")
    # Count signals
    result["metrics"]["has_https"] = (final_url or url).startswith("https://")
    result["metrics"]["title_length"] = len((soup.find("title") or {}).get_text(strip=True) if soup.find("title") else "")
    result["metrics"]["has_meta_desc"] = bool(soup.find("meta", attrs={"name": re.compile("description", re.I)}))
    result["metrics"]["has_canonical"] = bool(soup.find("link", rel="canonical"))
    result["metrics"]["has_og"] = bool(soup.find_all("meta", property=re.compile("^og:")))
    result["metrics"]["has_schema"] = bool(soup.find_all("script", type="application/ld+json"))
    result["metrics"]["has_viewport"] = bool(soup.find("meta", attrs={"name": "viewport"}))
    result["metrics"]["h1_count"] = len(soup.find_all("h1"))
    result["metrics"]["image_count"] = len(soup.find_all("img"))
    result["metrics"]["images_no_alt"] = len([i for i in soup.find_all("img") if not i.get("alt", "").strip()])
    result["metrics"]["link_count"] = len(soup.find_all("a", href=True))
    result["metrics"]["word_count"] = len(soup.get_text().split())
    result["metrics"]["page_size_kb"] = round(len(html) / 1024, 1)
    head_tags = soup.find_all(re.compile(r"^h\d$"))
    result["metrics"]["heading_depth"] = max((int(t.name[1]) for t in head_tags), default=0) if head_tags else 0

    # Compute trust/authority score
    score = 0
    signals = []
    if result["metrics"]["has_https"]: score += 10; signals.append("✓ HTTPS")
    else: signals.append("✗ No HTTPS")
    if result["metrics"]["has_meta_desc"]: score += 8; signals.append("✓ Meta description")
    else: signals.append("✗ No meta description")
    if result["metrics"]["has_canonical"]: score += 8; signals.append("✓ Canonical URL")
    else: signals.append("✗ No canonical")
    if result["metrics"]["has_og"]: score += 7; signals.append("✓ Open Graph")
    else: signals.append("✗ No Open Graph")
    if result["metrics"]["has_schema"]: score += 10; signals.append("✓ JSON-LD Schema")
    else: signals.append("✗ No structured data")
    if result["metrics"]["has_viewport"]: score += 7; signals.append("✓ Mobile viewport")
    else: signals.append("✗ No mobile viewport")
    if result["metrics"]["h1_count"] == 1: score += 8; signals.append("✓ Single H1")
    else: signals.append(f"✗ H1: {result['metrics']['h1_count']}")
    if result["metrics"]["word_count"] > 500: score += 10; signals.append(f"✓ Content: {result['metrics']['word_count']} words")
    else: signals.append(f"✗ Thin content: {result['metrics']['word_count']} words")
    if result["metrics"]["response_time_ms"] < 2000: score += 10; signals.append(f"✓ Speed: {result['metrics']['response_time_ms']}ms")
    else: signals.append(f"✗ Slow: {result['metrics']['response_time_ms']}ms")
    if result["metrics"]["images_no_alt"] == 0 and result["metrics"]["image_count"] > 0: score += 8; signals.append("✓ All images have alt")
    elif result["metrics"]["image_count"] > 0: score += 4; signals.append(f"✗ {result['metrics']['images_no_alt']} images missing alt")
    else: score += 5; signals.append("○ No images")
    if result["metrics"]["title_length"] >= 30 and result["metrics"]["title_length"] <= 60: score += 7; signals.append(f"✓ Title: {result['metrics']['title_length']} chars")
    else: signals.append(f"✗ Title: {result['metrics']['title_length']} chars")

    result["analysis"]["score"] = min(score, 100)
    result["analysis"]["signals"] = signals
    result["analysis"]["verdict"] = "Excellent" if score >= 80 else "Good" if score >= 60 else "Fair" if score >= 40 else "Poor" if score >= 20 else "Very Poor"
    return result

# ============================================================
# SCHEDULED SCANS
# ============================================================
def load_schedule():
    if SCHEDULE_FILE.exists():
        return json.loads(SCHEDULE_FILE.read_text())
    return {"scans": []}

def save_schedule(data):
    SCHEDULE_FILE.write_text(json.dumps(data, indent=2))

async def run_scheduled_scan(url):
    if not url.startswith("http"): url = "https://" + url
    if not host_is_public(url):
        print(f"scheduled scan skipped (blocked host): {url}")
        return None
    start = time.time()
    async with aiohttp.ClientSession(trust_env=True) as session:
        status, html, headers, final_url = await fetch_url(url, session)
    elapsed = time.time() - start
    results = analyze_seo(url, status, html, headers, elapsed, final_url)
    # Save scan
    scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    scan_file = SCANS_DIR / f"{slugify(urllib.parse.urlparse(url).hostname)}_{scan_id}.json"
    scan_file.write_text(json.dumps(results, indent=2))
    return results

INTERVAL_SECONDS = {"daily": 86400, "weekly": 604800, "monthly": 2592000}

async def scheduler_loop():
    """Background loop: run due scheduled scans every 5 minutes."""
    while True:
        try:
            sched = load_schedule()
            now = datetime.now()
            changed = False
            for entry in sched.get("scans", []):
                if not entry.get("enabled", True) or not entry.get("url"):
                    continue
                interval = INTERVAL_SECONDS.get(entry.get("interval", "daily"), 86400)
                last_run = entry.get("last_run")
                due = True
                if last_run:
                    try:
                        due = (now - datetime.fromisoformat(last_run)).total_seconds() >= interval
                    except Exception:
                        due = True
                if due:
                    try:
                        if await run_scheduled_scan(entry["url"]) is not None:
                            entry["last_run"] = now.isoformat()
                            changed = True
                    except Exception as e:
                        print(f"scheduled scan failed for {entry.get('url')}: {e}")
            if changed:
                save_schedule(sched)

            # Scheduled report emails (entries from /api/email/schedule)
            email_cfg_now = email_cfg()
            if not email_cfg_now.get("enabled") or not email_cfg_now.get("smtp_host"):
                pass  # SMTP not configured — skip silently until it is
            else:
                try:
                    email_sched = json.loads(EMAIL_SCHEDULE_FILE.read_text()) if EMAIL_SCHEDULE_FILE.exists() else {"emails": []}
                except Exception as e:
                    print(f"scheduler: skipping unreadable email schedule: {e}")
                    email_sched = {"emails": []}
                email_changed = False
                for entry in email_sched.get("emails", []):
                    if not entry.get("enabled", True) or not entry.get("to") or not entry.get("url"):
                        continue
                    interval = INTERVAL_SECONDS.get(entry.get("interval", "weekly"), 604800)
                    last_sent = entry.get("last_sent")
                    due = True
                    if last_sent:
                        try:
                            due = (now - datetime.fromisoformat(last_sent)).total_seconds() >= interval
                        except Exception:
                            due = True
                    if not due:
                        continue
                    try:
                        results = await run_scheduled_scan(entry["url"])
                        if results is None:
                            continue
                        html = build_report_html(results, None)
                        pdf_bytes = generate_pdf_report(results, None)
                        loop = asyncio.get_running_loop()
                        res = await loop.run_in_executor(
                            None, send_email, entry["to"],
                            f"🔍 SEO Report: {results.get('url','')} — Score {results.get('score',0)}/100",
                            html, pdf_bytes, safe_report_filename(results.get("url","")))
                        if res.get("ok"):
                            entry["last_sent"] = now.isoformat()
                            email_changed = True
                        else:
                            print(f"scheduler: email failed for {entry.get('to')}: {res.get('error')}")
                    except Exception as e:
                        print(f"scheduler: scheduled email failed for {entry.get('to')}: {e}")
                if email_changed:
                    EMAIL_SCHEDULE_FILE.write_text(json.dumps(email_sched, indent=2))
        except Exception as e:
            print(f"scheduler error: {e}")
        await asyncio.sleep(300)

# ============================================================
# HANDLERS
# ============================================================
from aiohttp import web

async def handle_index(request):
    return web.Response(text=(BASE_DIR / "static" / "index.html").read_text(), content_type="text/html")

async def handle_restaurant(request):
    return web.Response(text=(BASE_DIR / "static" / "restaurant.html").read_text(), content_type="text/html")

async def handle_analyze(request):
    data, err = await get_json(request)
    if err: return err
    url = data.get("url","").strip()
    if not url: return web.json_response({"error":"URL required"})
    if not url.startswith("http"): url = "https://"+url
    if not host_is_public(url): return web.json_response(SSRF_ERROR, status=400)
    start = time.time()
    async with aiohttp.ClientSession(trust_env=True) as session:
        status, html, headers, final_url = await fetch_url(url, session)
    elapsed = time.time()-start
    return web.json_response(analyze_seo(url, status, html, headers, elapsed, final_url, profile=data.get("profile","")))

async def handle_ai_fixes(request):
    data, err = await get_json(request)
    if err: return err
    url = data.get("url",""); results = data.get("results",{}); meta = results.get("meta",{})
    checks = "\n".join([f"- [{c['status'].upper()}] {c['name']}: {c['message']}" for c in results.get("checks",[])])
    prompt = f"""SEO fixes for {url}\nTitle: {meta.get('title','')}\nDesc: {meta.get('description','')}\nH1: {meta.get('h1_text','')}\nLang: {meta.get('lang','')}\nWords: {meta.get('word_count',0)}\nChecks:\n{checks}\nReturn JSON: {{"seo_report":"3 sentences","critical_issues":[""],"fixes":[{{"title":"","priority":"high|medium|low","category":"meta|content|structure|technical|schema","description":"","code_fix":""}}],"optimized_title":"","optimized_description":"","schema_markup":"JSON-LD code","keywords":["10"],"internal_link_suggestions":[""],"content_improvements":[""],"robots_txt":"proper robots.txt"}}"""
    return web.json_response(await ai_json(prompt))

async def handle_keyword_research(request):
    data, err = await get_json(request)
    if err: return err
    topic = data.get("topic","")
    prompt = f"""SEO keywords for: {topic}\nReturn JSON: {{"primary":["5 main"],"secondary":["10 supporting"],"long_tail":["10 phrases"],"local":["5 location-based"],"questions":["10 PAA questions"],"content_ideas":["5 titles"]}}"""
    return web.json_response(await ai_json(prompt))

async def handle_competitor(request):
    data, err = await get_json(request)
    if err: return err
    u1,u2 = data.get("url1","").strip(), data.get("url2","").strip()
    if not u1.startswith("http"): u1 = "https://"+u1
    if not u2.startswith("http"): u2 = "https://"+u2
    if not host_is_public(u1) or not host_is_public(u2):
        return web.json_response(SSRF_ERROR, status=400)
    results = {}
    async with aiohttp.ClientSession(trust_env=True) as session:
        for label, u in [("site1",u1),("site2",u2)]:
            start = time.time()
            status, html, headers, final_url = await fetch_url(u, session)
            elapsed = time.time()-start
            results[label] = analyze_seo(u, status, html, headers, elapsed, final_url)
    prompt = f"""Compare SEO:\nSite 1: {u1} (Score {results['site1']['score']})\nSite 2: {u2} (Score {results['site2']['score']})\nReturn JSON: {{"winner":"url|tie","comparison":[{{"metric":"","site1":"","site2":"","winner":"site1|site2|tie"}}],"recommendations":["5 actions for weaker site"]}}"""
    comparison = await ai_json(prompt)
    comparison["site1"] = results["site1"]; comparison["site2"] = results["site2"]
    return web.json_response(comparison)

async def handle_content_optimize(request):
    data, err = await get_json(request)
    if err: return err
    prompt = f"""Optimize content for: {data.get('url','')}\nContent:\n{data.get('html','')[:4000]}\nReturn JSON: {{"title_suggestions":["3"],"description_suggestions":["3"],"heading_suggestions":[""],"content_gaps":[""],"readability_score":"","improvement_priorities":["5"]}}"""
    return web.json_response(await ai_json(prompt))

async def handle_robots_generate(request):
    data, err = await get_json(request)
    if err: return err
    result = await ask_ai(f"Generate robots.txt for {data.get('url','')} (type: {data.get('type','general')}). Include sitemap. Return only robots.txt content.", 0.1, 1000)
    return web.json_response({"robots_txt": result.strip()})

async def handle_schema_generate(request):
    data, err = await get_json(request)
    if err: return err
    prompt = f"""Generate JSON-LD for {data.get('url','')} type:{data.get('type','auto')}\nTitle: {data.get('meta',{}).get('title','')}\nReturn JSON: {{"schema_type":"","schema_jsonld":"code","explanation":"","additional_schemas":[""]}}"""
    return web.json_response(await ai_json(prompt))

async def handle_bulk_analyze(request):
    data, err = await get_json(request)
    if err: return err
    urls = data.get("urls",[]); results = []
    async with aiohttp.ClientSession(trust_env=True) as session:
        for u in urls[:10]:
            u = u.strip()
            if not u.startswith("http"): u = "https://"+u
            if not host_is_public(u): continue
            start = time.time()
            status, html, headers, final_url = await fetch_url(u, session)
            elapsed = time.time()-start
            results.append(analyze_seo(u, status, html, headers, elapsed, final_url))
    return web.json_response({"results": results})

async def handle_page_speed(request):
    data, err = await get_json(request)
    if err: return err
    url = data.get("url","").strip()
    if not url: return web.json_response({"error":"URL required"})
    if not url.startswith("http"): url = "https://"+url
    if not host_is_public(url): return web.json_response(SSRF_ERROR, status=400)
    start = time.time()
    async with aiohttp.ClientSession(trust_env=True) as session:
        status, html, headers, final_url = await fetch_url(url, session)
    elapsed = time.time()-start
    soup = BeautifulSoup(html,"lxml") if status==200 and html else None
    size = len(html) if html else 0
    r = {"url":url,"response_time_ms":round(elapsed*1000),"size_bytes":size,"size_kb":round(size/1024,1),"score":0,"metrics":[],"recommendations":[]}
    if not soup: return web.json_response(r)
    r["metrics"] = [
        {"name":"Response Time","value":f"{r['response_time_ms']}ms","status":"pass" if r['response_time_ms']<1000 else "warning" if r['response_time_ms']<3000 else "error"},
        {"name":"Page Size","value":f"{r['size_kb']}KB","status":"pass" if size<200000 else "warning" if size<500000 else "error"},
        {"name":"Scripts","value":str(len(soup.find_all("script"))),"status":"pass" if len(soup.find_all("script"))<10 else "warning"},
        {"name":"Stylesheets","value":str(len(soup.find_all("link",rel="stylesheet"))),"status":"pass"},
        {"name":"Images","value":str(len(soup.find_all("img"))),"status":"pass"},
        {"name":"Word Count","value":str(len(soup.get_text().split())),"status":"pass"},
    ]
    total = sum(1 for m in r["metrics"] if m["status"]=="pass")
    r["score"] = round(total/len(r["metrics"])*100) if r["metrics"] else 0
    return web.json_response(r)

async def handle_social_preview(request):
    data, err = await get_json(request)
    if err: return err
    meta = data.get("meta",{})
    og = meta.get("og",{}); tw = meta.get("twitter",{})
    return web.json_response({
        "google":{"title":meta.get("title","(no title)"),"description":meta.get("description","(no desc)"),"url":meta.get("canonical","")},
        "facebook":{"title":og.get("og:title",meta.get("title","")),"description":og.get("og:description",meta.get("description","")),"image":og.get("og:image","")},
        "twitter":{"title":tw.get("twitter:title",meta.get("title","")),"description":tw.get("twitter:description",meta.get("description","")),"image":tw.get("twitter:image","")}
    })

async def handle_pdf_report(request):
    data, err = await get_json(request)
    if err: return err
    fixes = data.get("fixes", None)
    pdf_bytes = generate_pdf_report(data, fixes)
    filename = safe_report_filename(data.get("url",""))
    return web.Response(body=pdf_bytes, content_type="application/pdf",
                        headers={"Content-Disposition": f"attachment; filename={filename}"})

async def handle_domain_authority(request):
    data, err = await get_json(request)
    if err: return err
    url = data.get("url","").strip()
    if not url: return web.json_response({"error":"URL required"})
    if not url.startswith("http"): url = "https://"+url
    if not host_is_public(url): return web.json_response(SSRF_ERROR, status=400)
    async with aiohttp.ClientSession(trust_env=True) as session:
        result = await check_domain_authority(url, session)
    return web.json_response(result)

async def handle_schedule_add(request):
    data, err = await get_json(request)
    if err: return err
    url = data.get("url","").strip()
    if not url: return web.json_response({"error":"URL required"})
    sched = load_schedule()
    entry = {"url": url, "interval": data.get("interval","daily"), "created": datetime.now().isoformat(), "last_run": None, "enabled": True}
    sched["scans"].append(entry)
    save_schedule(sched)
    return web.json_response({"ok": True, "schedule": sched})

async def handle_schedule_list(request):
    return web.json_response(load_schedule())

async def handle_schedule_run(request):
    data, err = await get_json(request)
    if err: return err
    url = data.get("url","").strip()
    if not url: return web.json_response({"error":"URL required"})
    results = await run_scheduled_scan(url)
    if results is None:
        return web.json_response(SSRF_ERROR, status=400)
    return web.json_response(results)

async def handle_scan_history(request):
    scans = sorted(SCANS_DIR.glob("*.json"), reverse=True)[:20]
    history = []
    for s in scans:
        try:
            d = json.loads(s.read_text())
            history.append({"file": s.name, "url": d.get("url",""), "score": d.get("score",0), "timestamp": d.get("timestamp","")})
        except Exception as e:
            print(f"scan history: skipping unreadable file {s.name}: {e}")
    return web.json_response({"scans": history})

async def handle_static(request):
    name = request.match_info["filename"]
    # Path traversal guard: plain filename only, resolved under static/
    if "/" in name or "\\" in name or ".." in name:
        return web.Response(status=404)
    fp = (STATIC_DIR / name).resolve()
    if not str(fp).startswith(str(STATIC_DIR) + os.sep) or not fp.is_file():
        return web.Response(status=404)
    return web.FileResponse(fp)


# ============================================================
# SITEMAP GENERATOR (bounded same-domain BFS crawl)
# ============================================================
async def handle_sitemap(request):
    data, err = await get_json(request)
    if err: return err
    url = data.get("url","").strip()
    if not url: return web.json_response({"error":"URL required"})
    if not url.startswith("http"): url = "https://"+url
    if not host_is_public(url): return web.json_response(SSRF_ERROR, status=400)
    base_host = urllib.parse.urlparse(url).hostname or ""
    seen, queue, pages = set(), [url], []
    sem = asyncio.Semaphore(5)

    async with aiohttp.ClientSession(trust_env=True) as session:
        async def crawl_one(u):
            async with sem:
                status, html, _h, _f = await fetch_url(u, session)
                return u, status, html
        while queue and len(pages) < 40:
            batch = []
            while queue and len(batch) < 5:
                u = queue.pop(0)
                if _norm(u) not in seen:
                    seen.add(_norm(u)); batch.append(u)
            for u, status, html in await asyncio.gather(*[crawl_one(u) for u in batch]):
                if status == 200 and html:
                    pages.append(u)
                    soup = BeautifulSoup(html, "lxml")
                    for a in soup.find_all("a", href=True):
                        link = urllib.parse.urljoin(u, a["href"].split("#")[0])
                        p = urllib.parse.urlparse(link)
                        if p.scheme in ("http", "https") and p.hostname == base_host and link not in seen:
                            queue.append(link)

    today = datetime.now().strftime("%Y-%m-%d")
    xml = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for p in pages:
        xml.append(f"  <url><loc>{escape(p)}</loc><lastmod>{today}</lastmod></url>")
    xml.append("</urlset>")
    return web.Response(text="\n".join(xml), content_type="application/xml")


# ============================================================
# MULTI-PAGE CRAWL + BROKEN LINKS (bounded same-domain BFS)
# ============================================================
async def handle_crawl(request):
    data, err = await get_json(request)
    if err: return err
    url = data.get("url","").strip()
    if not url: return web.json_response({"error":"URL required"})
    if not url.startswith("http"): url = "https://"+url
    if not host_is_public(url): return web.json_response(SSRF_ERROR, status=400)
    limit = max(1, min(int(data.get("limit", 50) or 50), 50))
    profile = data.get("profile","")
    def _h(u):
        h = urllib.parse.urlparse(u).hostname or ""
        return h[4:] if h.startswith("www.") else h
    base_host = _h(url)
    def _norm(u):
        p = urllib.parse.urlparse(u)
        return urllib.parse.urlunparse((p.scheme, _h(u), p.path.rstrip("/") or "/", "", p.query, ""))
    seen, queue, pages, broken = set(), [url], [], []
    sem = asyncio.Semaphore(5)
    async with aiohttp.ClientSession(trust_env=True) as session:
        async def crawl_one(u):
            async with sem:
                start = time.time()
                status, html, headers, final_url = await fetch_url(u, session)
                return u, status, html, headers, final_url, time.time()-start
        while queue and len(seen) < limit:
            batch = []
            while queue and len(batch) < 5 and len(seen) < limit:
                u = queue.pop(0)
                if _norm(u) not in seen:
                    seen.add(_norm(u)); batch.append(u)
            for u, status, html, headers, final_url, elapsed in await asyncio.gather(*[crawl_one(u) for u in batch]):
                if status >= 400 or status == 0:
                    broken.append({"url": u, "status": status})
                    continue
                if "html" not in headers.get("Content-Type","text/html"):
                    continue
                r = analyze_seo(u, status, html, headers, elapsed, final_url,
                                profile=profile if u == url else "")
                pages.append({"url": u, "final_url": final_url, "status": status,
                              "score": r["score"], "title": r["meta"].get("title",""),
                              "description": r["meta"].get("description",""),
                              "word_count": r["meta"].get("word_count",0),
                              "issues": [c["name"] for c in r["checks"] if c["status"] != "pass"]})
                if status == 200 and html:
                    soup = BeautifulSoup(html, "lxml")
                    for a in soup.find_all("a", href=True):
                        link = urllib.parse.urljoin(final_url or u, a["href"].split("#")[0])
                        p = urllib.parse.urlparse(link)
                        if p.scheme in ("http","https") and _h(link) == base_host and _norm(link) not in seen:
                            # skip assets
                            if re.search(r"\.(jpg|jpeg|png|gif|webp|svg|pdf|zip|css|js|ico|mp4)$", p.path, re.I):
                                continue
                            queue.append(link)
    titles = {}
    for p in pages:
        if p["title"]: titles.setdefault(p["title"], []).append(p["url"])
    dup_titles = [{"title": t, "urls": us} for t, us in titles.items() if len(us) > 1]
    return web.json_response({
        "url": url, "pages_crawled": len(pages), "limit": limit,
        "avg_score": round(sum(p["score"] for p in pages)/len(pages)) if pages else 0,
        "broken_links": broken, "duplicate_titles": dup_titles,
        "missing_title": [p["url"] for p in pages if not p["title"]],
        "missing_description": [p["url"] for p in pages if not p["description"]],
        "pages": sorted(pages, key=lambda p: p["score"])})


# EMAIL + GSC SERVICES (same directory; no path hacks needed)
from email_service import load_config as email_cfg, save_config as email_save, send_email, build_report_html
from gsc_service import (load_config as gsc_cfg, save_config as gsc_save, get_auth_url,
                         exchange_code as gsc_exchange, get_site_summary, get_search_analytics,
                         get_url_inspection, get_sitemaps, TOKEN_FILE as GSC_TOKEN_FILE)

async def handle_email_config(request):
    data, err = await get_json(request)
    if err: return err
    cfg = email_cfg()
    cfg.update({k: data[k] for k in ["smtp_host","smtp_port","smtp_user","smtp_pass","from_name","from_email"] if k in data})
    if data.get("test"):
        cfg["enabled"] = True
        email_save(cfg)
        test = send_email(cfg["from_email"], "SEOForge Test Email", "<h2 style='color:#00d4ff'>✅ Email configured!</h2><p>SMTP is working. Reports will be sent from this address.</p>")
        return web.json_response(test)
    cfg["enabled"] = bool(cfg.get("smtp_host"))
    email_save(cfg)
    safe = {k: v for k, v in cfg.items() if k != "smtp_pass"}
    return web.json_response({"ok": True, "config": safe})

async def handle_email_get_config(request):
    cfg = email_cfg()
    safe = {k: v for k, v in cfg.items() if k != "smtp_pass"}
    safe["has_pass"] = bool(cfg.get("smtp_pass"))
    return web.json_response(safe)

async def handle_email_send_report(request):
    data, err = await get_json(request)
    if err: return err
    to = data.get("to", "")
    results = data.get("results", {})
    fixes = data.get("fixes", None)
    if not to or not results:
        return web.json_response({"ok": False, "error": "Missing 'to' or 'results'"})
    html = build_report_html(results, fixes)
    # Generate PDF
    pdf_bytes = generate_pdf_report(results, fixes)
    subject = f"🔍 SEO Report: {results.get('url','')} — Score {results.get('score',0)}/100"
    result = send_email(to, subject, html, pdf_bytes, safe_report_filename(results.get("url","")))
    return web.json_response(result)

async def handle_email_schedule(request):
    data, err = await get_json(request)
    if err: return err
    sched_file = EMAIL_SCHEDULE_FILE
    sched = json.loads(sched_file.read_text()) if sched_file.exists() else {"emails": []}
    sched["emails"].append({
        "to": data.get("to",""), "url": data.get("url",""),
        "interval": data.get("interval","weekly"),
        "created": datetime.now().isoformat(), "enabled": True
    })
    sched_file.write_text(json.dumps(sched, indent=2))
    return web.json_response({"ok": True, "schedule": sched})

# --- GSC ROUTES ---
async def handle_gsc_config(request):
    data, err = await get_json(request)
    if err: return err
    cfg = gsc_cfg()
    cfg.update({k: data[k] for k in ["client_id","client_secret","redirect_uri","property_url"] if k in data})
    gsc_save(cfg)
    return web.json_response({"ok": True, "auth_url": get_auth_url()})

async def handle_gsc_get_config(request):
    cfg = gsc_cfg()
    has_token = False
    try:
        has_token = GSC_TOKEN_FILE.exists() and bool(json.loads(GSC_TOKEN_FILE.read_text()).get("access_token"))
    except Exception as e:
        print(f"gsc token read failed: {e}")
    return web.json_response({"configured": cfg.get("configured", False) or bool(cfg.get("client_id")), "has_token": has_token, "property_url": cfg.get("property_url","")})

async def handle_gsc_callback(request):
    code = request.query.get("code")
    if not code:
        return web.Response(text="No code received", status=400)
    result = await gsc_exchange(code)
    if result.get("ok"):
        cfg = gsc_cfg()
        cfg["configured"] = True
        gsc_save(cfg)
        return web.Response(text="<h2 style='color:#22c55e'>✅ Google Search Console connected!</h2><p>You can close this tab and return to SEOForge.</p>", content_type="text/html")
    return web.Response(text=f"<h2>❌ Error: {escape(str(result.get('error','Unknown')))}</h2>", content_type="text/html")

async def handle_gsc_auth_url(request):
    url = get_auth_url()
    if not url:
        return web.json_response({"error": "GSC not configured. Set client_id and client_secret first."})
    return web.json_response({"auth_url": url})

async def handle_gsc_summary(request):
    result = await get_site_summary()
    return web.json_response(result)

async def handle_gsc_analytics(request):
    data, err = await get_json(request)
    if err: return err
    days = data.get("days", 28)
    result = await get_search_analytics(days)
    return web.json_response(result)

async def handle_gsc_inspect(request):
    data, err = await get_json(request)
    if err: return err
    url = data.get("url", "")
    result = await get_url_inspection(url)
    return web.json_response(result)

async def handle_gsc_sitemaps(request):
    result = await get_sitemaps()
    return web.json_response(result)


ADMIN_TOKEN = os.environ.get("SEOFORGE_ADMIN_TOKEN", "")
ALLOW_UNAUTH_ADMIN = os.environ.get("SEOFORGE_ALLOW_UNAUTH_ADMIN", "") == "1"
ALLOWED_ORIGIN = os.environ.get("SEOFORGE_ALLOWED_ORIGIN", "")
# Everything that reads/writes his config, mail, GSC data, schedules or history.
# Only the GSC OAuth callback is exempt (Google redirects the browser there).
ADMIN_PATHS = ("/api/email/", "/api/gsc/", "/api/schedule/", "/api/scan-history")
def _is_admin_path(path):
    return path.startswith(ADMIN_PATHS) and path != "/api/gsc/callback"
_rate = {}
def _rate_ok(ip, path):
    limit = 6 if path in ("/api/crawl", "/api/bulk", "/api/sitemap") or path.startswith("/api/ai") else 40
    now = time.time()
    hits = [t for t in _rate.get((ip, limit), []) if now - t < 60]
    if len(hits) >= limit:
        return False
    hits.append(now); _rate[(ip, limit)] = hits
    return True

@web.middleware
async def cors_middleware(request, handler):
    if request.path.startswith("/api/") and not _rate_ok(request.remote or "?", request.path):
        resp = web.json_response({"error": "Rate limit exceeded, retry in a minute"}, status=429)
    elif _is_admin_path(request.path) and not ALLOW_UNAUTH_ADMIN and not ADMIN_TOKEN:
        # Fail closed: hosting without a token must not expose admin routes.
        resp = web.json_response({"error": "Admin disabled: set SEOFORGE_ADMIN_TOKEN"}, status=503)
    elif _is_admin_path(request.path) and ADMIN_TOKEN and not hmac.compare_digest(request.headers.get("X-Admin-Token", ""), ADMIN_TOKEN):
        resp = web.json_response({"error": "Admin token required"}, status=401)
    elif request.method == "OPTIONS":
        resp = web.Response(status=204)
    else:
        resp = await handler(request)
    if ALLOWED_ORIGIN:
        resp.headers["Access-Control-Allow-Origin"] = ALLOWED_ORIGIN
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Admin-Token"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    return resp

async def start_scheduler(app):
    # create_task (not awaited) so startup completes and the server binds
    asyncio.create_task(scheduler_loop())

def main():
    app = web.Application(middlewares=[cors_middleware])
    app.on_startup.append(start_scheduler)
    app.router.add_get("/", handle_index)
    app.router.add_get("/restaurant", handle_restaurant)
    app.router.add_post("/api/analyze", handle_analyze)
    app.router.add_post("/api/ai-fixes", handle_ai_fixes)
    app.router.add_post("/api/keywords", handle_keyword_research)
    app.router.add_post("/api/competitor", handle_competitor)
    app.router.add_post("/api/content-optimize", handle_content_optimize)
    app.router.add_post("/api/robots-generate", handle_robots_generate)
    app.router.add_post("/api/schema-generate", handle_schema_generate)
    app.router.add_post("/api/sitemap", handle_sitemap)
    app.router.add_post("/api/crawl", handle_crawl)
    app.router.add_post("/api/bulk", handle_bulk_analyze)
    app.router.add_post("/api/page-speed", handle_page_speed)
    app.router.add_post("/api/social-preview", handle_social_preview)
    app.router.add_post("/api/pdf-report", handle_pdf_report)
    app.router.add_post("/api/domain-authority", handle_domain_authority)
    app.router.add_post("/api/schedule/add", handle_schedule_add)
    app.router.add_get("/api/schedule/list", handle_schedule_list)
    app.router.add_post("/api/schedule/run", handle_schedule_run)
    app.router.add_get("/api/scan-history", handle_scan_history)
    app.router.add_get("/static/{filename}", handle_static)

    app.router.add_post("/api/email/config", handle_email_config)
    app.router.add_get("/api/email/config", handle_email_get_config)
    app.router.add_post("/api/email/send-report", handle_email_send_report)
    app.router.add_post("/api/email/schedule", handle_email_schedule)
    app.router.add_get("/api/gsc/config", handle_gsc_get_config)
    app.router.add_post("/api/gsc/config", handle_gsc_config)
    app.router.add_get("/api/gsc/auth-url", handle_gsc_auth_url)
    app.router.add_get("/api/gsc/callback", handle_gsc_callback)
    app.router.add_post("/api/gsc/summary", handle_gsc_summary)
    app.router.add_post("/api/gsc/analytics", handle_gsc_analytics)
    app.router.add_post("/api/gsc/inspect", handle_gsc_inspect)
    app.router.add_get("/api/gsc/sitemaps", handle_gsc_sitemaps)
    print(f"\n{'='*60}\n  🔍 SEOForge v2.0 — Full SEO Platform\n  http://{HOST}:{PORT}\n  AI: {'OmniRoute ('+OMNIROUTE_MODEL+')' if OMNIROUTE_URL else 'OmniRoute ✗ (OMNIROUTE_URL not set)'}\n  PDF: ✓ | Scheduled: ✓ | Domain Auth: ✓\n  {len(app.router.routes())} routes\n{'='*60}\n")
    web.run_app(app, host=HOST, port=PORT, print=None)

if __name__ == "__main__":
    main()
