import ssl
import socket
import requests
import dns.resolver
from datetime import datetime
from urllib.parse import urlparse
from flask import Flask, request, render_template_string

app = Flask(__name__)

HTML_PAGE = """
<!DOCTYPE html>
<html dir="rtl" lang="ar">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>حصين | فاحص أمان المواقع</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: system-ui, -apple-system, sans-serif; }
        body { background-color: #0f172a; color: #f1f5f9; padding: 20px 15px; line-height: 1.6; }
        .container { max-width: 650px; margin: 0 auto; }
        .header { text-align: center; margin-bottom: 25px; }
        .badge { background: rgba(16, 185, 129, 0.15); color: #34d399; padding: 4px 12px; border-radius: 20px; font-size: 12px; border: 1px solid rgba(16, 185, 129, 0.3); }
        h1 { font-size: 28px; margin-top: 10px; color: #ffffff; }
        .subtitle { color: #94a3b8; font-size: 14px; margin-top: 5px; }
        .search-box { background: #1e293b; padding: 15px; border-radius: 12px; border: 1px solid #334155; display: flex; flex-direction: column; gap: 10px; }
        input[type="text"] { width: 100%; background: #0f172a; color: #fff; border: 1px solid #334155; padding: 12px; border-radius: 8px; font-size: 15px; direction: ltr; text-align: left; }
        input[type="text"]:focus { outline: none; border-color: #10b981; }
        button { width: 100%; background: #10b981; color: #fff; border: none; padding: 12px; border-radius: 8px; font-size: 16px; font-weight: bold; cursor: pointer; }
        button:hover { background: #059669; }
        .error { margin-top: 20px; background: rgba(239, 68, 68, 0.15); border: 1px solid #ef4444; color: #fca5a5; padding: 12px; border-radius: 10px; text-align: center; font-size: 14px; }
        .report-card { margin-top: 25px; background: #1e293b; border-radius: 12px; border: 1px solid #334155; overflow: hidden; }
        .report-header { padding: 20px; border-bottom: 1px solid #334155; display: flex; justify-content: space-between; align-items: center; }
        .domain-name { font-size: 20px; font-weight: bold; direction: ltr; }
        .font-size: 26px; font-weight: 800; }
        .score-high { color: #34d399; }
        .score-mid { color: #fbbf24; }
        .score-low { color: #f87171; }
        .check-item { padding: 16px 20px; border-bottom: 1px solid #334155; }
        .check-item:last-child { border-bottom: none; }
        .check-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
        .check-title { font-weight: bold; font-size: 15px; }
        .tag { font-size: 12px; padding: 3px 10px; border-radius: 15px; white-space: nowrap; }
        .tag-pass { background: rgba(16, 185, 129, 0.2); color: #34d399; }
        .tag-warn { background: rgba(245, 158, 11, 0.2); color: #fbbf24; }
        .tag-fail { background: rgba(239, 68, 68, 0.2); color: #f87171; }
        .check-detail { color: #cbd5e1; font-size: 13px; margin-top: 6px; }
        .fix-box { margin-top: 10px; background: #0f172a; padding: 10px; border-radius: 8px; border: 1px solid #334155; font-size: 12px; color: #94a3b8; }
        .fix-box strong { color: #34d399; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <span class="badge">أداة التدقيق الأمني السريع</span>
            <h1>🛡️ حصين (Haseen)</h1>
            <p class="subtitle">افحص ثغرات موقعك وشهادة التشفير وحماية البريد الإلكتروني في ثوانٍ</p>
        </div>

        <form method="POST" class="search-box">
            <input type="text" name="url" placeholder="أدخل رابط الموقع (مثال: google.com)" required>
            <button type="submit">ابدأ الفحص الآن</button>
        </form>

        {% if result and result.error %}
        <div class="error">{{ result.error }}</div>
        {% endif %}

        {% if result and not result.error %}
        <div class="report-card">
            <div class="report-header">
                <div>
                    <div style="font-size: 12px; color: #94a3b8;">تقرير الفحص للنطاق:</div>
                    <div class="domain-name">{{ result.domain }}</div>
                </div>
                <div class="score-box">
                    <div class="score {{ 'score-high' if result.score >= 80 else ('score-mid' if result.score >= 50 else 'score-low') }}">
                        {{ result.score }}/100
                    </div>
                    <div style="font-size: 11px; color: #94a3b8;">تقييم الأمان</div>
                </div>
            </div>

            {% for item in result.checks %}
            <div class="check-item">
                <div class="check-top">
                    <div class="check-title">{{ item.title }}</div>
                    {% if item.status == 'pass' %}
                        <span class="tag tag-pass">آمن ✅</span>
                    {% elif item.status == 'warn' %}
                        <span class="tag tag-warn">تحذير ⚠️</span>
                    {% else %}
                        <span class="tag tag-fail">خطر ❌</span>
                    {% endif %}
                </div>
                <div class="check-detail">{{ item.detail }}</div>
                {% if item.status != 'pass' %}
                <div class="fix-box">
                    <strong>كيفية الإصلاح:</strong> {{ item.fix }}
                </div>
                {% endif %}
            </div>
            {% endfor %}
        </div>
        {% endif %}
    </div>
</body>
</html>
"""

def get_ssl_expiry(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (expiry_date - datetime.utcnow()).days
                return {"valid": True, "days_left": days_left}
    except Exception:
        return {"valid": False, "days_left": 0}

def check_dns_security(domain):
    root_domain = domain.replace("www.", "")
    spf = False
    dmarc = False
    try:
        txt_records = dns.resolver.resolve(root_domain, 'TXT')
        for rdata in txt_records:
            if 'v=spf1' in str(rdata):
                spf = True
    except Exception:
        pass

    try:
        dmarc_records = dns.resolver.resolve(f'_dmarc.{root_domain}', 'TXT')
        for rdata in dmarc_records:
            if 'v=DMARC1' in str(rdata):
                dmarc = True
    except Exception:
        pass

    return {"spf": spf, "dmarc": dmarc}

def run_full_scan(raw_url):
    if not raw_url.startswith(("http://", "https://")):
        url = "https://" + raw_url.strip()
    else:
        url = raw_url.strip()

    parsed = urlparse(url)
    domain = parsed.netloc.split(":")[0]
    
    score = 0
    checks = []

    ssl_info = get_ssl_expiry(domain)
    if ssl_info["valid"] and ssl_info["days_left"] > 0:
        score += 30
        checks.append({
            "title": "شهادة التشفير (SSL/HTTPS)",
            "status": "pass",
            "detail": f"مفعّلة وتنتهي خلال {ssl_info['days_left']} يوماً.",
            "fix": "لا يلزم أي إجراء."
        })
    else:
        checks.append({
            "title": "شهادة التشفير (SSL/HTTPS)",
            "status": "fail",
            "detail": "الشهادة غير صالحة أو الموقع لا يدعم HTTPS.",
            "fix": "قم بتثبيت شهادة SSL مجانية عبر Let's Encrypt أو Cloudflare."
        })

    try:
        response = requests.get(url, timeout=6)
        headers = response.headers

        if "X-Frame-Options" in headers or "Content-Security-Policy" in headers:
            score += 20
            checks.append({
                "title": "الحماية من اختطاف النقرات (Clickjacking)",
                "status": "pass",
                "detail": "ترويسة X-Frame-Options أو CSP مفعّلة.",
                "fix": "لا يلزم أي إجراء."
            })
        else:
            checks.append({
                "title": "الحماية من اختطاف النقرات (Clickjacking)",
                "status": "warn",
                "detail": "ترويسة X-Frame-Options مفقودة.",
                "fix": "أضف الترويسة: X-Frame-Options: SAMEORIGIN في إعدادات الخادم."
            })

        if "Strict-Transport-Security" in headers:
            score += 20
            checks.append({
                "title": "إجبار الاتصال المشفر (HSTS)",
                "status": "pass",
                "detail": "المتصفحات مجبرة على الاتصال عبر HTTPS فقط.",
                "fix": "لا يلزم أي إجراء."
            })
        else:
            checks.append({
                "title": "إجبار الاتصال المشفر (HSTS)",
                "status": "warn",
                "detail": "خاصية HSTS غير مفعّلة.",
                "fix": "فعّل Strict-Transport-Security لحماية الزوار."
            })

        if "Server" not in headers:
            score += 10
            checks.append({
                "title": "إخفاء هوية الخادم (Server Banner)",
                "status": "pass",
                "detail": "الخادم لا يكشف نوعه أو رقم إصداره.",
                "fix": "لا يلزم أي إجراء."
            })
        else:
            checks.append({
                "title": "إخفاء هوية الخادم (Server Banner)",
                "status": "warn",
                "detail": f"الخادم يكشف معلوماته: {headers['Server']}",
                "fix": "أخفِ ترويسة Server في إعدادات الخادم."
            })

    except Exception:
    
        return {"error": "تعذر الاتصال بالموقع. تأكد من اتصالك بالإنترنت ومن صحة الرابط."}

    dns_info = check_dns_security(domain)
    if dns_info["spf"] and dns_info["dmarc"]:
        score += 20
        checks.append({
            "title": "حماية البريد من الانتحال (SPF & DMARC)",
            "status": "pass",
            "detail": "سجلات SPF و DMARC مفعلة لحماية نطاقك من انتحال البريد.",
            "fix": "لا يلزم أي إجراء."
        })
    else:
        checks.append({
            "title": "حماية البريد من الانتحال (SPF & DMARC)",
            "status": "warn",
            "detail": "أحد سجلات حماية البريد (SPF أو DMARC) غير مكتمل.",
            "fix": "أضف سجلات SPF و DMARC في إعدادات DNS الخاصة بنطاقك."
        })

    if ssl_info.get("valid"):
        score += 30
        checks.append({
            "title": "شهادة الأمان والتشفير (SSL/TLS)",
            "status": "pass",
            "detail": f"الشهادة صالحة وتنتهي في {ssl_info.get('expires', 'غير محدد')}.",
            "fix": "لا يلزم أي إجراء."
        })
    else:
        checks.append({
            "title": "شهادة الأمان والتشفير (SSL/TLS)",
            "status": "fail",
            "detail": "الموقع لا يستخدم شهادة SSL صالحة أو أن الاتصال غير مشفر.",
            "fix": "فعّل شهادة SSL مجانية (مثل Let's Encrypt) وأعد توجيه HTTP إلى HTTPS."
        })

    return {
        "domain": domain,
        "score": min(score, 100),
        "checks": checks
    }

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None
    url_input = ""
    if request.method == "POST":
        url_input = request.form.get("url", "").strip()
        if not url_input:
            error = "يرجى إدخال رابط الموقع أولاً."
        else:
            scan_data = run_full_scan(url_input)
            if "error" in scan_data:
                error = scan_data["error"]
            else:
                result = scan_data
    return render_template_string(HTML_PAGE, result=result, error=error, url=url_input)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

