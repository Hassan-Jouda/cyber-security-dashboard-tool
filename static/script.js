function loadingBox(message = "جاري المعالجة...") {
    return `<div class="alert alert-info">${message}</div>`;
}

function errorBox(message) {
    return `<div class="alert alert-danger">❌ ${message}</div>`;
}

function listItems(items) {
    if (!items || items.length === 0) return "<li>No issues found.</li>";
    return items.map(item => `<li>${item}</li>`).join("");
}

function renderKeyValueTable(obj) {
    if (!obj || Object.keys(obj).length === 0) {
        return "<p class='small text-muted'>No data found.</p>";
    }

    const rows = Object.entries(obj).map(([key, value]) => `
        <tr>
            <td><strong>${key}</strong></td>
            <td class="text-break">${typeof value === "object" ? JSON.stringify(value) : value}</td>
        </tr>
    `).join("");

    return `
        <div class="table-responsive metadata-table">
            <table class="table table-sm table-bordered">
                <tbody>${rows}</tbody>
            </table>
        </div>
    `;
}

async function scanSite() {
    const url = document.getElementById("siteUrl").value;
    const result = document.getElementById("siteResult");

    if (!url) return result.innerHTML = errorBox("أدخل رابط الموقع أولاً.");
    result.innerHTML = loadingBox("جاري فحص الموقع...");

    try {
        const response = await fetch("/api/site-scan", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({url})
        });

        const data = await response.json();
        if (!response.ok) return result.innerHTML = errorBox(data.error || "حدث خطأ أثناء الفحص.");

        const headersRows = Object.entries(data.security_headers).map(([header, info]) => `
            <tr>
                <td>${header}</td>
                <td>${info.present ? "✅ موجود" : "❌ غير موجود"}</td>
                <td class="small text-muted">${info.description}</td>
            </tr>
        `).join("");

        result.innerHTML = `
            <div class="alert alert-${data.color}">
                <strong>Security Score:</strong> ${data.security_score}% - ${data.level}
            </div>
            <div class="progress mb-3">
                <div class="progress-bar bg-${data.color}" style="width:${data.security_score}%">${data.security_score}%</div>
            </div>
            <p class="small mb-1"><strong>Status Code:</strong> ${data.status_code}</p>
            <p class="small mb-1"><strong>Final URL:</strong> ${data.final_url}</p>
            <p class="small"><strong>HTTPS:</strong> ${data.https ? "✅ آمن" : "❌ غير مشفر"}</p>
            <h6>Security Headers</h6>
            <div class="table-responsive"><table class="table table-sm table-bordered"><tbody>${headersRows}</tbody></table></div>
            <h6>URL Warnings</h6>
            <ul class="small">${listItems(data.url_warnings)}</ul>
        `;

        loadHistory();
    } catch {
        result.innerHTML = errorBox("تعذر الاتصال بالسيرفر.");
    }
}

async function checkPassword() {
    const password = document.getElementById("passwordInput").value;
    const result = document.getElementById("passwordResult");

    if (!password) return result.innerHTML = errorBox("أدخل كلمة المرور أولاً.");
    result.innerHTML = loadingBox("جاري التحليل...");

    try {
        const response = await fetch("/api/password", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({password})
        });

        const data = await response.json();

        result.innerHTML = `
            <div class="alert alert-${data.color}">
                <strong>Strength:</strong> ${data.strength} (${data.score}/${data.max_score})
            </div>
            <div class="progress mb-3">
                <div class="progress-bar bg-${data.color}" style="width:${data.percentage}%">${data.percentage}%</div>
            </div>
            <p class="small"><strong>Estimated Resistance:</strong> ${data.estimated_crack_resistance}</p>
            <h6>Feedback</h6>
            <ul class="small">${listItems(data.feedback)}</ul>
        `;

        loadHistory();
    } catch {
        result.innerHTML = errorBox("تعذر تحليل كلمة المرور.");
    }
}

async function checkEmail() {
    const email = document.getElementById("emailInput").value;
    const result = document.getElementById("emailResult");

    if (!email) return result.innerHTML = errorBox("أدخل نص الإيميل أولاً.");
    result.innerHTML = loadingBox("جاري فحص الإيميل...");

    try {
        const response = await fetch("/api/email-check", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({email})
        });

        const data = await response.json();

        result.innerHTML = `
            <div class="alert alert-${data.color}">
                <strong>Risk Level:</strong> ${data.risk} | Score: ${data.score}
            </div>
            <h6>Findings</h6>
            <ul class="small">${listItems(data.findings)}</ul>
            <h6>Links Found</h6>
            <ul class="small">${listItems(data.links_found)}</ul>
        `;

        loadHistory();
    } catch {
        result.innerHTML = errorBox("تعذر فحص الإيميل.");
    }
}

async function analyzeFile() {
    const file = document.getElementById("fileInput").files[0];
    const result = document.getElementById("fileResult");

    if (!file) return result.innerHTML = errorBox("اختر ملفاً أولاً.");
    result.innerHTML = loadingBox("جاري تحليل الملف...");

    const formData = new FormData();
    formData.append("file", file);

    try {
        const response = await fetch("/api/analyze-file", {
            method: "POST",
            body: formData
        });

        const data = await response.json();
        if (!response.ok) return result.innerHTML = errorBox(data.error || "حدث خطأ أثناء تحليل الملف.");

        const warnings = [
            ...(data.general_warnings || []),
            ...((data.analysis && data.analysis.warnings) || [])
        ];

        const metadata = data.analysis && data.analysis.metadata ? data.analysis.metadata : {};
        let vtHtml = "";

        if (data.virustotal) {
            if (data.virustotal.enabled === false) {
                vtHtml = `<div class="alert alert-secondary small">${data.virustotal.message}</div>`;
            } else if (data.virustotal.error) {
                vtHtml = `<div class="alert alert-warning small">${data.virustotal.error}</div>`;
            } else if (data.virustotal.found === false) {
                vtHtml = `<div class="alert alert-info small">${data.virustotal.message}</div>`;
            } else {
                vtHtml = `
                    <div class="alert alert-${data.virustotal.color}">
                        <strong>VirusTotal Verdict:</strong> ${data.virustotal.verdict}
                    </div>
                    ${renderKeyValueTable(data.virustotal.stats)}
                `;
            }
        }

        result.innerHTML = `
            <div class="alert ${warnings.length ? "alert-warning" : "alert-success"}">
                ${warnings.length ? "⚠️ Metadata warnings found." : "✅ No obvious metadata privacy warnings."}
            </div>

            <p class="small mb-1"><strong>Filename:</strong> ${data.filename}</p>
            <p class="small mb-1"><strong>Extension:</strong> ${data.extension}</p>
            <p class="small mb-1"><strong>Size:</strong> ${data.size_bytes} bytes</p>

            <h6 class="mt-3">Hashes</h6>
            <div class="hash-box small">
                <p><strong>MD5:</strong> ${data.hashes.md5}</p>
                <p><strong>SHA1:</strong> ${data.hashes.sha1}</p>
                <p><strong>SHA256:</strong> ${data.hashes.sha256}</p>
            </div>

            <h6 class="mt-3">VirusTotal</h6>
            ${vtHtml}

            <h6 class="mt-3">Warnings</h6>
            <ul class="small">${listItems(warnings)}</ul>

            <h6 class="mt-3">Metadata</h6>
            ${renderKeyValueTable(metadata)}
        `;

        document.getElementById("hashInput").value = data.hashes.sha256;
        loadHistory();
    } catch {
        result.innerHTML = errorBox("تعذر تحليل الملف.");
    }
}

async function cleanMetadata() {
    const file = document.getElementById("fileInput").files[0];
    const result = document.getElementById("fileResult");

    if (!file) return result.innerHTML = errorBox("اختر صورة أولاً.");
    result.innerHTML = loadingBox("جاري تنظيف Metadata...");

    const formData = new FormData();
    formData.append("file", file);

    try {
        const response = await fetch("/api/clean-metadata", {
            method: "POST",
            body: formData
        });

        const data = await response.json();
        if (!response.ok) return result.innerHTML = errorBox(data.error || "تعذر تنظيف Metadata.");

        result.innerHTML = `
            <div class="alert alert-success">
                ✅ ${data.message}
            </div>
            <a href="${data.download_url}" class="btn btn-success w-100">تحميل الملف النظيف</a>
        `;

        loadHistory();
    } catch {
        result.innerHTML = errorBox("تعذر تنظيف Metadata.");
    }
}

async function lookupHash() {
    const sha256 = document.getElementById("hashInput").value;
    const result = document.getElementById("hashResult");

    if (!sha256) return result.innerHTML = errorBox("أدخل SHA256 أولاً.");
    result.innerHTML = loadingBox("جاري البحث في VirusTotal...");

    try {
        const response = await fetch("/api/hash-lookup", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({sha256})
        });

        const data = await response.json();
        if (!response.ok) return result.innerHTML = errorBox(data.error || "تعذر البحث.");

        if (data.enabled === false) {
            result.innerHTML = `<div class="alert alert-secondary">${data.message}</div>`;
        } else if (data.error) {
            result.innerHTML = errorBox(data.error);
        } else if (data.found === false) {
            result.innerHTML = `<div class="alert alert-info">${data.message}</div>`;
        } else {
            result.innerHTML = `
                <div class="alert alert-${data.color}">
                    <strong>Verdict:</strong> ${data.verdict}
                </div>
                ${renderKeyValueTable(data.stats)}
            `;
        }

        loadHistory();
    } catch {
        result.innerHTML = errorBox("تعذر الاتصال.");
    }
}

async function checkReputation() {
    const target = document.getElementById("repInput").value;
    const result = document.getElementById("repResult");

    if (!target) return result.innerHTML = errorBox("أدخل IP أو Domain.");
    result.innerHTML = loadingBox("جاري فحص السمعة...");

    try {
        const response = await fetch("/api/ip-domain-reputation", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({target})
        });

        const data = await response.json();
        if (!response.ok) return result.innerHTML = errorBox(data.error || "تعذر الفحص.");

        result.innerHTML = `
            <div class="alert ${data.warnings.length ? "alert-warning" : "alert-success"}">
                ${data.warnings.length ? "⚠️ بعض المؤشرات تحتاج مراجعة." : "✅ لا توجد مؤشرات واضحة."}
            </div>
            ${renderKeyValueTable(data)}
        `;

        loadHistory();
    } catch {
        result.innerHTML = errorBox("تعذر الاتصال.");
    }
}

async function expandUrl() {
    const url = document.getElementById("urlExpandInput").value;
    const result = document.getElementById("urlExpandResult");

    if (!url) return result.innerHTML = errorBox("أدخل رابطاً.");
    result.innerHTML = loadingBox("جاري توسيع الرابط...");

    try {
        const response = await fetch("/api/url-expander", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({url})
        });

        const data = await response.json();
        if (!response.ok) return result.innerHTML = errorBox(data.error || "تعذر توسيع الرابط.");

        result.innerHTML = `
            <div class="alert ${data.warnings.length ? "alert-warning" : "alert-success"}">
                Redirects: ${data.redirect_count}
            </div>
            <p class="small"><strong>Original:</strong> ${data.original_url}</p>
            <p class="small"><strong>Final:</strong> ${data.final_url}</p>
            <h6>Warnings</h6>
            <ul class="small">${listItems(data.warnings)}</ul>
            <h6>Redirect Chain</h6>
            ${renderKeyValueTable(data.redirect_chain)}
        `;

        loadHistory();
    } catch {
        result.innerHTML = errorBox("تعذر الاتصال.");
    }
}

async function inspectSSL() {
    const domain = document.getElementById("sslInput").value;
    const result = document.getElementById("sslResult");

    if (!domain) return result.innerHTML = errorBox("أدخل الدومين.");
    result.innerHTML = loadingBox("جاري فحص شهادة SSL...");

    try {
        const response = await fetch("/api/ssl-inspector", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({domain})
        });

        const data = await response.json();
        if (!response.ok) return result.innerHTML = errorBox(data.error || "تعذر الفحص.");

        result.innerHTML = `
            <div class="alert alert-${data.color}">
                <strong>Status:</strong> ${data.status} | Days left: ${data.days_left}
            </div>
            ${renderKeyValueTable(data)}
        `;

        loadHistory();
    } catch {
        result.innerHTML = errorBox("تعذر الاتصال.");
    }
}

async function loadHistory() {
    const result = document.getElementById("historyResult");

    try {
        const response = await fetch("/api/history");
        const data = await response.json();

        if (!data.length) {
            result.innerHTML = "<p class='text-muted small mt-3'>لا يوجد سجل بعد.</p>";
            return;
        }

        const rows = data.map(item => `
            <tr>
                <td>${item.time}</td>
                <td>${item.tool}</td>
                <td>${item.summary}</td>
            </tr>
        `).join("");

        result.innerHTML = `
            <div class="table-responsive mt-3">
                <table class="table table-sm table-bordered">
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Tool</th>
                            <th>Summary</th>
                        </tr>
                    </thead>
                    <tbody>${rows}</tbody>
                </table>
            </div>
        `;
    } catch {
        result.innerHTML = errorBox("تعذر تحميل السجل.");
    }
}

async function clearHistory() {
    await fetch("/api/history/clear", {method: "POST"});
    loadHistory();
}

document.addEventListener("DOMContentLoaded", loadHistory);
