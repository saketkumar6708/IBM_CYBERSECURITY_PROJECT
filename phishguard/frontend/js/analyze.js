function renderAnalysisResult(record) {
  const box = document.getElementById("resultPanel");
  if (!box || !record) return;
  const d = record.analysis_details || {};
  const cls = record.classification;

  const borderColor = cls === "Phishing" ? "#ef4444" : cls === "Suspicious" ? "#f59e0b" : "#10b981";
  box.style.borderColor = borderColor;
  box.classList.remove("d-none");

  const urlsHtml = (d.suspicious_urls || []).length
    ? d.suspicious_urls.map((u) => `<li class="text-danger"><code>${escapeHtml(u.url)}</code> — ${escapeHtml(u.reasons.join(", "))}</li>`).join("")
    : `<li class="text-muted-cyber">No suspicious URLs flagged.</li>`;

  const kwHtml = (d.suspicious_keywords || []).length
    ? d.suspicious_keywords.map((k) => `<span class="badge bg-secondary me-1 mb-1">${escapeHtml(k)}</span>`).join("")
    : `<span class="text-muted-cyber">None detected</span>`;

  const indHtml = (d.indicators || []).map((i) => `<li>${escapeHtml(i)}</li>`).join("");
  const recHtml = (d.recommendations || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("");

  box.innerHTML = `
    <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
      <div>
        <h4 class="mb-1">Classification: ${classificationBadge(cls)}</h4>
        <div class="small text-muted-cyber">Risk Level: <strong>${escapeHtml(d.risk_level || "")}</strong> | ML Probability: <strong>${d.ml_score_percent ?? ""}%</strong> | Rule Score: <strong>${d.rule_score ?? ""}/100</strong></div>
      </div>
      <div class="text-end">
        <div class="fs-3 fw-bold" style="color:${borderColor}">${record.risk_score}/100</div>
        <div class="small text-muted-cyber">Threat Risk Score</div>
      </div>
    </div>
    <hr class="border-secondary"/>
    <div class="row g-3">
      <div class="col-md-6">
        <h6>Suspicious Indicators & Explanations</h6>
        <ul class="small mb-3">${indHtml}</ul>
        <h6>Suspicious Keywords</h6>
        <div class="mb-3">${kwHtml}</div>
      </div>
      <div class="col-md-6">
        <h6>Detected Suspicious URLs (Safe Preview — Do Not Click)</h6>
        <ul class="small mb-3">${urlsHtml}</ul>
        <h6>Sender Information</h6>
        <div class="small text-muted-cyber mb-3">
          <div><strong>From:</strong> ${escapeHtml(record.sender)}</div>
          <div><strong>Domain:</strong> ${escapeHtml(d.sender_info?.domain || "N/A")}</div>
          <div><strong>Reply-To:</strong> ${escapeHtml(d.sender_info?.reply_to || "N/A")}</div>
        </div>
      </div>
    </div>
    <h6>Recommended Security Actions</h6>
    <ul class="small mb-0 text-info">${recHtml}</ul>
  `;
  box.scrollIntoView({ behavior: "smooth" });
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

document.addEventListener("DOMContentLoaded", () => {
  if (!requireAuth()) return;
  document.getElementById("logoutBtn")?.addEventListener("click", () => {
    clearSession();
    window.location.href = "login.html";
  });

  const pasteForm = document.getElementById("pasteEmailForm");
  const uploadForm = document.getElementById("uploadEmlForm");
  const loader = document.getElementById("analyzeLoader");

  pasteForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const subject = document.getElementById("emailSubject").value.trim();
    const sender = document.getElementById("emailSender").value.trim();
    const body = document.getElementById("emailBody").value.trim();
    loader.classList.remove("d-none");
    try {
      const res = await apiRequest("/analyze", {
        method: "POST",
        body: JSON.stringify({ subject, sender, body }),
      });
      renderAnalysisResult(res.analysis);
      showToast("Email analyzed successfully!", "success");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      loader.classList.add("d-none");
    }
  });

  uploadForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fileInput = document.getElementById("emlFileInput");
    if (!fileInput.files.length) {
      showToast("Please choose an .eml file first.", "error");
      return;
    }
    const formData = new FormData();
    formData.append("file", fileInput.files[0]);
    loader.classList.remove("d-none");
    try {
      const res = await apiRequest("/analyze/upload", {
        method: "POST",
        body: formData,
      });
      renderAnalysisResult(res.analysis);
      showToast(".eml file analyzed successfully!", "success");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      loader.classList.add("d-none");
    }
  });
});
