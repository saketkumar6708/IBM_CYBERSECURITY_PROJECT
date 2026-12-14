let historyCache = [];

async function loadHistory() {
  const search = document.getElementById("historySearch")?.value.trim() || "";
  const classification = document.getElementById("historyFilter")?.value || "";
  const params = new URLSearchParams();
  if (search) params.set("search", search);
  if (classification) params.set("classification", classification);

  try {
    const res = await apiRequest(`/history?${params.toString()}`);
    historyCache = res.history || [];
    renderHistoryTable(historyCache);

    const urlParams = new URLSearchParams(window.location.search);
    const focusId = urlParams.get("id");
    if (focusId) {
      openDetailModal(Number(focusId));
    }
  } catch (err) {
    showToast(err.message, "error");
  }
}

function renderHistoryTable(items) {
  const tbody = document.getElementById("historyTableBody");
  if (!tbody) return;
  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="text-center text-muted-cyber py-4">No matching analysis records found.</td></tr>`;
    return;
  }
  tbody.innerHTML = items.map((r) => `
    <tr>
      <td>${escapeHtml(r.subject)}</td>
      <td>${escapeHtml(r.sender)}</td>
      <td>${classificationBadge(r.classification)}</td>
      <td><strong>${r.risk_score}</strong>/100</td>
      <td class="small text-muted-cyber">${escapeHtml(String(r.created_at || "").replace("T", " ").slice(0, 19))}</td>
      <td>
        <button class="btn btn-sm btn-outline-info me-1" onclick="openDetailModal(${r.id})">View</button>
        <button class="btn btn-sm btn-outline-danger" onclick="deleteRecord(${r.id})">Delete</button>
      </td>
    </tr>
  `).join("");
}

async function openDetailModal(id) {
  try {
    const res = await apiRequest(`/history/${id}`);
    const r = res.analysis;
    const d = r.analysis_details || {};
    document.getElementById("detailModalTitle").textContent = r.subject;
    document.getElementById("detailModalBody").innerHTML = `
      <div class="mb-2"><strong>Sender:</strong> ${escapeHtml(r.sender)} | <strong>Classification:</strong> ${classificationBadge(r.classification)} | <strong>Risk Score:</strong> ${r.risk_score}/100</div>
      <div class="mb-3"><strong>Indicators:</strong><ul>${(d.indicators || []).map(i => `<li>${escapeHtml(i)}</li>`).join("")}</ul></div>
      <div class="mb-3"><strong>Recommendations:</strong><ul>${(d.recommendations || []).map(i => `<li>${escapeHtml(i)}</li>`).join("")}</ul></div>
      <div><strong>Email Content Preview:</strong><pre class="p-3 rounded bg-dark text-light small mt-1" style="white-space:pre-wrap;max-height:220px;overflow:auto;">${escapeHtml(r.email_content || "")}</pre></div>
    `;
    const modal = new bootstrap.Modal(document.getElementById("detailModal"));
    modal.show();
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function deleteRecord(id) {
  if (!confirm("Delete this analysis record permanently?")) return;
  try {
    await apiRequest(`/history/${id}`, { method: "DELETE" });
    showToast("Record deleted.", "success");
    loadHistory();
  } catch (err) {
    showToast(err.message, "error");
  }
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
  document.getElementById("historySearch")?.addEventListener("input", () => loadHistory());
  document.getElementById("historyFilter")?.addEventListener("change", () => loadHistory());
  loadHistory();
});
