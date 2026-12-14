document.addEventListener("DOMContentLoaded", async () => {
  if (!requireAuth()) return;
  const user = getCurrentUser();
  const userLabel = document.getElementById("navUserName");
  if (userLabel && user) userLabel.textContent = user.name;

  document.getElementById("logoutBtn")?.addEventListener("click", async () => {
    try { await apiRequest("/logout", { method: "POST" }); } catch {}
    clearSession();
    window.location.href = "login.html";
  });

  try {
    const res = await apiRequest("/dashboard/stats");
    const s = res.stats;
    document.getElementById("statTotal").textContent = s.total_analyzed;
    document.getElementById("statSafe").textContent = s.safe_count;
    document.getElementById("statSuspicious").textContent = s.suspicious_count;
    document.getElementById("statPhishing").textContent = s.phishing_count;
    document.getElementById("statAccuracy").textContent =
      s.model_accuracy !== null && s.model_accuracy !== undefined ? `${s.model_accuracy}%` : "N/A";

    const ctxDist = document.getElementById("classificationChart");
    if (ctxDist && window.Chart) {
      new Chart(ctxDist, {
        type: "doughnut",
        data: {
          labels: ["Safe", "Suspicious", "Phishing"],
          datasets: [{
            data: [s.safe_count, s.suspicious_count, s.phishing_count],
            backgroundColor: ["#10b981", "#f59e0b", "#ef4444"],
            borderWidth: 0
          }]
        },
        options: {
          plugins: { legend: { labels: { color: "#e2e8f0" } } }
        }
      });
    }

    const recent = s.recent_analyses || [];
    const ctxRisk = document.getElementById("riskTrendChart");
    if (ctxRisk && window.Chart) {
      const reversed = [...recent].reverse();
      new Chart(ctxRisk, {
        type: "bar",
        data: {
          labels: reversed.map((r, i) => `#${i + 1} (${r.classification})`),
          datasets: [{
            label: "Risk Score (0–100)",
            data: reversed.map((r) => r.risk_score),
            backgroundColor: "#3b82f6",
            borderRadius: 6
          }]
        },
        options: {
          scales: {
            x: { ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } },
            y: { min: 0, max: 100, ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.1)" } }
          },
          plugins: { legend: { labels: { color: "#e2e8f0" } } }
        }
      });
    }

    const tbody = document.getElementById("recentTableBody");
    if (tbody) {
      if (!recent.length) {
        tbody.innerHTML = `<tr><td colspan="5" class="text-center text-muted-cyber py-4">No emails analyzed yet. Go to <a href="analyze.html">Analyze Email</a> to test one.</td></tr>`;
      } else {
        tbody.innerHTML = recent.map((item) => `
          <tr>
            <td>${escapeHtml(item.subject)}</td>
            <td>${escapeHtml(item.sender)}</td>
            <td>${classificationBadge(item.classification)}</td>
            <td><strong>${item.risk_score}</strong>/100</td>
            <td><a class="btn btn-sm btn-outline-info" href="history.html?id=${item.id}">Report</a></td>
          </tr>
        `).join("");
      }
    }
  } catch (err) {
    showToast(err.message, "error");
  }
});

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
