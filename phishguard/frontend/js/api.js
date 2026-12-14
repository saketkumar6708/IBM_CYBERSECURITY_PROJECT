const API_BASE = "http://localhost:5000/api";

function getToken() {
  return localStorage.getItem("pg_token");
}

function setSession(token, user) {
  localStorage.setItem("pg_token", token);
  localStorage.setItem("pg_user", JSON.stringify(user));
}

function clearSession() {
  localStorage.removeItem("pg_token");
  localStorage.removeItem("pg_user");
}

function getCurrentUser() {
  try {
    return JSON.parse(localStorage.getItem("pg_user") || "null");
  } catch {
    return null;
  }
}

function requireAuth() {
  if (!getToken()) {
    window.location.href = "login.html";
    return false;
  }
  return true;
}

function showToast(message, type = "info") {
  let container = document.getElementById("toastContainer");
  if (!container) {
    container = document.createElement("div");
    container.id = "toastContainer";
    container.className = "toast-container-custom";
    document.body.appendChild(container);
  }
  const el = document.createElement("div");
  el.className = "cyber-toast";
  if (type === "error") el.style.borderColor = "#ef4444";
  if (type === "success") el.style.borderColor = "#10b981";
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

async function apiRequest(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  const token = getToken();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  if (!(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(`${API_BASE}${path}`, Object.assign({}, options, { headers }));
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    clearSession();
    if (!window.location.pathname.endsWith("login.html") && !window.location.pathname.endsWith("register.html")) {
      window.location.href = "login.html";
    }
  }
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function classificationBadge(cls) {
  if (cls === "Phishing") return `<span class="badge badge-phishing px-2 py-1">Phishing</span>`;
  if (cls === "Suspicious") return `<span class="badge badge-suspicious px-2 py-1">Suspicious</span>`;
  return `<span class="badge badge-safe px-2 py-1">Safe</span>`;
}
