document.addEventListener("DOMContentLoaded", async () => {
  if (!requireAuth()) return;
  document.getElementById("logoutBtn")?.addEventListener("click", () => {
    clearSession();
    window.location.href = "login.html";
  });

  try {
    const res = await apiRequest("/profile");
    const p = res.profile;
    document.getElementById("profileName").value = p.name || "";
    document.getElementById("profileEmail").value = p.email || "";
    document.getElementById("profileJoined").textContent = String(p.created_at || "").slice(0, 10) || "—";
  } catch (err) {
    showToast(err.message, "error");
  }

  document.getElementById("profileForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = document.getElementById("profileName").value.trim();
    const current_password = document.getElementById("currentPassword").value;
    const new_password = document.getElementById("newPassword").value;
    try {
      const res = await apiRequest("/profile", {
        method: "PUT",
        body: JSON.stringify({ name, current_password, new_password }),
      });
      setSession(getToken(), { id: res.profile.id, name: res.profile.name, email: res.profile.email });
      document.getElementById("currentPassword").value = "";
      document.getElementById("newPassword").value = "";
      showToast("Profile updated successfully!", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
});
