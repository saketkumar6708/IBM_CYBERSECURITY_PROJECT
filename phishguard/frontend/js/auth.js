document.addEventListener("DOMContentLoaded", () => {
  const loginForm = document.getElementById("loginForm");
  const registerForm = document.getElementById("registerForm");

  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = document.getElementById("loginEmail").value.trim();
      const password = document.getElementById("loginPassword").value;
      const errBox = document.getElementById("authError");
      errBox.classList.add("d-none");

      try {
        const res = await apiRequest("/login", {
          method: "POST",
          body: JSON.stringify({ email, password }),
        });
        setSession(res.token, res.user);
        showToast("Welcome back to PhishGuard!", "success");
        setTimeout(() => (window.location.href = "dashboard.html"), 300);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("d-none");
      }
    });
  }

  if (registerForm) {
    registerForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = document.getElementById("regName").value.trim();
      const email = document.getElementById("regEmail").value.trim();
      const password = document.getElementById("regPassword").value;
      const confirm = document.getElementById("regConfirmPassword").value;
      const errBox = document.getElementById("authError");
      errBox.classList.add("d-none");

      if (password !== confirm) {
        errBox.textContent = "Passwords do not match.";
        errBox.classList.remove("d-none");
        return;
      }

      try {
        const res = await apiRequest("/register", {
          method: "POST",
          body: JSON.stringify({ name, email, password }),
        });
        setSession(res.token, res.user);
        showToast("Account created! Redirecting to dashboard...", "success");
        setTimeout(() => (window.location.href = "dashboard.html"), 350);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("d-none");
      }
    });
  }
});
