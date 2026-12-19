// Storage keys and the shared validation rules used by both forms.
const STORAGE_KEYS = {
  users: "loginSystemUsers",
  localSession: "loginSystemLocalSession",
  temporarySession: "loginSystemSession",
  failures: "loginSystemFailures",
  theme: "loginSystemTheme"
};
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const LOCK_DURATION_MS = 30_000;
const MAX_FAILED_ATTEMPTS = 5;

const screens = {
  login: document.getElementById("login-screen"),
  signup: document.getElementById("signup-screen"),
  dashboard: document.getElementById("dashboard-screen")
};
const appTitle = document.getElementById("app-title");
const screenDescription = document.getElementById("screen-description");
const generalError = document.getElementById("general-error");
const generalSuccess = document.getElementById("general-success");
const loginForm = document.getElementById("login-form");
const signupForm = document.getElementById("signup-form");
const loginSubmit = document.getElementById("login-submit");
const signupSubmit = document.getElementById("signup-submit");
const lockMessage = document.getElementById("lock-message");
const strengthMeter = document.getElementById("strength-meter");
const strengthFill = document.getElementById("strength-fill");
const strengthText = document.getElementById("password-strength-text");
let lockInterval = null;
let isLoggingIn = false;

// Reads registered accounts without allowing malformed storage data to crash the page.
function getUsers() {
  const savedUsers = localStorage.getItem(STORAGE_KEYS.users);
  if (!savedUsers) return [];
  const users = JSON.parse(savedUsers);
  if (!Array.isArray(users)) throw new Error("Saved account data is invalid.");
  return users;
}

function showGeneralMessage(element, message) {
  element.textContent = message;
  element.hidden = false;
}

function clearGeneralMessages() {
  generalError.textContent = "";
  generalSuccess.textContent = "";
  generalError.hidden = true;
  generalSuccess.hidden = true;
}

function showScreen(name) {
  Object.entries(screens).forEach(([screenName, element]) => {
    element.hidden = screenName !== name;
  });
  clearGeneralMessages();

  if (name === "login") {
    appTitle.textContent = "Welcome back";
    screenDescription.textContent = "Sign in to continue to your account.";
    validateLogin();
    document.getElementById("login-email").focus();
  } else if (name === "signup") {
    appTitle.textContent = "Create your account";
    screenDescription.textContent = "A few details and you’ll be ready to go.";
    validateSignup();
    document.getElementById("signup-name").focus();
  } else {
    appTitle.textContent = "Your dashboard";
    screenDescription.textContent = "You’re securely signed in.";
  }
}

function setFieldError(input, errorElement, message) {
  errorElement.textContent = message;
  if (message) input.setAttribute("aria-invalid", "true");
  else input.removeAttribute("aria-invalid");
}

function validateLogin() {
  const email = document.getElementById("login-email");
  const password = document.getElementById("login-password");
  const emailError = document.getElementById("login-email-error");
  const passwordError = document.getElementById("login-password-error");
  const emailValue = email.value.trim();

  setFieldError(email, emailError, !emailValue ? "Email is required." :
    !EMAIL_PATTERN.test(emailValue) ? "Enter a valid email address." : "");
  setFieldError(password, passwordError, !password.value ? "Password is required." :
    password.value.length < 8 ? "Password must be at least 8 characters." : "");

  loginSubmit.disabled = Boolean(emailError.textContent || passwordError.textContent || isLoggingIn || getLockTimeRemaining() > 0);
  return !loginSubmit.disabled;
}

function validateSignup() {
  const name = document.getElementById("signup-name");
  const email = document.getElementById("signup-email");
  const password = document.getElementById("signup-password");
  const confirm = document.getElementById("signup-confirm");
  const nameError = document.getElementById("signup-name-error");
  const emailError = document.getElementById("signup-email-error");
  const passwordError = document.getElementById("signup-password-error");
  const confirmError = document.getElementById("signup-confirm-error");

  setFieldError(name, nameError, !name.value.trim() ? "Name is required." : "");
  setFieldError(email, emailError, !email.value.trim() ? "Email is required." :
    !EMAIL_PATTERN.test(email.value.trim()) ? "Enter a valid email address." : "");
  setFieldError(password, passwordError, !password.value ? "Password is required." :
    password.value.length < 8 ? "Password must be at least 8 characters." : "");
  setFieldError(confirm, confirmError, !confirm.value ? "Please confirm your password." :
    confirm.value !== password.value ? "Passwords do not match." : "");

  signupSubmit.disabled = Boolean(nameError.textContent || emailError.textContent || passwordError.textContent || confirmError.textContent);
  return !signupSubmit.disabled;
}

// Password strength scores six independent length and character-class checks.
function updatePasswordStrength() {
  const password = document.getElementById("signup-password").value;
  const score = [
    password.length >= 8,
    password.length >= 12,
    /[a-z]/.test(password),
    /[A-Z]/.test(password),
    /\d/.test(password),
    /[^A-Za-z0-9]/.test(password)
  ].filter(Boolean).length;
  const grade = score >= 5 ? "strong" : score >= 4 ? "good" : score >= 3 ? "fair" : "weak";
  const label = password ? grade[0].toUpperCase() + grade.slice(1) : "Password strength";

  strengthMeter.setAttribute("aria-valuenow", String(score));
  strengthFill.style.width = `${(score / 6) * 100}%`;
  strengthFill.dataset.strength = password ? grade : "";
  strengthText.textContent = label;
  strengthText.dataset.strength = password ? grade : "";
}

// SHA-256 is used as requested; a front-end-only hash is not a production password-storage solution.
async function hashPassword(password) {
  if (!window.crypto || !window.crypto.subtle) {
    throw new Error("Secure password hashing is unavailable in this browser context. Open this page in a modern browser.");
  }
  const bytes = new TextEncoder().encode(password);
  const digest = await window.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

function getLockTimeRemaining() {
  try {
    const failures = JSON.parse(localStorage.getItem(STORAGE_KEYS.failures) || "{}");
    const lockUntil = Number(failures.lockUntil);
    return Number.isFinite(lockUntil) ? Math.max(0, lockUntil - Date.now()) : 0;
  } catch (error) {
    throw new Error("Could not read the login lockout status.");
  }
}

function updateLockout() {
  const remaining = getLockTimeRemaining();
  if (remaining <= 0) {
    lockMessage.hidden = true;
    lockMessage.textContent = "";
    if (lockInterval) window.clearInterval(lockInterval);
    lockInterval = null;
    validateLogin();
    return;
  }

  const seconds = Math.ceil(remaining / 1000);
  lockMessage.textContent = `Too many failed attempts. Try again in ${seconds} second${seconds === 1 ? "" : "s"}.`;
  lockMessage.hidden = false;
  loginSubmit.disabled = true;
}

function startLockoutTimer() {
  updateLockout();
  if (!lockInterval) lockInterval = window.setInterval(updateLockout, 250);
}

function setLoginFailureCount(count, lockUntil = 0) {
  localStorage.setItem(STORAGE_KEYS.failures, JSON.stringify({ count, lockUntil }));
}

function saveSession(user, remember) {
  const session = JSON.stringify({
    email: user.email,
    name: user.name,
    loginTime: new Date().toISOString()
  });
  if (remember) {
    localStorage.setItem(STORAGE_KEYS.localSession, session);
    sessionStorage.removeItem(STORAGE_KEYS.temporarySession);
  } else {
    sessionStorage.setItem(STORAGE_KEYS.temporarySession, session);
    localStorage.removeItem(STORAGE_KEYS.localSession);
  }
}

function renderDashboard(session) {
  document.getElementById("dashboard-name").textContent = session.name;
  document.getElementById("dashboard-email").textContent = session.email;
  const loginTime = new Date(session.loginTime);
  document.getElementById("dashboard-login-time").textContent =
    Number.isNaN(loginTime.getTime()) ? "Unavailable" : loginTime.toLocaleString();
  showScreen("dashboard");
}

function restoreSession() {
  const savedSession = localStorage.getItem(STORAGE_KEYS.localSession) ||
    sessionStorage.getItem(STORAGE_KEYS.temporarySession);
  if (!savedSession) return false;
  try {
    const session = JSON.parse(savedSession);
    if (!session || typeof session.name !== "string" || typeof session.email !== "string" || typeof session.loginTime !== "string") {
      throw new Error("Saved session data is invalid.");
    }
    renderDashboard(session);
    return true;
  } catch (error) {
    localStorage.removeItem(STORAGE_KEYS.localSession);
    sessionStorage.removeItem(STORAGE_KEYS.temporarySession);
    showGeneralMessage(generalError, "Your saved session could not be restored. Please log in again.");
    return false;
  }
}

// Live validation, password visibility, and screen navigation.
loginForm.addEventListener("input", () => {
  clearGeneralMessages();
  validateLogin();
});

signupForm.addEventListener("input", event => {
  clearGeneralMessages();
  if (event.target.id === "signup-password") updatePasswordStrength();
  validateSignup();
});

document.querySelectorAll("[data-password-toggle]").forEach(button => {
  button.addEventListener("click", () => {
    const input = document.getElementById(button.dataset.passwordToggle);
    const shouldShow = input.type === "password";
    input.type = shouldShow ? "text" : "password";
    button.setAttribute("aria-pressed", String(shouldShow));
    button.setAttribute("aria-label", shouldShow ? "Hide password" : "Show password");
    button.textContent = shouldShow ? "◎" : "◉";
  });
});

document.querySelectorAll("[data-show-screen]").forEach(button => {
  button.addEventListener("click", () => showScreen(button.dataset.showScreen));
});

// Create an account with only a password hash stored in localStorage.
signupForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (!validateSignup()) return;

  const name = document.getElementById("signup-name").value.trim();
  const email = document.getElementById("signup-email").value.trim().toLowerCase();
  const password = document.getElementById("signup-password").value;
  try {
    const users = getUsers();
    if (users.some(user => user.email === email)) {
      showGeneralMessage(generalError, "An account with this email already exists.");
      return;
    }
    users.push({ name, email, passwordHash: await hashPassword(password) });
    localStorage.setItem(STORAGE_KEYS.users, JSON.stringify(users));
    signupForm.reset();
    updatePasswordStrength();
    ["signup-name", "signup-email", "signup-password", "signup-confirm"].forEach(id => {
      document.getElementById(id).removeAttribute("aria-invalid");
    });
    ["signup-name-error", "signup-email-error", "signup-password-error", "signup-confirm-error"].forEach(id => {
      document.getElementById(id).textContent = "";
    });
    showScreen("login");
    showGeneralMessage(generalSuccess, "Account created! Please log in.");
  } catch (error) {
    showGeneralMessage(generalError, error instanceof SyntaxError
      ? "Saved account data is invalid. Clear this site's saved data and try again."
      : error.message || "Could not create your account. Check browser storage and try again.");
  }
});

// Verify credentials, record failures, and create the selected session type.
loginForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (!validateLogin()) return;
  isLoggingIn = true;
  loginSubmit.disabled = true;
  loginSubmit.classList.add("is-loading");
  loginSubmit.setAttribute("aria-busy", "true");
  clearGeneralMessages();

  const email = document.getElementById("login-email").value.trim().toLowerCase();
  const password = document.getElementById("login-password").value;
  try {
    const users = getUsers();
    const matchingUser = users.find(user => user.email === email);
    const passwordHash = await hashPassword(password);
    if (!matchingUser || matchingUser.passwordHash !== passwordHash) {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEYS.failures) || "{}");
      const count = Number(saved.count) || 0;
      const nextCount = count + 1;
      const lockUntil = nextCount >= MAX_FAILED_ATTEMPTS ? Date.now() + LOCK_DURATION_MS : 0;
      setLoginFailureCount(lockUntil ? 0 : nextCount, lockUntil);
      showGeneralMessage(generalError, "Invalid email or password.");
      if (lockUntil) startLockoutTimer();
      return;
    }

    setLoginFailureCount(0, 0);
    saveSession(matchingUser, document.getElementById("remember-me").checked);
    document.getElementById("login-password").value = "";
    renderDashboard({ ...matchingUser, loginTime: new Date().toISOString() });
  } catch (error) {
    showGeneralMessage(generalError, error instanceof SyntaxError
      ? "Saved account data is invalid. Clear this site's saved data and try again."
      : error.message || "Could not log in. Check browser storage and try again.");
  } finally {
    isLoggingIn = false;
    loginSubmit.classList.remove("is-loading");
    loginSubmit.removeAttribute("aria-busy");
    validateLogin();
    updateLockout();
  }
});

document.getElementById("logout-button").addEventListener("click", () => {
  localStorage.removeItem(STORAGE_KEYS.localSession);
  sessionStorage.removeItem(STORAGE_KEYS.temporarySession);
  loginForm.reset();
  validateLogin();
  showScreen("login");
  document.getElementById("login-email").focus();
});

// Restore the chosen color mode and persist future changes.
function applyTheme(theme) {
  document.body.dataset.theme = theme;
  const toggle = document.getElementById("theme-toggle");
  const darkMode = theme === "dark";
  toggle.setAttribute("aria-label", `Switch to ${darkMode ? "light" : "dark"} mode`);
  toggle.querySelector("span").textContent = darkMode ? "☀" : "☾";
  toggle.querySelector(".theme-toggle-label").textContent = `${darkMode ? "Light" : "Dark"} mode`;
}

document.getElementById("theme-toggle").addEventListener("click", () => {
  const theme = document.body.dataset.theme === "dark" ? "light" : "dark";
  try {
    localStorage.setItem(STORAGE_KEYS.theme, theme);
    applyTheme(theme);
  } catch (error) {
    showGeneralMessage(generalError, "Could not save your theme preference. Check browser storage settings.");
  }
});

try {
  applyTheme(localStorage.getItem(STORAGE_KEYS.theme) === "dark" ? "dark" : "light");
  if (!restoreSession()) {
    showScreen("login");
    startLockoutTimer();
  }
} catch (error) {
  showScreen("login");
  showGeneralMessage(generalError, "Browser storage is unavailable. Enable storage for this page to use the login system.");
}
