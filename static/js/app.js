// Global UI helpers for RansomFed Cybersecurity Platform

// ===== THEME MANAGEMENT =====
function getStoredTheme() {
  return localStorage.getItem('ransomfed-theme') || 'dark';
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  document.documentElement.setAttribute('data-bs-theme', theme);
  localStorage.setItem('ransomfed-theme', theme);

  // Update Chart.js defaults for the active theme
  if (typeof Chart !== 'undefined') {
    if (theme === 'light') {
      Chart.defaults.color = '#475569';
      Chart.defaults.borderColor = 'rgba(100, 116, 139, 0.15)';
    } else {
      Chart.defaults.color = '#94a3b8';
      Chart.defaults.borderColor = 'rgba(148, 163, 184, 0.12)';
    }
  }
}

function toggleTheme() {
  const current = getStoredTheme();
  applyTheme(current === 'dark' ? 'light' : 'dark');
  // Reload charts if any exist on the page
  if (typeof loadDashboard === 'function') loadDashboard();
  if (typeof refreshFL === 'function') refreshFL();
  if (typeof initModelsPage === 'function') initModelsPage();
}

// Apply saved theme immediately (before DOM ready to prevent flash)
applyTheme(getStoredTheme());

function toggleSidebar() {
  const sb = document.getElementById('appSidebar');
  if (sb) sb.classList.toggle('open');
}

function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  if (!container) return;
  const colorMap = {
    success: 'border-success text-success',
    danger: 'border-danger text-danger',
    warning: 'border-warning text-warning',
    info: 'border-info text-info',
  };
  const el = document.createElement('div');
  el.className = `glass-card py-2 px-3 mb-2 shadow-lg border ${colorMap[type] || 'border-info'}`;
  el.style.minWidth = '280px';
  el.innerHTML = `<div class="d-flex justify-content-between align-items-center gap-2">
    <span class="small" style="color:var(--text-primary)">${message}</span>
    <button type="button" class="btn-close btn-close-white btn-sm" onclick="this.parentElement.parentElement.remove()"></button>
  </div>`;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

// Chart.js default styling (applied after theme)
if (typeof Chart !== 'undefined') {
  Chart.defaults.font.family = "'Inter', system-ui, sans-serif";
}
