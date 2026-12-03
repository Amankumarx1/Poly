/**
 * Poly Usage & Analytics — Chart.js Visualizations
 * Styled to match Poly Design System v1.0 (#FF8248 orange, obsidian surface)
 */

(function () {
  'use strict';

  let dailyChartInstance = null;
  let pieChartInstance = null;

  function renderPolyCharts() {
    const data = window.DASHBOARD_DATA;
    if (!data || typeof Chart === 'undefined') return;

    if (dailyChartInstance) {
      dailyChartInstance.destroy();
      dailyChartInstance = null;
    }
    if (pieChartInstance) {
      pieChartInstance.destroy();
      pieChartInstance = null;
    }

    const isDark = document.documentElement.getAttribute('data-theme') !== 'light';
    const textColor = isDark ? '#a0a5af' : '#4b5563';
    const gridColor = isDark ? '#1f232b' : '#e5e7eb';

    // 1. Daily Activity Chart (Poly Orange highlight + Slate Token Stacks + Cache Reads)
    const dailyCtx = document.getElementById('dailyChart');
    if (dailyCtx && dailyCtx.offsetParent !== null) {
      const dailyRecords = data.daily || [];
      const labels = dailyRecords.map(r => r.day);
      const inputTokens = dailyRecords.map(r => r.input_tokens);
      const outputTokens = dailyRecords.map(r => r.output_tokens);
      const cachedTokens = dailyRecords.map(r => r.cache_read_tokens || 0);

      dailyChartInstance = new Chart(dailyCtx, {
        type: 'bar',
        data: {
          labels: labels.length ? labels : ['No Activity'],
          datasets: [
            {
              label: 'Input Tokens',
              data: inputTokens.length ? inputTokens : [0],
              backgroundColor: isDark ? '#2d323a' : '#cbd5e1',
              borderRadius: 4,
              yAxisID: 'yTokens',
              stack: 'tokens',
            },
            {
              label: 'Output Tokens',
              data: outputTokens.length ? outputTokens : [0],
              backgroundColor: '#ff8248',
              borderRadius: 4,
              yAxisID: 'yTokens',
              stack: 'tokens',
            },
            {
              label: 'Cached Read Tokens',
              type: 'line',
              data: cachedTokens.length ? cachedTokens : [0],
              borderColor: '#4ade80',
              backgroundColor: '#4ade80',
              borderWidth: 2,
              tension: 0.3,
              pointRadius: 2.5,
              yAxisID: 'yTokens',
            }
          ]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          interaction: { mode: 'index', intersect: false },
          plugins: {
            legend: {
              labels: { color: textColor, font: { family: 'Inter', size: 12 }, boxWidth: 12 }
            },
            tooltip: {
              callbacks: {
                label: function (context) {
                  let label = context.dataset.label || '';
                  if (label) label += ': ';
                  label += Number(context.raw).toLocaleString() + ' tokens';
                  return label;
                }
              }
            }
          },
          scales: {
            x: {
              ticks: { color: textColor, font: { family: 'Inter', size: 11 } },
              grid: { display: false }
            },
            yTokens: {
              type: 'linear',
              position: 'left',
              ticks: { color: textColor, font: { size: 11 } },
              grid: { color: gridColor }
            }
          }
        }
      });
    }

    // 2. 5h Tokens by Account (Doughnut Chart)
    const accCtx = document.getElementById('accountPieChart');
    if (accCtx && accCtx.offsetParent !== null) {
      const accounts = data.accounts || [];
      const accLabels = accounts.map(a => a.name);
      const accTokens = accounts.map(a => Number(a.window_total_tokens || 0));

      const palette = ['#ff8248', '#60a5fa', '#4ade80', '#c084fc', '#f59e0b', '#22d3ee'];
      const hasTokens = accTokens.some(t => t > 0);

      pieChartInstance = new Chart(accCtx, {
        type: 'doughnut',
        data: {
          labels: accLabels.length ? accLabels : ['No Accounts Connected'],
          datasets: [{
            data: hasTokens ? accTokens : (accLabels.length ? accLabels.map(() => 1) : [1]),
            backgroundColor: palette.slice(0, accLabels.length || 1),
            borderWidth: 2,
            borderColor: isDark ? '#16191e' : '#ffffff'
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: '66%',
          plugins: {
            legend: {
              position: 'bottom',
              labels: { color: textColor, font: { family: 'Inter', size: 11 }, padding: 14, boxWidth: 10 }
            },
            tooltip: {
              callbacks: {
                label: function (context) {
                  const acc = accounts[context.dataIndex];
                  if (!acc) return ` ${context.label}: 0 tokens`;
                  const tok = Number(acc.window_total_tokens || 0).toLocaleString();
                  const modelCount = (acc.window_models || []).length;
                  return ` ${context.label}: ${tok} tokens (${modelCount} model${modelCount === 1 ? '' : 's'} in 5h)`;
                }
              }
            }
          }
        }
      });
    }
  }

  function updateRefreshCountdowns() {
    const nowSec = Math.floor(Date.now() / 1000);
    const fmtClock = (ep) => {
      try {
        return new Date(ep * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      } catch (_) {
        return '';
      }
    };
    document.querySelectorAll('.poly-refresh-countdown[data-reset-epoch]').forEach((el) => {
      const resetEpoch = parseInt(el.dataset.resetEpoch || '0', 10);
      if (!resetEpoch) return;
      const secs = Math.max(0, resetEpoch - nowSec);
      const isExh = el.dataset.exhausted === '1';
      if (secs <= 0) {
        el.textContent = '✓ Ready';
        el.classList.remove('badge-warning', 'badge-danger');
        el.classList.add('badge-success');
        return;
      }
      const hrs = Math.floor(secs / 3600);
      const mins = Math.floor((secs % 3600) / 60);
      const txt = hrs > 0 ? `${hrs}h ${mins}m` : (mins > 0 ? `${mins}m` : `${secs}s`);
      el.textContent = `${isExh ? '⏳' : '↻'} ${txt}`;
    });
    document.querySelectorAll('.poly-window-clock[data-reset-epoch]').forEach((el) => {
      const startEpoch = parseInt(el.dataset.startEpoch || '0', 10);
      const resetEpoch = parseInt(el.dataset.resetEpoch || '0', 10);
      if (startEpoch > 0 && resetEpoch > nowSec) {
        el.textContent = `${fmtClock(startEpoch)} → ${fmtClock(resetEpoch)}`;
      } else {
        el.textContent = '';
      }
    });
  }

  async function syncLive5hAccounts(btn) {
    const orig = btn.textContent;
    const syncUrl = btn.dataset.syncUrl || '/api/accounts/sync-5h';
    btn.disabled = true;
    btn.textContent = '↻ Syncing...';
    try {
      const res = await fetch(syncUrl, { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || 'Sync failed');
      if (window.PolyUI) window.PolyUI.toast(`Synced live 5h timing (${data.synced_count || 0} accounts).`, 'success', 2000);
      setTimeout(() => window.location.reload(), 400);
    } catch (err) {
      if (window.PolyUI) window.PolyUI.toast('Sync error: ' + err.message, 'error');
      btn.textContent = orig;
      btn.disabled = false;
    }
  }

  function exportDashboardCsv() {
    const models = (window.DASHBOARD_DATA && window.DASHBOARD_DATA.by_model) || [];
    if (!models.length) {
      if (window.PolyUI) window.PolyUI.toast('No model usage recorded to export yet.', 'info');
      return;
    }
    const rows = [['Model', 'Requests', 'Input Tokens', 'Output Tokens', 'Cache Read Tokens', 'Total Tokens']];
    models.forEach(m => {
      const inTok = Number(m.input_tokens || 0);
      const outTok = Number(m.output_tokens || 0);
      rows.push([m.model, m.requests, inTok, outTok, Number(m.cache_read_tokens || 0), inTok + outTok]);
    });
    const csv = rows.map(r => r.map(v => `"${String(v).replace(/"/g, '""')}"`).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'poly_usage_analytics.csv';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (window.PolyUI) window.PolyUI.toast('Usage CSV exported.', 'success', 2000);
  }

  window.renderPolyCharts = renderPolyCharts;
  document.addEventListener('DOMContentLoaded', () => {
    renderPolyCharts();
    updateRefreshCountdowns();
    setInterval(updateRefreshCountdowns, 30000);
    const csvBtn = document.getElementById('btn-export-dashboard-csv');
    if (csvBtn) csvBtn.addEventListener('click', exportDashboardCsv);
    const syncBtn = document.getElementById('btn-sync-5h-accounts');
    if (syncBtn) syncBtn.addEventListener('click', () => syncLive5hAccounts(syncBtn));
  });
  document.addEventListener('poly-theme-change', renderPolyCharts);
})();
