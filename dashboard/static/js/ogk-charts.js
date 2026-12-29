/* OGK Local SVG Bar Chart Renderer — Zero External Dependencies
 * Hỗ trợ render lại khi chuyển tab để không bao giờ bị lỗi kích thước 0px.
 */
(function () {
  "use strict";

  function renderDailyChart() {
    const host = document.getElementById("daily-usage-chart");
    if (!host) return;
    let items = [];
    try {
      items = JSON.parse(host.getAttribute("data-series") || "[]");
    } catch (_) {
      return;
    }
    if (!items.length) {
      host.innerHTML = '<p style="color:#475569;margin:0;font-size:14px;">Chưa có dữ liệu sử dụng trong 7 ngày gần nhất.</p>';
      return;
    }

    const maxVal = Math.max(30, ...items.map((x) => x.minutes));
    const width = 600;
    const height = 196;
    const padX = 28;
    const gap = 14;
    const barW = Math.max(24, Math.floor((width - padX * 2 - gap * (items.length - 1)) / items.length));
    const color = host.getAttribute("data-color") || "#0F766E";
    const gradEnd = color.toLowerCase() === "#0284c7" ? "#38BDF8" : "#14B8A6";
    const gradId = "ogkBarGrad_" + color.replace(/[^a-zA-Z0-9]/g, "");

    let grid = "";
    [0.25, 0.5, 0.75, 1].forEach((ratio) => {
      const gy = Math.round(152 - ratio * 116);
      grid += `<line x1="18" y1="${gy}" x2="${width - 18}" y2="${gy}" stroke="rgba(15,23,42,0.06)" stroke-dasharray="4 4" stroke-width="1"></line>`;
    });

    let bars = "";
    items.forEach((item, idx) => {
      const h = Math.round((item.minutes / maxVal) * 116);
      const barH = Math.max(6, h);
      const x = padX + idx * (barW + gap);
      const y = 152 - barH;
      bars += `
        <g>
          <rect x="${x}" y="36" width="${barW}" height="116" rx="12" fill="rgba(15,23,42,0.035)"></rect>
          <rect x="${x}" y="${y}" width="${barW}" height="${barH}" rx="12" fill="url(#${gradId})"></rect>
          <text x="${x + barW / 2}" y="${y - 8}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0F172A">${item.minutes}p</text>
          <text x="${x + barW / 2}" y="176" text-anchor="middle" font-size="11.5" font-weight="600" fill="#475569">${item.label}</text>
        </g>`;
    });

    host.innerHTML = `
      <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;display:block;" role="img" aria-label="Biểu đồ thời lượng sử dụng 7 ngày">
        <defs>
          <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="${gradEnd}" />
            <stop offset="100%" stop-color="${color}" />
          </linearGradient>
        </defs>
        ${grid}
        <line x1="18" y1="152" x2="${width - 18}" y2="152" stroke="rgba(15,23,42,0.12)" stroke-width="1.5"></line>
        ${bars}
      </svg>`;
  }

  window.ogkRenderDailyChart = renderDailyChart;
  document.addEventListener("DOMContentLoaded", renderDailyChart);
})();
