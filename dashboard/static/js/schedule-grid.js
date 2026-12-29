/* OGK Interactive 7x48 Schedule Grid + Mobile Day Chips + 1-Tap Presets */
(function () {
  "use strict";

  const PRESETS = {
    primary_school: () => {
      // Ngày thường: 19:00-20:30 (slot 38..40); Cuối tuần: 08:30-11:00 & 15:00-17:30 & 19:00-20:30
      const weekday = Array.from({ length: 48 }, (_, i) => (i >= 38 && i < 41 ? 1 : 0));
      const weekend = Array.from({ length: 48 }, (_, i) =>
        (i >= 17 && i < 22) || (i >= 30 && i < 35) || (i >= 38 && i < 41) ? 1 : 0
      );
      return [weekday, weekday, weekday, weekday, weekday, weekend, weekend].map((r) => r.slice());
    },
    balanced: () => {
      // 07:00-21:00 mỗi ngày (slot 14..41)
      const row = Array.from({ length: 48 }, (_, i) => (i >= 14 && i < 42 ? 1 : 0));
      return Array.from({ length: 7 }, () => row.slice());
    },
    all_day: () => Array.from({ length: 7 }, () => Array(48).fill(1)),
  };

  function initScheduleGrid() {
    const input = document.getElementById("schedule_matrix_input");
    const table = document.getElementById("schedule-grid-table");
    if (!input || !table) return;

    let matrix;
    try {
      matrix = JSON.parse(input.value);
    } catch (_) {
      matrix = PRESETS.balanced();
    }

    let isDragging = false;
    let paintValue = 1;

    function syncInput() {
      input.value = JSON.stringify(matrix);
    }

    function renderCells() {
      table.querySelectorAll(".slot-cell").forEach((cell) => {
        const d = parseInt(cell.dataset.day, 10);
        const s = parseInt(cell.dataset.slot, 10);
        cell.classList.toggle("allowed", matrix[d][s] === 1);
      });
      syncInput();
    }

    table.addEventListener("pointerdown", (ev) => {
      const cell = ev.target.closest(".slot-cell");
      if (!cell) return;
      ev.preventDefault();
      isDragging = true;
      const d = parseInt(cell.dataset.day, 10);
      const s = parseInt(cell.dataset.slot, 10);
      paintValue = matrix[d][s] === 1 ? 0 : 1;
      matrix[d][s] = paintValue;
      cell.classList.toggle("allowed", paintValue === 1);
      syncInput();
    });

    table.addEventListener("pointerover", (ev) => {
      if (!isDragging) return;
      const cell = ev.target.closest(".slot-cell");
      if (!cell) return;
      const d = parseInt(cell.dataset.day, 10);
      const s = parseInt(cell.dataset.slot, 10);
      matrix[d][s] = paintValue;
      cell.classList.toggle("allowed", paintValue === 1);
      syncInput();
    });

    window.addEventListener("pointerup", () => {
      isDragging = false;
    });

    document.querySelectorAll("[data-schedule-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-schedule-preset");
        if (PRESETS[key]) {
          matrix = PRESETS[key]();
          renderCells();
        }
      });
    });

    // Mobile quick slot chips (toggle a time range across selected day)
    document.querySelectorAll("[data-mobile-range]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const daySel = document.getElementById("mobile-day-select");
        const dayIdx = daySel ? parseInt(daySel.value, 10) : 0;
        const [start, end] = chip.getAttribute("data-mobile-range").split("-").map(Number);
        const anyOff = matrix[dayIdx].slice(start, end).some((v) => v === 0);
        const nextVal = anyOff ? 1 : 0;
        for (let s = start; s < end; s++) matrix[dayIdx][s] = nextVal;
        renderCells();
      });
    });

    renderCells();
  }

  document.addEventListener("DOMContentLoaded", initScheduleGrid);
})();
