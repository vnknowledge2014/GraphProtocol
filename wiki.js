/* Progressive interactive filtering for GAP Bilingual Wiki (wiki/index.html & wiki/errors-and-crates.html). */
(() => {
  "use strict";

  const lang = document.body.dataset.lang === "vi" ? "vi" : "en";

  function initWikiHub() {
    const filterInput = document.getElementById("wiki-filter-input");
    const grid = document.getElementById("wiki-concept-grid");
    const adrTable = document.getElementById("wiki-adr-table");
    const countEl = document.getElementById("wiki-filter-count");
    if (!filterInput || !grid || !adrTable) return;

    const cards = Array.from(grid.querySelectorAll(".wiki-card"));
    const rows = Array.from(adrTable.querySelectorAll("tbody tr"));
    const chips = Array.from(document.querySelectorAll("[data-wiki-topic]"));

    let activeTopic = "all";

    function applyFilter() {
      const q = filterInput.value.trim().toLowerCase();
      let shownCards = 0;
      let shownAdrs = 0;

      cards.forEach((card) => {
        const topic = card.getAttribute("data-wiki-topic") || "";
        const matchTopic = activeTopic === "all" || topic === activeTopic;
        const matchQuery = !q || card.textContent.toLowerCase().includes(q);
        const visible = matchTopic && matchQuery;
        card.hidden = !visible;
        if (visible) shownCards += 1;
      });

      rows.forEach((row) => {
        const topic = row.getAttribute("data-wiki-topic") || "";
        const matchTopic = activeTopic === "all" || topic === activeTopic;
        const matchQuery = !q || row.textContent.toLowerCase().includes(q);
        const visible = matchTopic && matchQuery;
        row.hidden = !visible;
        if (visible) shownAdrs += 1;
      });

      if (countEl) {
        countEl.textContent =
          lang === "vi"
            ? `Đang hiện ${shownCards} mục khái niệm & ${shownAdrs} ADR`
            : `Showing ${shownCards} concepts & ${shownAdrs} ADRs`;
      }
    }

    function selectTopic(topic) {
      activeTopic = topic || "all";
      chips.forEach((el) => {
        const t = el.getAttribute("data-wiki-topic");
        const isMatch = t === activeTopic;
        if (el.classList.contains("wiki-topic-chip")) {
          el.classList.toggle("is-active", isMatch);
          el.setAttribute("aria-pressed", isMatch ? "true" : "false");
        } else if (el.classList.contains("wiki-graph-node")) {
          el.classList.toggle("is-selected", isMatch);
        }
      });
      applyFilter();
    }

    filterInput.addEventListener("input", applyFilter);
    chips.forEach((el) => {
      el.addEventListener("click", () => {
        const t = el.getAttribute("data-wiki-topic") || "all";
        if (t === activeTopic && t !== "all" && el.classList.contains("wiki-graph-node")) {
          selectTopic("all");
        } else {
          selectTopic(t);
        }
      });
      if (el.tagName.toLowerCase() === "g") {
        el.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            el.dispatchEvent(new MouseEvent("click", { bubbles: true }));
          }
        });
      }
    });

    applyFilter();
  }

  function initErrorAndCrateFilters() {
    const errInput = document.getElementById("wiki-error-filter");
    const errTable = document.getElementById("wiki-error-table");
    const errCount = document.getElementById("wiki-error-count");
    if (errInput && errTable) {
      const errRows = Array.from(errTable.querySelectorAll("tbody tr"));
      const errChips = Array.from(document.querySelectorAll(".wiki-err-chip"));
      let activeClass = "all";

      function applyErrFilter() {
        const q = errInput.value.trim().toLowerCase();
        let shown = 0;
        errRows.forEach((row) => {
          const cls = row.getAttribute("data-err-class") || "";
          const matchCls = activeClass === "all" || cls === activeClass;
          const matchQ = !q || row.textContent.toLowerCase().includes(q);
          const visible = matchCls && matchQ;
          row.hidden = !visible;
          if (visible) shown += 1;
        });
        if (errCount) {
          errCount.textContent = `${shown} / ${errRows.length}`;
        }
      }

      errInput.addEventListener("input", applyErrFilter);
      errChips.forEach((btn) => {
        btn.addEventListener("click", () => {
          activeClass = btn.getAttribute("data-err-class") || "all";
          errChips.forEach((b) => {
            const on = b === btn;
            b.classList.toggle("is-active", on);
            b.setAttribute("aria-pressed", on ? "true" : "false");
          });
          applyErrFilter();
        });
      });
      applyErrFilter();
    }

    const crateTable = document.getElementById("wiki-crate-table");
    const layerChips = Array.from(document.querySelectorAll(".wiki-layer-chip"));
    if (crateTable && layerChips.length) {
      const crateRows = Array.from(crateTable.querySelectorAll("tbody tr"));
      layerChips.forEach((btn) => {
        btn.addEventListener("click", () => {
          const f = btn.getAttribute("data-crate-filter") || "all";
          layerChips.forEach((b) => {
            const on = b === btn;
            b.classList.toggle("is-active", on);
            b.setAttribute("aria-pressed", on ? "true" : "false");
          });
          crateRows.forEach((row) => {
            const layer = row.getAttribute("data-crate-layer") || "";
            const arc = row.getAttribute("data-crate-arc") || "";
            let visible = true;
            if (f === "no_ml") {
              visible = arc.includes("0-ML");
            } else if (f === "L5") {
              visible = layer === "L5" || layer === "L6" || layer === "Dev";
            } else if (f !== "all") {
              visible = layer === f;
            }
            row.hidden = !visible;
          });
        });
      });
    }
  }

  initWikiHub();
  initErrorAndCrateFilters();
})();
