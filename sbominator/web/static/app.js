document.addEventListener("change", (e) => {
  const all = e.target.closest("[data-select-all]");
  if (all) {
    document.querySelectorAll("input[name=ids]").forEach((c) => (c.checked = all.checked));
  }
  const n = document.querySelectorAll("input[name=ids]:checked").length;
  document.querySelectorAll("[data-selected-count]").forEach((el) => (el.textContent = n));
});
document.addEventListener("submit", (e) => {
  const msg = e.target.getAttribute("data-confirm");
  if (msg && !window.confirm(msg)) e.preventDefault();
});
