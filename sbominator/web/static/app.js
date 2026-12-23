function updateSelectedCount() {
  const n = document.querySelectorAll("input[name=ids]:checked").length;
  document.querySelectorAll("[data-selected-count]").forEach((el) => (el.textContent = n));
}

document.addEventListener("change", (e) => {
  const all = e.target.closest("[data-select-all]");
  if (all) {
    document.querySelectorAll("input[name=ids]").forEach((c) => (c.checked = all.checked));
  }
  const group = e.target.closest("[data-select-group]");
  if (group) {
    group.closest("[data-group]").querySelectorAll("input[name=ids]").forEach((c) => (c.checked = group.checked));
  }
  updateSelectedCount();
});

// Every block, allow, exception and rule change needs a reason. A button or form with data-reason asks for one
// (its text is the question) and sends it as "note"; the server refuses the change without one.
document.addEventListener("submit", (e) => {
  const form = e.target;
  const msg = form.getAttribute("data-confirm");
  const button = e.submitter && e.submitter.getAttribute("data-confirm");
  const ask = (e.submitter && e.submitter.getAttribute("data-reason")) || form.getAttribute("data-reason");
  if (ask) {
    const question = [button || msg, ask].filter(Boolean).join("\n\n");
    const reason = window.prompt(question, "");
    if (reason === null || !reason.trim()) { e.preventDefault(); return; }
    let field = form.querySelector('[name="note"]');
    if (!field) {
      field = document.createElement("input");
      field.type = "hidden";
      field.name = "note";
      form.appendChild(field);
    }
    field.value = reason.trim();
    return;
  }
  if ((button || msg) && !window.confirm(button || msg)) e.preventDefault();
});

// Fold and unfold namespaces in the Dependencies list.
function setOpen(group, open) {
  group.classList.toggle("is-open", open);
  const b = group.querySelector("[data-fold]");
  if (b) b.setAttribute("aria-expanded", open ? "true" : "false");
}
document.addEventListener("click", (e) => {
  const fold = e.target.closest("[data-fold]");
  if (fold) {
    const g = fold.closest("[data-group]");
    setOpen(g, !g.classList.contains("is-open"));
    return;
  }
  const vers = e.target.closest("[data-versions]");
  if (vers) {
    // the versions in use, under a package on the Dependencies list
    const row = document.getElementById(vers.getAttribute("data-versions"));
    const open = row.hidden;
    row.hidden = !open;
    vers.setAttribute("aria-expanded", open ? "true" : "false");
    return;
  }
  const drop = e.target.closest("[data-drop-project]");
  if (drop) {
    // "Open in Dependencies" from a project: dropping the project shows packages from every project again
    e.preventDefault();
    const form = drop.closest("form");
    form.querySelector('input[name="project"]').remove();
    drop.closest("[data-project-chip]").remove();
    form.dispatchEvent(new Event("change"));
    return;
  }
  const all = e.target.closest("[data-expand-all], [data-collapse-all]");
  if (all) {
    e.preventDefault();
    const open = all.hasAttribute("data-expand-all");
    document.querySelectorAll("[data-group]").forEach((g) => g.querySelector("[data-fold]") && setOpen(g, open));
  }
});

// Filter as you type: fetch the results and swap them in, without a button or a page reload.
document.querySelectorAll("form[data-live-filter]").forEach((form) => {
  const target = document.querySelector(form.getAttribute("data-live-filter"));
  const clear = form.querySelector("[data-clear]");
  let timer = null;
  let seq = 0;
  const run = async () => {
    const params = new URLSearchParams();
    for (const [k, v] of new FormData(form)) if (v) params.append(k, v);
    const qs = params.toString();
    const url = form.getAttribute("action") + (qs ? "?" + qs : "");
    const mine = ++seq;
    try {
      const resp = await fetch(url, { headers: { "X-Partial": "1" }, credentials: "same-origin" });
      if (!resp.ok || mine !== seq) return;
      target.innerHTML = await resp.text();
      history.replaceState(null, "", url);
      if (clear) clear.hidden = !qs;
      updateSelectedCount();
    } catch (err) {
      form.submit(); // fall back to a normal page load
    }
  };
  const later = (ms) => {
    clearTimeout(timer);
    timer = setTimeout(run, ms);
  };
  form.addEventListener("input", (e) => later(e.target.type === "search" || e.target.type === "text" ? 250 : 0));
  form.addEventListener("change", () => later(0));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    later(0);
  });
});

// Rules page: versions only apply to a single package.
function syncVersionsField(form) {
  const field = form.querySelector("input[name=versions]");
  const scope = form.querySelector("input[name=scope]:checked");
  if (!field || !scope) return;
  field.disabled = scope.value !== "package";
  field.closest("label").classList.toggle("is-disabled", field.disabled);
}
document.querySelectorAll("form.rule-form").forEach((form) => {
  syncVersionsField(form);
  form.addEventListener("change", () => syncVersionsField(form));
});

// Dependencies page: suggest namespaces, packages and licences already in the database while typing.
document.querySelectorAll("form[data-live-filter] input[data-suggest]").forEach((input) => {
  const list = document.getElementById(input.getAttribute("list"));
  let timer = null;
  let seq = 0;
  const run = async () => {
    const q = input.value.trim();
    const mine = ++seq;
    if (!q) return list.replaceChildren();
    const params = new URLSearchParams({ q });
    const type = input.form.querySelector("[name=type]");
    if (type && type.value && input.name === "path") params.set("type", type.value);
    try {
      const url = input.getAttribute("data-suggest") + "&" + params;
      const resp = await fetch(url, { credentials: "same-origin" });
      if (!resp.ok || mine !== seq) return;
      list.replaceChildren(
        ...(await resp.json()).map((s) => {
          const o = document.createElement("option");
          o.value = s.value;
          if (s.label) o.label = s.label;
          return o;
        }),
      );
    } catch (err) {
      /* suggestions are a convenience; typing still works without them */
    }
  };
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(run, 150);
  });
});

// Rules page: suggest namespaces or packages already in the database while typing.
document.querySelectorAll("form.rule-form input[data-suggest]").forEach((input) => {
  const form = input.form;
  const list = document.getElementById(input.getAttribute("list"));
  let timer = null;
  let seq = 0;
  const fill = (items) => {
    list.replaceChildren(
      ...items.map((s) => {
        const o = document.createElement("option");
        o.value = s.value;
        if (s.label) o.label = s.label;
        return o;
      }),
    );
  };
  const run = async () => {
    const q = input.value.trim();
    const mine = ++seq;
    if (!q) return fill([]);
    const params = new URLSearchParams({
      type: form.querySelector("[name=type]").value,
      scope: (form.querySelector("input[name=scope]:checked") || {}).value || "package",
      q,
    });
    try {
      const resp = await fetch(input.getAttribute("data-suggest") + "?" + params, { credentials: "same-origin" });
      if (resp.ok && mine === seq) fill(await resp.json());
    } catch (err) {
      /* suggestions are a convenience; typing still works without them */
    }
  };
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(run, 150);
  });
  form.addEventListener("change", (e) => {
    if (e.target !== input) {
      fill([]);
      if (input.value.trim()) run();
    }
  });
});

// Admin page: one tab at a time. The tab is kept in the address (#verdict) and across form posts.
document.querySelectorAll("nav[data-tabs]").forEach((nav) => {
  const links = [...nav.querySelectorAll("[data-tab-link]")];
  const panels = [...document.querySelectorAll("[data-tab-panel]")];
  if (!panels.length) return;
  document.body.classList.add("js-tabs");
  const show = (name, push) => {
    // panels are id="tab-<name>", so "#<name>" in the address doesn't make the browser jump down to it
    if (!panels.some((p) => p.id === "tab-" + name)) name = panels[0].id.slice(4);
    panels.forEach((p) => p.classList.toggle("is-active", p.id === "tab-" + name));
    links.forEach((a) => a.setAttribute("aria-selected", String(a.dataset.tabLink === name)));
    sessionStorage.setItem("adminTab", name);
    if (push) history.replaceState(null, "", "#" + name);
  };
  document.addEventListener("click", (e) => {
    const a = e.target.closest("[data-tab-link]");
    if (!a) return;
    e.preventDefault();
    show(a.dataset.tabLink, true);
  });
  window.addEventListener("hashchange", () => show(location.hash.slice(1), false));
  show(nav.dataset.tabInitial || location.hash.slice(1) || sessionStorage.getItem("adminTab") || "", false);
});

// Verdict tab: the vulnerability switch turns the severity and CVSS fields on and off.
const vulnSwitch = document.getElementById("vuln-switch");
if (vulnSwitch) {
  const sev = document.querySelector('select[name="block_on_severity"]');
  const cvss = document.querySelector('input[name="block_on_cvss"]');
  const sync = () => {
    document.getElementById("vuln-options").hidden = !vulnSwitch.checked;
  };
  vulnSwitch.addEventListener("change", () => {
    if (vulnSwitch.checked && !sev.value && !cvss.value && !sev.disabled) sev.value = "CRITICAL";
    if (!vulnSwitch.checked) {
      if (!sev.disabled) sev.value = "";
      if (!cvss.disabled) cvss.value = "";
    }
    sync();
  });
  sync();
}
