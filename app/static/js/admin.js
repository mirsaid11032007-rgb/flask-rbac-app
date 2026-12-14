// CSP запрещает inline-скрипты, поэтому весь JS лежит в отдельном файле.
(function () {
  "use strict";

  var token = document.querySelector('meta[name="csrf-token"]').content;
  var statusEl = document.getElementById("admin-status");

  function say(message, ok) {
    statusEl.textContent = message;
    statusEl.className = "alert " + (ok ? "alert-success" : "alert-danger");
    statusEl.hidden = false;
  }

  // PUT / DELETE: CSRF-токен передаётся в заголовке X-CSRFToken
  async function api(method, url, body) {
    var res = await fetch(url, {
      method: method,
      credentials: "same-origin",
      headers: {
        "X-CSRFToken": token,
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    var data = {};
    try { data = await res.json(); } catch (e) { /* не JSON */ }
    if (!res.ok) { throw new Error(data.error || "Ошибка " + res.status); }
    return data;
  }

  document.querySelectorAll(".js-role").forEach(function (sel) {
    sel.addEventListener("change", async function () {
      try {
        await api("PUT", sel.dataset.url, { role: sel.value });
        sel.dataset.current = sel.value;
        say("Роль обновлена.", true);
      } catch (err) {
        sel.value = sel.dataset.current;
        say(err.message, false);
      }
    });
  });

  document.querySelectorAll(".js-active").forEach(function (box) {
    box.addEventListener("change", async function () {
      var wanted = box.checked;
      try {
        await api("PUT", box.dataset.url, { active: wanted });
        say(wanted ? "Пользователь включён." : "Пользователь отключён.", true);
      } catch (err) {
        box.checked = !wanted;
        say(err.message, false);
      }
    });
  });

  document.querySelectorAll(".js-delete").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      if (!window.confirm("Удалить пользователя " + btn.dataset.email + "?")) { return; }
      try {
        await api("DELETE", btn.dataset.url);
        btn.closest("tr").remove();
        say("Пользователь удалён.", true);
      } catch (err) {
        say(err.message, false);
      }
    });
  });
})();
