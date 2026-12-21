/* Shared Orochi UI helpers: theme toggle, password visibility, and #modal-update lifecycle */
(function () {
  "use strict";

  var lastModalInvoker = null;
  var gettext = typeof window.gettext === "function" ? window.gettext : function (s) { return s; };
  var interpolate =
    typeof window.interpolate === "function"
      ? window.interpolate
      : function (fmt, obj, named) {
          if (!named) return fmt;
          return fmt.replace(/%\(([^)]+)\)s/g, function (_, k) {
            return obj[k];
          });
        };

  function applyStoredThemeFromStorage() {
    var stored = null;
    try {
      stored = localStorage.getItem("color-theme");
    } catch (e) {
      stored = null;
    }
    var prefersDark =
      window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    var isDark = stored === "dark" || (!stored && prefersDark);
    document.documentElement.classList.toggle("dark", isDark);
    syncThemeToggleUI();
    var activePopup = document.querySelector(".swal2-popup");
    if (activePopup && typeof window.applySwalTheme === "function") {
      window.applySwalTheme(activePopup);
    }
  }

  function syncThemeToggleUI() {
    var darkIcon = document.getElementById("theme-toggle-dark-icon");
    var lightIcon = document.getElementById("theme-toggle-light-icon");
    var toggleText = document.getElementById("theme-toggle-text");
    var isDark = document.documentElement.classList.contains("dark");
    if (darkIcon && lightIcon) {
      darkIcon.classList.toggle("hidden", isDark);
      lightIcon.classList.toggle("hidden", !isDark);
    }
    if (toggleText) {
      toggleText.textContent = isDark ? gettext("Light Mode") : gettext("Dark Mode");
    }
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      var stored = null;
      try {
        stored = localStorage.getItem("color-theme");
      } catch (e) {
        stored = null;
      }
      meta.content = stored ? (isDark ? "dark" : "light") : "light dark";
    }
  }

  window.syncThemeToggleUI = syncThemeToggleUI;

  window.openOrochiModal = function (widthClass) {
    var modal = document.getElementById("modal-update");
    if (!modal) return;
    if (modal.classList.contains("hidden") && document.activeElement instanceof HTMLElement) {
      lastModalInvoker = document.activeElement;
    }
    var wrapper = modal.firstElementChild;
    if (wrapper) {
      wrapper.classList.remove(
        "max-w-md",
        "max-w-xl",
        "max-w-2xl",
        "max-w-3xl",
        "max-w-4xl",
        "max-w-5xl",
        "max-w-6xl",
        "max-w-7xl"
      );
      wrapper.classList.add(widthClass || "max-w-2xl");
    }
    modal.classList.remove("hidden");
    modal.classList.add("flex");
    modal.setAttribute("aria-hidden", "false");
    modal.setAttribute("aria-modal", "true");
  };

  window.closeOrochiModal = function () {
    var modal = document.getElementById("modal-update");
    if (!modal) return;
    modal.classList.add("hidden");
    modal.classList.remove("flex");
    modal.setAttribute("aria-hidden", "true");
    modal.removeAttribute("aria-modal");
    var wrapper = modal.firstElementChild;
    if (wrapper) {
      wrapper.classList.remove(
        "max-w-md",
        "max-w-xl",
        "max-w-3xl",
        "max-w-4xl",
        "max-w-5xl",
        "max-w-6xl",
        "max-w-7xl"
      );
      if (!wrapper.classList.contains("max-w-2xl")) {
        wrapper.classList.add("max-w-2xl");
      }
    }
    if (lastModalInvoker && document.contains(lastModalInvoker)) {
      try {
        lastModalInvoker.focus();
      } catch (e) {
        // Ignore focus errors on non-focusable elements
      }
    }
    lastModalInvoker = null;
  };

  document.addEventListener("DOMContentLoaded", function () {
    // 1. Accessible password visibility toggle
    document.addEventListener("click", function (e) {
      var btn = e.target.closest(".toggle-password-visibility");
      if (!btn) return;
      var input = document.getElementById(btn.getAttribute("data-target"));
      if (!input) return;
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.setAttribute("aria-pressed", show ? "true" : "false");
      btn.setAttribute("aria-label", show ? gettext("Hide password") : gettext("Show password"));
      var icon = btn.querySelector("i, svg");
      if (icon) {
        icon.classList.toggle("fa-eye", !show);
        icon.classList.toggle("fa-eye-slash", show);
      }
    });

    // 2. Theme toggle + cross-tab storage synchronization
    syncThemeToggleUI();
    var themeToggleBtn = document.getElementById("theme-toggle");
    if (themeToggleBtn) {
      themeToggleBtn.addEventListener("click", function () {
        var nextDark = !document.documentElement.classList.contains("dark");
        document.documentElement.classList.toggle("dark", nextDark);
        try {
          localStorage.setItem("color-theme", nextDark ? "dark" : "light");
        } catch (e) {
          // Storage disabled; theme still applies for current page
        }
        syncThemeToggleUI();
        var activePopup = document.querySelector(".swal2-popup");
        if (activePopup && typeof window.applySwalTheme === "function") {
          window.applySwalTheme(activePopup);
        }
      });
    }
    window.addEventListener("storage", function (e) {
      if (e.key === "color-theme") {
        applyStoredThemeFromStorage();
      }
    });

    // 3. Universal #modal-update HTMX, backdrop, Escape & dismiss handlers
    if (document.body) {
      document.body.addEventListener("htmx:beforeRequest", function (evt) {
        if (evt.detail && evt.detail.target && evt.detail.target.id === "orochi-modal-content") {
          // A form or button inside the modal posting back into it must stay in the DOM until the
          // response arrives: htmx fires the HX-Trigger events (showMessage, closeModal, ...) on it.
          if (evt.detail.elt && evt.detail.target.contains(evt.detail.elt)) return;
          evt.detail.target.innerHTML =
            '<div class="p-8 text-center text-xs text-zinc-500 dark:text-zinc-400">' +
            '<i class="fas fa-spinner fa-spin mr-2"></i>' + gettext("Loading...") + "</div>";
          window.openOrochiModal("max-w-2xl");
        }
      });

      // hx-confirm with the app's dialog instead of the browser's window.confirm()
      document.body.addEventListener("htmx:confirm", function (evt) {
        var question = evt.detail && evt.detail.question;
        if (!question || typeof window.Swal === "undefined") return;
        evt.preventDefault();
        var destructive = /delete|remove|purge|discard|reset|cancel all|revoke|elimin|rimuov|svuot|scart|ripristin|annulla tutt|revoc|cancell/i.test(question);
        window.Swal.fire({
          title: destructive ? gettext("Are you sure?") : gettext("Please confirm"),
          text: question,
          icon: destructive ? "warning" : "question",
          showCancelButton: true,
          confirmButtonText: destructive ? gettext("Yes, continue") : gettext("Confirm"),
          cancelButtonText: gettext("Cancel"),
          confirmButtonColor: destructive ? "#e11d48" : "#3b82f6",
          focusCancel: destructive
        }).then(function (result) {
          if (result.isConfirmed) evt.detail.issueRequest(true);
        });
      });

      document.body.addEventListener("closeModal", function () {
        window.closeOrochiModal();
      });

      document.body.addEventListener("showMessage", function (evt) {
        if (typeof window.toast === "function" && evt.detail) {
          window.toast(evt.detail);
        }
      });

      function renderModalLoadError(target, title, message) {
        target.innerHTML =
          '<div class="p-8 text-center">' +
          '<i class="fas fa-exclamation-triangle fa-2x text-rose-500 mb-3"></i>' +
          '<h4 class="text-base font-semibold text-zinc-900 dark:text-white mb-1">' + title + "</h4>" +
          '<p class="text-xs text-zinc-500 dark:text-zinc-400">' + message + "</p>" +
          "</div>" +
          '<div class="px-6 py-4 border-t border-zinc-200 dark:border-zinc-700 flex justify-end">' +
          '<button type="button" data-modal-hide="modal-update" ' +
          'class="px-4 py-2 text-xs font-medium text-zinc-700 dark:text-zinc-200 bg-zinc-100 hover:bg-zinc-200 dark:bg-zinc-700 dark:hover:bg-zinc-600 rounded-lg transition-colors">' + gettext("Close") + "</button>" +
          "</div>";
      }

      document.body.addEventListener("htmx:responseError", function (evt) {
        var detail = evt.detail || {};
        var target = detail.target;
        if (!target || target.id !== "orochi-modal-content") return;
        var status = detail.xhr ? detail.xhr.status : 0;
        var reqPath = detail.requestConfig && detail.requestConfig.path ? detail.requestConfig.path : "";
        if (status === 404 && reqPath.indexOf("/info") !== -1) return;
        var msg = status === 403
          ? gettext("You do not have permission to perform this action.")
          : status === 404
            ? gettext("The requested resource was not found.")
            : interpolate(gettext("Request failed (HTTP %(status)s). Please try again."), { status: status || gettext("error") }, true);
        renderModalLoadError(target, gettext("Unable to load content"), msg);
      });

      document.body.addEventListener("htmx:sendError", function (evt) {
        var detail = evt.detail || {};
        var target = detail.target;
        if (!target || target.id !== "orochi-modal-content") return;
        renderModalLoadError(target, gettext("Network error"), gettext("Could not reach the server. Check your connection and try again."));
      });
    }

    document.addEventListener("click", function (e) {
      var modal = document.getElementById("modal-update");
      if (modal && e.target === modal) {
        window.closeOrochiModal();
        return;
      }
      var dismissBtn = e.target.closest(
        '[data-modal-hide="modal-update"], [data-modal-dismiss="modal-update"]'
      );
      if (dismissBtn) {
        e.preventDefault();
        window.closeOrochiModal();
      }
    });

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") {
        var modal = document.getElementById("modal-update");
        if (modal && !modal.classList.contains("hidden")) {
          window.closeOrochiModal();
        }
      }
    });
  });
})();
