/*
 * Replacements for inline event handlers, so templates work under `script-src 'self'`.
 *
 *   data-action="name"        click calls the handler registered as `name` with (element, event);
 *                             data-action-arg holds a plain-string argument when one is needed.
 *                             Only registered handlers run: an injected attribute cannot call
 *                             arbitrary globals (e.g. eval), which would defeat the CSP.
 *   data-confirm="message"    on a <form>: submit only after confirm(); on a button/link: the
 *                             click (and its form submit) goes ahead only after confirm().
 *   data-sidebar-tab="cases"  on the index page, switch the sidebar tab instead of navigating;
 *                             data-close-mobile-nav also hides the mobile menu.
 *   #orochi-flash-messages    Django messages rendered as escaped text, shown as toasts.
 */
(function () {
  "use strict";

  var handlers = Object.create(null);
  // Generic handlers used by shared partials
  handlers.dismissAlert = function (el) {
    var alert = el.closest("[role=alert]");
    if (alert) alert.remove();
  };
  handlers.openModal = function (el) {
    var modal = document.getElementById(el.dataset.modalTarget || "modal-update");
    if (!modal) return;
    modal.classList.remove("hidden");
    modal.classList.add("flex");
    modal.setAttribute("aria-hidden", "false");
  };
  // Triage bulk bar (U2): tick every finding card currently visible after the search/severity filters
  handlers.triageSelectAll = function () {
    var boxes = document.querySelectorAll(".triage-finding-card .triage-select");
    var visible = Array.prototype.filter.call(boxes, function (box) {
      return box.closest(".triage-finding-card").offsetParent !== null;
    });
    var check = visible.some(function (box) { return !box.checked; });
    visible.forEach(function (box) { box.checked = check; });
  };
  handlers.closeModal = function (el) {
    var modal = document.getElementById(el.dataset.modalTarget || "modal-update");
    if (!modal) return;
    modal.classList.add("hidden");
    modal.classList.remove("flex");
    modal.setAttribute("aria-hidden", "true");
  };
  // UX-3: Triage suppression <dialog> requiring reason and scope
  handlers.openSuppressDialog = function (el) {
    var dlg = document.getElementById("triage-suppress-dialog");
    if (!dlg) return;
    var form = dlg.querySelector("form");
    var url = el.dataset.suppressUrl || "";
    var ruleLabel = dlg.querySelector("[data-suppress-rule-label]");
    if (ruleLabel) ruleLabel.textContent = el.dataset.ruleName || "";
    if (form && url) {
      form.setAttribute("hx-post", url);
      form.setAttribute("action", url);
      if (el.dataset.hxTarget) {
        form.setAttribute("hx-target", el.dataset.hxTarget);
      }
      var scopeSel = form.querySelector('select[name="suppression_scope"]');
      if (scopeSel && el.dataset.defaultScope) {
        scopeSel.value = el.dataset.defaultScope;
      }
      var caseInput = form.querySelector('input[name="suppression_case_id"]');
      if (caseInput) {
        caseInput.value = el.dataset.defaultCaseId || "";
      }
      var reasonInput = form.querySelector('input[name="disposition_note"]');
      if (reasonInput) reasonInput.value = "";
      if (window.htmx && typeof window.htmx.process === "function") {
        window.htmx.process(form);
      }
    }
    if (typeof dlg.showModal === "function") {
      dlg.showModal();
    } else {
      dlg.setAttribute("open", "");
    }
  };
  handlers.closeSuppressDialog = function () {
    var dlg = document.getElementById("triage-suppress-dialog");
    if (!dlg) return;
    if (typeof dlg.close === "function") {
      dlg.close();
    } else {
      dlg.removeAttribute("open");
    }
  };

  window.OrochiActions = {
    register: function (nameOrMap, fn) {
      if (typeof nameOrMap === "object") {
        Object.keys(nameOrMap).forEach(function (k) { handlers[k] = nameOrMap[k]; });
      } else {
        handlers[nameOrMap] = fn;
      }
    },
    has: function (name) { return Boolean(handlers[name]); }
  };

  // Confirmations run in the capture phase, before any other click/submit listener
  document.addEventListener("click", function (event) {
    var el = event.target.closest && event.target.closest("[data-confirm]");
    if (!el || el.tagName === "FORM") return;
    if (!window.confirm(el.dataset.confirm)) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }, true);

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (form && form.dataset && form.dataset.confirm !== undefined && form.tagName === "FORM") {
      if (!window.confirm(form.dataset.confirm)) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    }
  }, true);

  document.addEventListener("click", function (event) {
    if (!event.target.closest) return;

    var tabLink = event.target.closest("[data-sidebar-tab]");
    if (tabLink && typeof window.showSidebarTab === "function") {
      event.preventDefault();
      if (tabLink.hasAttribute("data-close-mobile-nav")) {
        var menu = document.getElementById("mobile-nav-menu");
        if (menu) menu.classList.add("hidden");
      }
      window.showSidebarTab(tabLink.dataset.sidebarTab, true);
      return;
    }

    var el = event.target.closest("[data-action]");
    if (!el) return;
    var fn = handlers[el.dataset.action];
    if (!fn) return;
    if (el.tagName === "A") event.preventDefault();
    fn(el, event);
  });

  document.addEventListener("DOMContentLoaded", function () {
    var box = document.getElementById("orochi-flash-messages");
    if (!box || typeof window.toast !== "function") return;
    box.querySelectorAll("[data-type]").forEach(function (msg) {
      window.toast({ type: msg.dataset.type, title: msg.textContent, content: "" });
    });
  });
})();
