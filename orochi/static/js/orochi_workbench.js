/*
 * Orochi workbench runtime (sidebar tabs, dump/plugin selection, DataTables, modals, export/download).
 * Server values come from #orochi-workbench-config data-* attributes and #orochi-selected-indexes JSON script
 * so templates stay free of inline JS and compatible with `script-src 'self'`.
 */
(function () {
  "use strict";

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

  function readWorkbenchConfig() {
    var el = document.getElementById("orochi-workbench-config");
    var ds = (el && el.dataset) || {};
    var selectedIndexes = [];
    var idxScript = document.getElementById("orochi-selected-indexes");
    if (idxScript) {
      try {
        var parsed = JSON.parse(idxScript.textContent || "[]");
        if (Array.isArray(parsed)) selectedIndexes = parsed;
      } catch (e) {
        selectedIndexes = [];
      }
    }
    return {
      selectedIndexes: selectedIndexes,
      selectedPlugin: ds.selectedPlugin || null,
      selectedQuery: ds.selectedQuery || null,
      hasCase: ds.hasCase === "1",
      vtUrl: ds.vtUrl || "",
      maxmindUrl: ds.maxmindUrl || "",
      analysisUrl: ds.analysisUrl || "",
      exportResultUrl: ds.exportResultUrl || "",
      resultHistoryUrl: ds.resultHistoryUrl || "",
      generateUrl: ds.generateUrl || "",
      dumpsPluginsUrl: ds.dumpsPluginsUrl || "",
      indicesUrl: ds.indicesUrl || "",
      deleteDumpUrl: ds.deleteDumpUrl || "",
      downloadUrl: ds.downloadUrl || "",
      exportUrl: ds.exportUrl || "",
    };
  }

  function initSidebarTabs(hasCase) {
    var KEY = "orochi-sidebar-tab";
    // Only the sidebar's own tabs get the active style and aria-selected: the navbar "Cases" links also carry
    // data-sidebar-tab, but they just call showSidebarTab (orochi_csp.js) and must keep their own look
    var tabs = document.querySelectorAll('[role="tab"][data-sidebar-tab]');
    if (!tabs.length) return;

    var show = function (name) {
      document.querySelectorAll("[data-sidebar-panel]").forEach(function (panel) {
        panel.classList.toggle("hidden", panel.dataset.sidebarPanel !== name);
      });
      tabs.forEach(function (tab) {
        var active = tab.dataset.sidebarTab === name;
        tab.setAttribute("aria-selected", active ? "true" : "false");
        ["bg-white", "dark:bg-zinc-700", "shadow-sm", "text-zinc-900", "dark:text-white"].forEach(function (c) {
          tab.classList.toggle(c, active);
        });
      });
      try {
        localStorage.setItem(KEY, name);
      } catch (e) {
        /* storage disabled */
      }
    };

    window.showSidebarTab = function (name, open) {
      show(name);
      var menu = document.getElementById("sidemenu");
      if (open && menu && menu.classList.contains("-translate-x-full")) {
        var btn = document.querySelector('[data-drawer-toggle="sidemenu"]');
        if (btn) btn.click();
      }
    };

    tabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        show(tab.dataset.sidebarTab);
      });
    });

    var params = new URLSearchParams(location.search);
    var initial = null;
    try {
      initial = localStorage.getItem(KEY);
    } catch (e) {
      initial = null;
    }
    if (params.get("tab") === "cases" || hasCase) initial = "cases";
    show(initial === "cases" ? "cases" : "workbench");
    if (params.get("tab") === "cases") {
      window.addEventListener("load", function () {
        window.showSidebarTab("cases", true);
      });
    }
  }

  function parseXhrMessage(xhr, fallback) {
    try {
      var data = JSON.parse((xhr && xhr.response) || "{}");
      return data.message || data.errors || fallback;
    } catch (e) {
      return fallback;
    }
  }

  function initWorkbench() {
    var cfg = readWorkbenchConfig();
    initSidebarTabs(cfg.hasCase);

    if (typeof window.jQuery === "undefined") return;
    var $ = window.jQuery;
    var escapeHtmlCell = window.OrochiSafe && window.OrochiSafe.escapeHtml ? window.OrochiSafe.escapeHtml : function (v) { return String(v == null ? "" : v); };

    // RESTORE INDEXES AND PLUGIN IF BOOKMARKS
    window.selectedIndexes = cfg.selectedIndexes.slice();
    window.selectedPlugin = cfg.selectedPlugin;
    window.selectedQuery = cfg.selectedQuery;

    function syncDumpVisuals() {
      $(".dump_container").each(function () {
        var $container = $(this);
        var isChecked = $container.find(":checkbox").is(":checked");
        $container.toggleClass("is-selected", isChecked);
        var $colorBox = $container.find(".color_box");
        var color = $container.data("color") || $container.css("--dump-color") || "#3b82f6";
        if (isChecked) {
          $colorBox.css("background-color", color);
          $container.find(".check_icon").css("opacity", "1");
        } else {
          $colorBox.css("background-color", "transparent");
          $container.find(".check_icon").css("opacity", "0");
        }
      });
    }

    function renderEmptyStage() {
      var tmpl = document.getElementById("tmpl_empty_stage");
      if (tmpl) {
        $("#main_stage").html(tmpl.innerHTML);
        if (window.selectedIndexes && window.selectedIndexes.length > 0) {
          $("#step_dump").addClass("border-blue-300 dark:border-blue-700 bg-blue-50/40 dark:bg-blue-950/20");
          $("#step_dump .step-badge").removeClass("hidden").html('<i class="fas fa-check text-blue-600 dark:text-blue-400"></i> ' + escapeHtmlCell(gettext("Done")));
          $("#step_plugin").addClass("ring-2 ring-emerald-500/40 border-emerald-300 dark:border-emerald-700 bg-emerald-50/40 dark:bg-emerald-950/20 animate-pulse");
          if (window.selectedIndexes.length === 2) {
            var $selectedDumps = $(".dump_container").filter(function () {
              return window.selectedIndexes.indexOf($(this).data("index")) > -1;
            });
            var host1 = ($selectedDumps.eq(0).data("host") || "").toString().trim();
            var host2 = ($selectedDumps.eq(1).data("host") || "").toString().trim();
            var isSameHost = Boolean(host1 && host2 && host1 === host2);

            if (isSameHost) {
              $("#main_stage").prepend(
                '<div id="temporal_diff_banner" class="mb-4 p-3.5 rounded-xl bg-indigo-50/80 dark:bg-indigo-950/40 border border-indigo-200 dark:border-indigo-800/60 flex items-center justify-between gap-3 shadow-2xs">' +
                  '<div class="flex items-center gap-2.5 text-xs text-indigo-900 dark:text-indigo-200">' +
                    '<i class="fas fa-clock-rotate-left text-indigo-600 dark:text-indigo-400 text-sm"></i>' +
                    "<span>" + interpolate(gettext("<strong>2 Dumps Selected (Host: %(host)s):</strong> Inspect chronological changes (processes, injected code, network) with <strong>Temporal Diff</strong>."), { host: escapeHtmlCell(host1) }, true) + "</span>" +
                  "</div>" +
                  '<a href="/temporal_diff/' + encodeURIComponent(window.selectedIndexes[0]) + "/" + encodeURIComponent(window.selectedIndexes[1]) + '/" target="_blank" class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold bg-indigo-600 hover:bg-indigo-700 text-white transition shadow-2xs shrink-0">' +
                    '<i class="fas fa-timeline"></i> ' + escapeHtmlCell(gettext("Open Temporal Diff")) +
                  "</a>" +
                "</div>"
              );
            }
          }
        }
      }
    }
    window.renderEmptyStage = renderEmptyStage;

    function deselectCase() {
      $("#case-list .case-item").removeClass("active bg-purple-50 text-purple-700 dark:bg-purple-950/50 dark:text-purple-300 border-purple-200 dark:border-purple-800/60 font-semibold");
      window.history.pushState({ selectedPlugin: null, selectedIndexes: window.selectedIndexes || [] }, "", "/");
      renderEmptyStage();
      if (window.selectedIndexes && window.selectedIndexes.length > 0 && window.selectedPlugin) {
        updateMainStage();
      }
    }
    window.deselectCase = deselectCase;

    // TOGGLE / DESELECT CASE CLICK LISTENER
    $(document).on("click", "#case-list .case-item", function (e) {
      var $this = $(this);
      var caseId = String($this.data("case-id"));
      var activeCaseId = $("#case_detail_view").data("case-id");
      var isCurrentlyActive = $this.hasClass("active") || (activeCaseId && String(activeCaseId) === caseId);

      if (isCurrentlyActive) {
        e.preventDefault();
        e.stopImmediatePropagation();
        deselectCase();
        return false;
      }
    });

    window.onpopstate = function (event) {
      var path = window.location.pathname;
      if (path === "/" || path === "") {
        $("#case-list .case-item").removeClass("active bg-purple-50 text-purple-700 dark:bg-purple-950/50 dark:text-purple-300 border-purple-200 dark:border-purple-800/60 font-semibold");
        if (!window.selectedPlugin || !window.selectedIndexes || window.selectedIndexes.length === 0) {
          renderEmptyStage();
        }
      } else if (path.startsWith("/case/")) {
        var parts = path.split("/").filter(Boolean);
        var caseId = parts[1];
        if (caseId) {
          $("#case-list .case-item").removeClass("active bg-purple-50 text-purple-700 dark:bg-purple-950/50 dark:text-purple-300 border-purple-200 dark:border-purple-800/60 font-semibold");
          $('#case-list .case-item[data-case-id="' + caseId + '"]').addClass("active bg-purple-50 text-purple-700 dark:bg-purple-950/50 dark:text-purple-300 border-purple-200 dark:border-purple-800/60 font-semibold");
        }
      }

      if (event && event.state) {
        window.selectedPlugin = event.state.selectedPlugin;
        window.selectedIndexes = event.state.selectedIndexes || [];
        $(".dump_container :checkbox").each(function () {
          var idx = $(this).closest(".dump_container").data("index");
          $(this).prop("checked", window.selectedIndexes.includes(idx));
        });
        syncDumpVisuals();
        update_sidebar();
      }
    };

    // HTMX custom events & CSP-safe feedback handlers
    document.body.addEventListener("showMessage", function (evt) {
      toast(evt.detail);
    });
    document.body.addEventListener("closeModal", function () {
      if (typeof window.closeOrochiModal === "function") {
        window.closeOrochiModal();
      } else {
        var m = document.getElementById("modal-update");
        if (m) {
          m.classList.add("hidden");
          m.classList.remove("flex");
        }
      }
      document.querySelectorAll("[modal-backdrop]").forEach(function (el) {
        el.remove();
      });
      document.body.classList.remove("overflow-hidden");
    });
    document.body.addEventListener("refreshCases", function () {
      window.location.reload();
    });
    document.body.addEventListener("htmx:afterSwap", function (evt) {
      if (evt.detail.target && evt.detail.target.id === "main_stage") {
        var caseView = document.getElementById("case_detail_view");
        if (caseView) {
          window.selectedPlugin = null;
          $("#list_plugin input[type=radio]").prop("checked", false);
          var activeCaseId = String($(caseView).data("case-id") || "");
          $("#case-list .case-item").removeClass("active bg-purple-50 text-purple-700 dark:bg-purple-950/50 dark:text-purple-300 border-purple-200 dark:border-purple-800/60 font-semibold");
          if (activeCaseId) {
            $('#case-list .case-item[data-case-id="' + activeCaseId + '"]').addClass("active bg-purple-50 text-purple-700 dark:bg-purple-950/50 dark:text-purple-300 border-purple-200 dark:border-purple-800/60 font-semibold");
          }
        }
      }
    });
    document.body.addEventListener("htmx:afterRequest", function (evt) {
      var elt = evt.detail && evt.detail.elt;
      if (!elt || !elt.dataset || !elt.dataset.htmxFeedback) return;
      var kind = elt.dataset.htmxFeedback;
      var ok = Boolean(evt.detail.successful);
      var xhr = evt.detail.xhr;
      if (kind === "verify-integrity") {
        toast({
          title: gettext("Integrity check"),
          content: parseXhrMessage(xhr, ok ? gettext("Integrity check finished.") : gettext("Integrity check failed.")),
          type: ok ? "info" : "error",
        });
      } else if (kind === "reload-symbols") {
        if (ok) {
          toast({ title: gettext("Operation successful!"), content: parseXhrMessage(xhr, gettext("Symbols reloaded.")), type: "success" });
          window.selectedPlugin = null;
          if (typeof window.updateSidebar === "function") window.updateSidebar();
        } else {
          toast({ title: gettext("Operation error!"), content: parseXhrMessage(xhr, gettext("Error reloading symbols.")), type: "error" });
        }
      } else if (kind === "retry-dump") {
        if (ok) {
          toast({ title: gettext("Retry"), content: gettext("Dump processing restarted."), type: "success" });
        } else {
          toast({ title: gettext("Operation error!"), content: parseXhrMessage(xhr, gettext("Retry failed.")), type: "error" });
        }
      }
    });
    document.body.addEventListener("htmx:targetError", function (evt) {
      if (evt.detail.target === "#orochi-modal-content" && evt.detail.elt.tagName === "FORM") {
        evt.preventDefault();
      } else {
        console.error("HTMX targetError detail:", evt.detail);
      }
    });
    document.body.addEventListener("htmx:responseError", function (evt) {
      if (evt.detail.xhr.status === 404 && evt.detail.requestConfig.path.includes("/info")) {
        var target = evt.detail.target;
        target.innerHTML =
          '<div class="p-8 text-center">' +
            '<i class="fas fa-cog fa-spin fa-3x text-zinc-500 dark:text-zinc-400 mb-4"></i>' +
            '<h4 class="text-xl font-bold text-zinc-900 dark:text-white mb-2">' + escapeHtmlCell(gettext("Processing Dump...")) + "</h4>" +
            '<p class="text-zinc-500 dark:text-zinc-400">' + escapeHtmlCell(gettext("The dump information is currently being processed. Please wait a moment and try again.")) + "</p>" +
          "</div>" +
          '<div class="p-6 border-t border-zinc-300 dark:border-zinc-600 flex justify-end">' +
            '<button type="button" data-action="closeModal" class="px-5 py-2.5 text-sm font-medium text-zinc-900 dark:text-white bg-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-600 rounded-lg transition-colors">' + escapeHtmlCell(gettext("Close")) + "</button>" +
          "</div>";
      }
    });

    if (window.location.hash && window.location.hash.startsWith("#dump_")) {
      var hashIdx = window.location.hash.slice("#dump_".length).trim();
      if (hashIdx && !window.selectedIndexes.includes(hashIdx)) {
        window.selectedIndexes.push(hashIdx);
      }
    }

    if (window.selectedIndexes && window.selectedIndexes.length > 0) {
      window.selectedIndexes.forEach(function (element) {
        var container = $("#index-list .dump_container").filter('[data-index="' + element + '"]');
        if (container.length === 1) {
          var checkbox = $(":checkbox", container);
          checkbox.prop("checked", true);
        }
      });
      syncDumpVisuals();
      update_sidebar();
    } else {
      syncDumpVisuals();
    }

    var initialCaseId = $("#case_detail_view").data("case-id");
    if (initialCaseId) {
      $('#case-list .case-item[data-case-id="' + initialCaseId + '"]').addClass("active bg-purple-50 text-purple-700 dark:bg-purple-950/50 dark:text-purple-300 border-purple-200 dark:border-purple-800/60 font-semibold");
    }

    // HIDE/SHOW NOTE PANEL
    $(document).on("shown.bs.offcanvas", "#leftNote", function () {
      $("#toggle_note").removeClass("btn-outline-danger");
    });

    // TOGGLE HOST GROUP IN SIDEBAR (registered via OrochiActions to stay CSP-clean)
    window.toggleHostGroup = function (headerEl, event) {
      if (event && event.target && event.target.closest && event.target.closest("a")) {
        return;
      }
      var $group = $(headerEl).closest(".host-group");
      var $dumps = $group.find("> .host-dumps");
      var $caret = $(headerEl).find(".host-caret");
      $dumps.slideToggle(150);
      $caret.toggleClass("-rotate-90");
    };
    if (window.OrochiActions) {
      window.OrochiActions.register("toggleHostGroup", window.toggleHostGroup);
    }

    // FILTER DUMP LIST
    $(document).on("keyup", "#filter_dump", function () {
      var value = $(this).val().toLowerCase().trim();
      if (!value) {
        $(".nested-list li, .host-group, .host-dumps").show();
        return;
      }

      $(".nested-list .dump_container").each(function () {
        var $dumpItem = $(this).closest("li");
        var text = $(this).text().toLowerCase();
        $dumpItem.toggle(text.indexOf(value) > -1);
      });

      $(".host-group").each(function () {
        var $group = $(this);
        var hostName = ($group.data("host") || "").toString().toLowerCase();
        if (hostName.indexOf(value) > -1) {
          $group.show();
          $group.find(".host-dumps").show();
          $group.find(".host-dumps li").show();
        } else {
          var visibleChildren = $group.find(".host-dumps li:visible").length;
          if (visibleChildren > 0) {
            $group.show();
            $group.find(".host-dumps").show();
          } else {
            $group.hide();
          }
        }
      });
    });

    // FILTER PLUGIN LIST
    $(document).on("keyup", "#filter_plugin", function () {
      var value = $(this).val().toLowerCase();
      $("#list_plugin li").filter(function () {
        $(this).toggle($(this).text().toLowerCase().indexOf(value) > -1);
      });
    });

    // VT INFO DIALOG
    $(document).on("click", ".vt-info", function () {
      var path = $(this).data("path");
      $.ajax({
        url: cfg.vtUrl,
        data: { path: path },
        dataType: "json",
        method: "get",
        beforeSend: function () {
          $("#orochi-modal-content").html("");
          openOrochiModal("max-w-7xl");
        },
        success: function (data) {
          var el = document.createElement("orochi-json-modal");
          el.data = { title: gettext("VirusTotal Report"), data: data };
          $("#orochi-modal-content").empty().append(el);
        },
        error: function (data) {
          var el = document.createElement("orochi-json-modal");
          el.data = { title: gettext("VirusTotal Report"), data: data.responseJSON };
          $("#orochi-modal-content").empty().append(el);
        },
      });
    });

    // MAXMIND INFO
    $(document).on("click", ".maxmind-info", function () {
      var ip = $(this).data("ip");
      $.ajax({
        url: cfg.maxmindUrl,
        data: { ip: ip },
        dataType: "json",
        method: "get",
        beforeSend: function () {
          $("#orochi-modal-content").html("");
          openOrochiModal("max-w-7xl");
        },
        success: function (data) {
          var el = document.createElement("orochi-json-modal");
          el.data = { title: gettext("MaxMind Report"), data: data };
          $("#orochi-modal-content").empty().append(el);
        },
        error: function (data) {
          var el = document.createElement("orochi-json-modal");
          el.data = { title: gettext("MaxMind Report"), data: data.responseJSON };
          $("#orochi-modal-content").empty().append(el);
        },
      });
    });

    // UPDATE MAIN PAGE AFTER SELECTING PLUGIN
    function updateMainStage() {
      var $stage = $("#main_stage");
      var isCaseDetailActive = $("#case_detail_view").length > 0;

      if (window.selectedPlugin == null || window.selectedIndexes.length === 0) {
        if (!isCaseDetailActive) {
          window.history.pushState({ selectedPlugin: null, selectedIndexes: null }, "", "/");
          renderEmptyStage();
        }
        return;
      }

      window.history.pushState(
        { selectedPlugin: window.selectedPlugin, selectedIndexes: window.selectedIndexes },
        "",
        "/indexes/" + window.selectedIndexes.join(",") + "/plugin/" + window.selectedPlugin
      );

      $.get(cfg.analysisUrl, { indexes: window.selectedIndexes, plugin: window.selectedPlugin })
        .done(function (data) {
          $stage.html(data);
          if ($stage && $stage.length && $stage[0] && typeof htmx !== "undefined") {
            htmx.process($stage[0]);
          }
          if (typeof initAccordions === "function") {
            initAccordions();
          }

          var columns = $("#example thead tr th").map(function () { return $(this).text(); }).get();
          if (columns.length > 0) {
            initializeDataTable(columns);
          }

          // MANAGE AUTOREFRESH
          var running = $(".is-running").length;
          var autorefresh = localStorage.getItem("autorefresh") === "true";
          if (running > 0 && autorefresh) {
            setTimeout(updateMainStage, 5000);
          }
        })
        .fail(function () {
          renderEmptyStage();
          toast({
            title: gettext("Plugin results!"),
            content: gettext("Error showing plugin results."),
            type: "error",
          });
        });
    }

    // INITIALIZE DATATABLE
    function initializeDataTable(columns) {
      var notFilter = ["orochi_color", "__children", "actions", "Loading", "Empty", "Disabled", "Not started"];
      var pluginLower = String(window.selectedPlugin || "").toLowerCase();

      var extraColumnDefs = [];
      columns.forEach(function (colName, idx) {
        if (pluginLower.includes("ldrmodules") && ["InLoad", "InInit", "InMem"].includes(colName)) {
          extraColumnDefs.push({
            targets: idx,
            render: function (data, type) {
              if (type !== "display") return data;
              var val = String(data ?? "").trim().toLowerCase();
              if (val === "true") {
                return '<span class="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800/60">True</span>';
              }
              if (val === "false") {
                return '<span class="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-bold bg-rose-50 text-rose-700 dark:bg-rose-950/50 dark:text-rose-300 border border-rose-200 dark:border-rose-800/60">False</span>';
              }
              return escapeHtmlCell(data);
            },
          });
        } else if (pluginLower.includes("svcscan") && colName === "State") {
          extraColumnDefs.push({
            targets: idx,
            render: function (data, type) {
              if (type !== "display") return data;
              var raw = String(data ?? "").trim();
              var upper = raw.toUpperCase();
              if (upper.includes("RUNNING")) {
                return '<span class="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800/60">' + escapeHtmlCell(raw) + "</span>";
              }
              if (upper.includes("STOPPED")) {
                return '<span class="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-medium bg-zinc-100 text-zinc-600 dark:bg-zinc-700/60 dark:text-zinc-300 border border-zinc-200 dark:border-zinc-600">' + escapeHtmlCell(raw) + "</span>";
              }
              return '<span class="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-semibold bg-amber-50 text-amber-700 dark:bg-amber-950/50 dark:text-amber-300 border border-amber-200 dark:border-amber-800/60">' + escapeHtmlCell(raw) + "</span>";
            },
          });
        } else if (pluginLower.includes("envars") && colName === "Variable") {
          extraColumnDefs.push({
            targets: idx,
            render: function (data, type) {
              if (type !== "display") return data;
              var raw = String(data ?? "").trim();
              if (/(KEY|TOKEN|SECRET|PASS|AUTH|CRED|API|AWS_|PRIVATE)/i.test(raw)) {
                return '<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono font-bold bg-amber-50 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300 border border-amber-200 dark:border-amber-800/60"><i class="fa-solid fa-key text-[9px]"></i>' + escapeHtmlCell(raw) + "</span>";
              }
              return escapeHtmlCell(data);
            },
          });
        } else if (colName === "PID" || colName === "PPID") {
          extraColumnDefs.push({
            targets: idx,
            render: function (data, type) {
              if (type !== "display" || data === null || data === undefined || data === "") return data;
              var rawPid = String(data).trim();
              var singleDump = window.selectedIndexes && window.selectedIndexes.length === 1 ? window.selectedIndexes[0] : "";
              if (singleDump && /^\d+$/.test(rawPid) && parseInt(rawPid, 10) > 0) {
                var dossierTitle = escapeHtmlCell(interpolate(gettext("Open Process 360° Dossier (PID %(pid)s)"), { pid: rawPid }, true));
                return '<button type="button" data-action="openProcessDossier" data-dump="' + escapeHtmlCell(singleDump) + '" data-pid="' + parseInt(rawPid, 10) + '" class="inline-flex items-center gap-1 font-mono text-[11px] font-semibold px-1.5 py-0.5 rounded bg-blue-50 hover:bg-blue-100 dark:bg-blue-950/50 dark:hover:bg-blue-900/60 text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-800/60 transition cursor-pointer" title="' + dossierTitle + '"><i class="fa-solid fa-address-card text-[9px]"></i><span>' + escapeHtmlCell(rawPid) + "</span></button>";
              }
              return '<span class="font-mono text-[11px] font-semibold px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-700/60 text-zinc-800 dark:text-zinc-200">' + escapeHtmlCell(data) + "</span>";
            },
          });
        }
      });

      window.openProcessDossierModal = function (dumpIndex, pid) {
        if (!dumpIndex || !pid) return;
        var modal = document.getElementById("modal-update");
        var content = document.getElementById("orochi-modal-content");
        var url = "/dump/" + encodeURIComponent(dumpIndex) + "/process/" + encodeURIComponent(pid) + "/dossier?modal=1";
        if (!modal || !content) {
          window.open("/dump/" + encodeURIComponent(dumpIndex) + "/process/" + encodeURIComponent(pid) + "/dossier", "_blank");
          return;
        }
        if (typeof htmx !== "undefined") {
          htmx.ajax("GET", url, { target: "#orochi-modal-content", swap: "innerHTML" }).then(function () {
            modal.classList.remove("hidden");
            modal.classList.add("flex");
          });
        } else {
          $.get(url, function (html) {
            content.innerHTML = html;
            modal.classList.remove("hidden");
            modal.classList.add("flex");
          });
        }
      };
      if (window.OrochiActions) {
        window.OrochiActions.register("openProcessDossier", function (el) {
          window.openProcessDossierModal(el.dataset.dump, el.dataset.pid);
        });
      }

      var triggerServerExport = function (fmt, dt) {
        var params = new URLSearchParams();
        var indexes = window.selectedIndexes || [];
        indexes.forEach(function (idx) { params.append("indexes[]", idx); });
        params.append("plugin", window.selectedPlugin || "");
        params.append("format", fmt);
        var searchQuery = dt && typeof dt.search === "function" ? dt.search() : "";
        if (searchQuery) {
          params.append("search", searchQuery);
        }
        window.location.href = cfg.exportResultUrl + "?" + params.toString();
      };

      var table = $("#example").DataTable({
        dom: '<"flex flex-wrap items-center justify-between gap-4 mb-4"<"flex flex-wrap items-center gap-3"lB><"flex items-center gap-3"f>>rt<"flex flex-wrap items-center justify-between gap-4 mt-4 pt-3 border-t border-zinc-100 dark:border-zinc-700/50"<"text-xs font-medium text-zinc-500 dark:text-zinc-400"i><"pagination-wrapper"p>>',
        buttons: [
          {
            text: '<i class="fa-solid fa-file-csv text-emerald-600 dark:text-emerald-400 mr-1.5"></i>CSV',
            className: "dt-btn-export dt-btn-csv",
            titleAttr: gettext("Export all rows to CSV"),
            action: function (e, dt) { triggerServerExport("csv", dt); },
          },
          {
            text: '<i class="fa-solid fa-file-excel text-emerald-700 dark:text-emerald-400 mr-1.5"></i>Excel',
            className: "dt-btn-export dt-btn-excel",
            titleAttr: gettext("Export all rows to Excel (XLSX)"),
            action: function (e, dt) { triggerServerExport("xlsx", dt); },
          },
          {
            text: '<i class="fa-solid fa-code text-amber-600 dark:text-amber-400 mr-1.5"></i>JSON',
            className: "dt-btn-export dt-btn-json",
            titleAttr: gettext("Export all rows to JSON"),
            action: function (e, dt) { triggerServerExport("json", dt); },
          },
          {
            text: '<i class="fa-solid fa-file-code text-blue-600 dark:text-blue-400 mr-1.5"></i>XML',
            className: "dt-btn-export dt-btn-xml",
            titleAttr: gettext("Export all rows to XML"),
            action: function (e, dt) { triggerServerExport("xml", dt); },
          },
          {
            text: '<i class="fa-solid fa-clock-rotate-left text-purple-600 dark:text-purple-400 mr-1.5"></i>' + escapeHtmlCell(gettext("History")),
            className: "dt-btn-export dt-btn-history",
            titleAttr: gettext("Previous runs of this plugin: who, when, versions, archived rows"),
            action: function () {
              var params = new URLSearchParams();
              (window.selectedIndexes || []).forEach(function (idx) { params.append("indexes[]", idx); });
              params.append("plugin", window.selectedPlugin || "");
              var modal = document.getElementById("modal-update");
              modal.classList.remove("hidden");
              modal.classList.add("flex");
              htmx.ajax("GET", cfg.resultHistoryUrl + "?" + params.toString(), { target: "#orochi-modal-content", swap: "innerHTML" });
            },
          },
        ],
        language: {
          search: "",
          searchPlaceholder: gettext("Search records..."),
          lengthMenu: gettext("Show _MENU_ entries"),
          info: gettext("Showing _START_ to _END_ of _TOTAL_ entries"),
          infoEmpty: gettext("Showing 0 to 0 of 0 entries"),
          infoFiltered: gettext("(filtered from _MAX_ total entries)"),
          emptyTable: '<div class="flex flex-col items-center justify-center py-8 text-center"><div class="w-12 h-12 rounded-full bg-zinc-100 dark:bg-zinc-800 flex items-center justify-center text-zinc-400 dark:text-zinc-500 mb-2.5"><i class="fas fa-database text-lg"></i></div><p class="text-sm font-semibold text-zinc-700 dark:text-zinc-200 mb-0.5">' + escapeHtmlCell(gettext("No data available in table")) + '</p><p class="text-xs text-zinc-400 dark:text-zinc-500">' + escapeHtmlCell(gettext("Run a plugin or adjust your filters to view results.")) + "</p></div>",
          zeroRecords: '<div class="flex flex-col items-center justify-center py-8 text-center"><div class="w-12 h-12 rounded-full bg-zinc-100 dark:bg-zinc-800 flex items-center justify-center text-zinc-400 dark:text-zinc-500 mb-2.5"><i class="fas fa-filter-circle-xmark text-lg"></i></div><p class="text-sm font-semibold text-zinc-700 dark:text-zinc-200 mb-0.5">' + escapeHtmlCell(gettext("No matching records found")) + '</p><p class="text-xs text-zinc-400 dark:text-zinc-500">' + escapeHtmlCell(gettext("Try refining your search query.")) + "</p></div>",
          paginate: {
            first: '<i class="fas fa-angles-left text-[11px]"></i>',
            previous: '<i class="fas fa-chevron-left text-[11px]"></i>',
            next: '<i class="fas fa-chevron-right text-[11px]"></i>',
            last: '<i class="fas fa-angles-right text-[11px]"></i>',
          },
        },
        scrollY: 600,
        scrollX: true,
        ordering: true,
        initComplete: function () {
          var settings = this.api().settings()[0];
          var footerRow = (settings && settings.aoFooter && settings.aoFooter[0]) || [];
          this.api().columns().every(function (colIdx) {
            var column = this;
            var footerCell = footerRow[colIdx] && footerRow[colIdx].cell ? column.footer() : null;
            if (footerCell) {
              var title = footerCell.textContent.trim();
              if (!notFilter.includes(title)) {
                var input = document.createElement("input");
                input.id = title;
                input.className = "headFilter";
                input.placeholder = interpolate(gettext("Filter %(column)s..."), { column: title }, true);
                footerCell.replaceChildren(input);

                input.addEventListener("keyup", function () {
                  if (column.search() !== input.value) {
                    column.search(input.value).draw();
                  }
                });
              }
            }
          });
        },
        ajax: {
          url: cfg.generateUrl,
          data: function (d) {
            d.indexes = window.selectedIndexes;
            d.plugin = window.selectedPlugin;
            d.columns = columns;
            var mapFilter = [];
            $(".headFilter").each(function () {
              if ($(this).attr("id") && $(this).val()) {
                mapFilter.push($(this).attr("id") + "___" + $(this).val());
              }
            });
            d.filters = mapFilter;
          },
        },
        columnDefs: [
          {
            targets: "maxmind",
            // Escapes the plugin value and the lookup address (orochi_safe_html.js)
            render: window.OrochiSafe.maxmindCell,
          },
          { targets: "orochi_color", orderable: false },
          { targets: "__children", orderable: false },
          { targets: "actions", orderable: false },
        ].concat(extraColumnDefs),
        processing: true,
        serverSide: true,
        drawCallback: function (settings) {
          $("#example_processing").hide();
          var tbody = (settings && settings.nTBody) || (this.api && this.api().table && this.api().table().body ? this.api().table().body() : null);
          if (tbody && tbody instanceof Element) {
            tbody.querySelectorAll("tr").forEach(function (tr) {
              var hasAnno = tr.querySelector('[data-has-annotations="true"]');
              tr.classList.toggle("bg-sky-50/50", Boolean(hasAnno));
              tr.classList.toggle("dark:bg-sky-950/25", Boolean(hasAnno));
            });
            if (typeof htmx !== "undefined") {
              htmx.process(tbody);
            }
          }
        },
      });

      table.on("draw.dt xhr.dt error.dt", function () {
        $("#example_processing").hide();
      });

      if (!window._orochiReloadPluginTableBound) {
        window._orochiReloadPluginTableBound = true;
        document.body.addEventListener("reloadPluginTable", function () {
          if ($.fn.DataTable && $.fn.DataTable.isDataTable("#example")) {
            $("#example").DataTable().ajax.reload(null, false);
          }
        });
      }

      // QUICK FILTER PILL FOR LDRMODULES (UNLINKED ONLY)
      if (pluginLower.includes("ldrmodules")) {
        var $wrapper = $("#example_wrapper");
        if ($wrapper.length && !$("#btn-ldrmodules-unlinked").length) {
          var $btn = $('<button type="button" id="btn-ldrmodules-unlinked" data-active="false" class="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold rounded-lg border border-rose-200 dark:border-rose-800/60 bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 hover:bg-rose-100 dark:hover:bg-rose-900/50 transition cursor-pointer"><i class="fa-solid fa-link-slash text-[10px]"></i><span>' + escapeHtmlCell(gettext("Unlinked Only")) + "</span></button>");
          $btn.on("click", function () {
            var active = $(this).attr("data-active") === "true";
            if (active) {
              $(this).attr("data-active", "false").removeClass("ring-2 ring-rose-500 bg-rose-600 text-white").addClass("bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300");
              table.search("").draw();
            } else {
              $(this).attr("data-active", "true").removeClass("bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300").addClass("ring-2 ring-rose-500 bg-rose-600 text-white");
              table.search("false").draw();
            }
          });
          $wrapper.find(".dt-search, .dataTables_filter").first().before($btn);
        }
      }

      // RESTORE SEARCH FROM BOOKMARKS
      if (window.selectedQuery != null) {
        table.search(window.selectedQuery).draw();
        window.selectedQuery = null;
      }
    }

    // REFRESH DUMP/PLUGIN CHECKBOXES
    function update_sidebar() {
      var indexes = [];
      $("#list_plugin").html("");
      $(".dump_container :checked").each(function () {
        indexes.push($(this).closest(".dump_container").data("index"));
      });
      syncDumpVisuals();
      if ($(".dump_container").length === 0) {
        $("#index-list").html('<div class="alert alert-primary mt-3" role="alert">' + escapeHtmlCell(gettext("No dumps!")) + "</div>");
      } else if (indexes.length > 0) {
        var url = cfg.dumpsPluginsUrl.replace(/111111111122222222223333333333444444/, indexes.join(","));
        $.ajax({
          url: url,
          method: "get",
          dataType: "json",
          success: function (data) {
            data.forEach(function (plugin) {
              var el = document.createElement("orochi-plugin");
              el.data = plugin;
              document.getElementById("list_plugin").appendChild(el);
            });
            if (window.selectedPlugin) {
              var label = $("#list_plugin li label").filter('[data-plugin="' + window.selectedPlugin + '"]');
              var radio = $(":radio", label.parent());
              radio.prop("checked", true);
            }
          },
        });
      }
      window.selectedIndexes = indexes;
      updateMainStage();
    }
    window.updateSidebar = update_sidebar;

    // ADD OR REMOVE INDEX REFRESH DATA AND AVAILABLE PLUGINS
    $(document).on("change", ".dump_container :checkbox", function () {
      $("#filter_plugin").val("");
      syncDumpVisuals();
      update_sidebar();
    });

    // GET ANALYSIS RESULT DATA
    $(document).on("change", "input[type=radio][name=plugin_radio]", function () {
      var pluginName = $(this).val() || $(this).parents("li").find("label").data("plugin");
      if (pluginName) {
        window.selectedPlugin = pluginName;
        updateMainStage();
      }
    });

    $(document).on("click", "#list_plugin label[data-plugin]", function () {
      var pluginName = $(this).data("plugin");
      var $radio = $(this).find("input[type=radio][name=plugin_radio]");
      if ($radio.length && !$radio.prop("checked")) {
        $radio.prop("checked", true).trigger("change");
      } else if (pluginName) {
        window.selectedPlugin = pluginName;
        updateMainStage();
      }
    });

    // SHOW ERROR LOG
    $(document).on("click", ".btn-log", function () {
      var preEl = document.createElement("pre");
      preEl.className = "text-left text-sm bg-zinc-50 border border-zinc-200 dark:bg-zinc-700 dark:border-zinc-600 p-4 rounded text-zinc-800 dark:text-zinc-200 overflow-x-auto";
      var codeEl = document.createElement("code");
      var raw = $(this).data("log") ?? "";
      try {
        codeEl.textContent = decodeURIComponent(String(raw));
      } catch (e) {
        codeEl.textContent = String(raw);
      }
      preEl.appendChild(codeEl);
      Swal.fire({
        html: preEl.outerHTML,
        width: "80%",
        showCloseButton: true,
        showConfirmButton: false,
      });
    });

    // ENABLE OR DISABLE BUTTONS
    $(document).on("click", ".list-dump", function () {
      $(this).toggleClass("active ring-2 ring-offset-2 ring-offset-zinc-900 ring-zinc-400 bg-zinc-100 dark:bg-zinc-600");
      setTimeout(function () {
        var $activeDumps = $(".list-dump.active");
        var indexes = $activeDumps.map(function () { return $(this).data("index"); }).get();

        if (indexes.length === 2) {
          $("#diff-dump").prop("disabled", false);

          var host1 = ($activeDumps.eq(0).data("host") || "").toString().trim();
          var host2 = ($activeDumps.eq(1).data("host") || "").toString().trim();
          var isSameHost = Boolean(host1 && host2 && host1 === host2);

          if (isSameHost) {
            $("#temporal-diff-dump").prop("disabled", false);
            $("#temporal-diff-dump").attr("title", interpolate(gettext('Temporal diff for host "%(host)s" (T1 vs T2)'), { host: host1 }, true));
          } else {
            $("#temporal-diff-dump").prop("disabled", true);
            if (!host1 && !host2) {
              $("#temporal-diff-dump").attr("title", gettext("Temporal diff disabled: dumps have no host assigned"));
            } else if (!host1 || !host2) {
              $("#temporal-diff-dump").attr("title", gettext("Temporal diff disabled: dumps are not from the same host (one dump has no host)"));
            } else {
              $("#temporal-diff-dump").attr("title", interpolate(gettext('Temporal diff disabled: dumps are from different hosts ("%(host1)s" vs "%(host2)s")'), { host1: host1, host2: host2 }, true));
            }
          }
        } else {
          $("#diff-dump").prop("disabled", true);
          $("#temporal-diff-dump").prop("disabled", true);
          $("#temporal-diff-dump").attr("title", gettext("Temporal diff requires exactly 2 dumps from the same host"));
        }
        $("#btn-resubmit").prop("disabled", indexes.length === 0);
      }, 50);
    });

    // DIFF PLUGINS
    $(document).on("click", "#diff-dump", function () {
      var indexes = $(".list-dump.active").map(function () { return $(this).data("index"); }).get();
      var plugin = $(this).data("plugin");
      if (indexes.length === 2) {
        window.open("/diff_view/" + indexes[0] + "/" + indexes[1] + "/" + plugin, "_blank");
      }
    });

    // TEMPORAL DIFF
    $(document).on("click", "#temporal-diff-dump", function () {
      var $activeDumps = $(".list-dump.active");
      var indexes = $activeDumps.map(function () { return $(this).data("index"); }).get();
      if (indexes.length === 2) {
        var host1 = ($activeDumps.eq(0).data("host") || "").toString().trim();
        var host2 = ($activeDumps.eq(1).data("host") || "").toString().trim();
        if (!host1 || !host2 || host1 !== host2) return;
        window.open("/temporal_diff/" + indexes[0] + "/" + indexes[1] + "/", "_blank");
      }
    });

    // RERUN PLUGIN FORM SUBMIT
    $(document).on("submit", "#rerun-plugin", function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = new FormData();
      var jsonData = form.serializeArray();
      var obj = {};
      jsonData.forEach(function (item) { obj[item.name] = item.value; });
      form.find('input[type="file"]').each(function () {
        if (this.name && this.files && this.files.length > 0) {
          for (var i = 0; i < this.files.length; i++) {
            formData.append(this.name, this.files[i]);
          }
        }
      });
      $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
      formData.append("payload", JSON.stringify(obj));
      $.ajax({
        url: form.attr("action"),
        data: formData,
        type: form.attr("method"),
        dataType: "json",
        processData: false,
        contentType: false,
        success: function (data) {
          var m = document.getElementById("modal-update");
          if (m) { m.classList.add("hidden"); m.classList.remove("flex"); }
          toast({ title: gettext("Plugin resubmit!"), content: data.message, type: "success" });
          updateMainStage();
        },
        error: function () {
          toast({ title: gettext("Plugin resubmit!"), content: gettext("Error during submission."), type: "error" });
        },
      });
    });

    // DUMP CREATION: MUTUAL EXCLUSIVITY BETWEEN LOCAL FOLDER & UPLOAD
    $(document).on("change", "#id_local_folder", function () {
      var value = $(this).val();
      if (value && value.trim() !== "") {
        if (typeof window.deleteUploadedFile === "function") {
          window.deleteUploadedFile();
        } else {
          $("#create-index .dff-delete:not(.dff-disabled), #create-index .dff-cancel:not(.dff-disabled)").click();
          $("#create-index input[type=file]").val("");
          $("#create-index input[name='upload-uploads']").val("");
          $("#create-index input[name='upload-metadata']").val("");
          $("#create-index .dff-files").empty();
        }
        $("#btn_create_index").prop("disabled", false);
      } else if (typeof window.updateSubmitButtonState === "function") {
        window.updateSubmitButtonState();
      } else {
        $("#btn_create_index").prop("disabled", true);
      }
    });

    function refresh_sidebar() {
      $.get(cfg.indicesUrl, function (html) {
        $("#index-list").replaceWith(html);
        var indexListEl = document.getElementById("index-list");
        if (indexListEl && typeof htmx !== "undefined") {
          htmx.process(indexListEl);
        }
        if (window.selectedIndexes && window.selectedIndexes.length > 0) {
          window.selectedIndexes.forEach(function (element) {
            var container = $("#index-list .dump_container").filter('[data-index="' + element + '"]');
            if (container.length === 1) {
              $(":checkbox", container).prop("checked", true);
            }
          });
        }
        update_sidebar();
      });
    }
    window.refresh_sidebar = refresh_sidebar;

    // ADD INDEX FORM SUBMIT
    $(document).on("submit", "#create-index", async function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = new FormData();
      var jsonData = form.serializeArray();
      var obj = {};
      jsonData.forEach(function (item) {
        if (["csrfmiddlewaretoken", "upload-uploads", "upload_url", "form_id", "upload-metadata", "folder", "host", "local_folder", "password"].indexOf(item.name) === -1) {
          obj[item.name] = item.value;
        } else if (item.name === "upload-uploads" && item.value) {
          try {
            var parsed = JSON.parse(item.value);
            if (parsed && parsed.length > 0) {
              obj.local_folder = "/media/tmp/" + parsed[0].id;
              obj.original_name = parsed[0].name;
            }
          } catch (err) {}
        } else if (item.name === "folder" || item.name === "host") {
          if (item.value != null && item.value.trim() !== "") {
            obj[item.name] = item.value.trim();
          }
        } else if (item.name === "local_folder") {
          if (item.value != null && item.value.trim() !== "") {
            obj.local_folder = item.value.trim();
            delete obj.original_name;
          }
        } else if (item.name === "password" && item.value != null) {
          obj[item.name] = item.value;
        }
      });

      if (obj.folder && window.ensureFolderCreated) {
        await window.ensureFolderCreated(obj.folder);
      }
      if (obj.host && window.ensureHostCreated) {
        await window.ensureHostCreated(obj.host);
      }

      formData.append("payload", JSON.stringify(obj));
      $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });

      $("#create_loading").show();
      $("#btn_create_index").prop("disabled", true);
      $.ajax({
        url: form.attr("action"),
        data: formData,
        processData: false,
        contentType: false,
        type: form.attr("method"),
        dataType: "json",
        success: function () {
          var m = document.getElementById("modal-update");
          if (m) { m.classList.add("hidden"); m.classList.remove("flex"); }
          window.selectedPlugin = null;
          refresh_sidebar();
        },
        error: function () {
          toast({ title: gettext("Index creation error!"), content: gettext("Error during submission."), type: "error" });
          var m = document.getElementById("modal-update");
          if (m) { m.classList.add("hidden"); m.classList.remove("flex"); }
        },
      });
    });

    // FILTER FORM
    $(document).on("click", ".nav-item.ms-2", function () {
      $(this).next().toggle();
    });

    // DOWNLOAD SYMBOLS FROM BANNER FORM SUBMIT
    $(document).on("submit", "#symbols-banner-index", function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = form.serializeArray();
      var obj = {};
      formData.forEach(function (item) {
        if (item.name !== "csrfmiddlewaretoken") {
          obj[item.name] = item.name === "path" ? item.value.split(",") : item.value;
        }
      });
      $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
      $.ajax({
        url: form.attr("action"),
        data: JSON.stringify(obj),
        contentType: "application/json",
        type: form.attr("method"),
        dataType: "json",
        beforeSend: function () {
          $(".button-loader").addClass("disabled").html('<i class="fas fa-spinner"></i> ' + escapeHtmlCell(gettext("Loading...")));
        },
        success: function (data) {
          var m = document.getElementById("modal-update");
          if (m) { m.classList.add("hidden"); m.classList.remove("flex"); }
          window.selectedPlugin = null;
          update_sidebar();
          toast({ title: gettext("Symbol download"), content: data.message, type: "success" });
        },
        error: function (data) {
          closeOrochiModal();
          var errMsg = (data.responseJSON && (data.responseJSON.errors || data.responseJSON.detail || data.responseJSON.message)) || gettext("Symbol download failed.");
          toast({ title: gettext("Symbol download"), content: errMsg, type: "error" });
        },
      });
    });

    // EDIT INDEX FORM SUBMIT
    $(document).on("submit", "#edit-index", async function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = form.serializeArray();
      var obj = {};
      formData.forEach(function (item) {
        if (item.name === "csrfmiddlewaretoken") {
          return;
        } else if (item.name === "authorized_users") {
          if (obj[item.name]) {
            obj[item.name].push(Number(item.value));
          } else {
            obj[item.name] = [Number(item.value)];
          }
        } else if (item.name === "folder" || item.name === "host") {
          obj[item.name] = item.value != null && item.value.trim() !== "" ? item.value.trim() : null;
        } else {
          obj[item.name] = item.value;
        }
      });

      if (obj.folder && window.ensureFolderCreated) {
        await window.ensureFolderCreated(obj.folder);
      }
      if (obj.host && window.ensureHostCreated) {
        await window.ensureHostCreated(obj.host);
      }

      $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });

      $.ajax({
        url: form.attr("action"),
        data: JSON.stringify(obj),
        contentType: "application/json",
        type: form.attr("method"),
        dataType: "json",
        success: function () {
          var m = document.getElementById("modal-update");
          if (m) { m.classList.add("hidden"); m.classList.remove("flex"); }
          refresh_sidebar();
          toast({ title: gettext("Index updated!"), content: gettext("Index updated successfully!"), type: "success" });
        },
        error: function () {
          closeOrochiModal();
          toast({ title: gettext("Index update!"), content: gettext("Error in index update!"), type: "error" });
        },
      });
    });

    // REMOVE INDEX FORM SUBMIT
    $(document).on("click", ".remove-index", function () {
      var index = $(this).data("index");
      Swal.fire({
        title: gettext("Delete this dump?"),
        text: gettext("It is moved to the recycle bin with its files and results, and can be restored until it is purged."),
        icon: "warning",
        showCancelButton: true,
        confirmButtonText: gettext("Move to recycle bin"),
        cancelButtonText: gettext("Cancel"),
      }).then(function (result) {
        if (result.isConfirmed) {
          $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
          $.ajax({
            url: cfg.deleteDumpUrl.replace(/111111111122222222223333333333444444/, index),
            method: "delete",
            dataType: "json",
            success: function (data) {
              window.selectedIndexes = window.selectedIndexes.filter(function (item) { return item !== index; });
              window.selectedPlugin = null;
              refresh_sidebar();
              toast({ title: gettext("Index delete!"), content: data.message, type: "success" });
            },
            error: function (data) {
              var errMsg = (data.responseJSON && (data.responseJSON.errors || data.responseJSON.detail || data.responseJSON.message)) || gettext("Failed to delete index.");
              toast({ title: gettext("Index delete!"), content: errMsg, type: "error" });
            },
          });
        }
      });
    });

    // DOWNLOAD DUMP
    $(document).on("click", ".download_obj", function (e) {
      e.preventDefault();
      var btn = $(this);
      var req = new XMLHttpRequest();
      req.open("GET", cfg.downloadUrl + "?path=" + encodeURIComponent(btn.data("path") || ""), true);
      req.responseType = "blob";
      req.onload = function () {
        var blob = req.response;
        var cd = req.getResponseHeader("content-disposition") || "";
        var match = cd.match(/filename="?([^";]+)"?/i);
        var fallbackName = (btn.data("path") || "download").split("/").pop() || "download";
        var fileName = match ? match[1] : fallbackName;
        var blobUrl = window.URL.createObjectURL(blob);
        var link = document.createElement("a");
        link.href = blobUrl;
        link.download = fileName;
        link.click();
        setTimeout(function () { window.URL.revokeObjectURL(blobUrl); }, 1000);
      };
      req.send();
    });

    // EXPORT FORM
    $(document).on("click", ".misp_export", function () {
      var btn = $(this);
      Swal.fire({
        title: gettext("Are you sure?"),
        icon: "warning",
        showCancelButton: true,
        confirmButtonText: gettext("Yes, export it!"),
        cancelButtonText: gettext("Cancel"),
      }).then(function (result) {
        if (result.isConfirmed) {
          $.ajax({
            url: cfg.exportUrl,
            type: "get",
            data: {
              path: btn.data("path"),
              dump: btn.data("dump"),
              plugin: btn.data("plugin"),
            },
            dataType: "json",
            success: function (data) {
              toast({ title: gettext("MISP Export!"), content: data.message || gettext("Export completed successfully."), type: "success" });
            },
            error: function (data) {
              var errMsg = (data.responseJSON && (data.responseJSON.detail || data.responseJSON.message || data.responseJSON.errors)) || gettext("MISP export failed.");
              toast({ title: gettext("MISP Export!"), content: errMsg, type: "error" });
            },
          });
        }
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initWorkbench);
  } else {
    initWorkbench();
  }
})();
