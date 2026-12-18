/*
 * Orochi page-wide behaviour (toasts, task drawer, notifications, about/changelog, evidence modal).
 * Moved out of base.html so the page can run under `script-src 'self'`: server values come from
 * data-* attributes on <body> and the csrf-token <meta>, never from template code inside the script.
 */
var OROCHI_CONFIG = (function () {
  var ds = (document.body && document.body.dataset) || {};
  var meta = document.querySelector('meta[name="csrf-token"]');
  return {
    csrfToken: meta ? meta.getAttribute("content") : "",
    authenticated: ds.authenticated === "1",
    isSuperuser: ds.superuser === "1",
    userPk: ds.userPk || "",
    changelogUrl: ds.changelogUrl || "",
    daskStatusUrl: ds.daskStatusUrl || "",
    evidenceCreateUrl: ds.evidenceCreateUrl || "",
    logoUrl: ds.logoUrl || ""
  };
})();
window.OROCHI_CONFIG = OROCHI_CONFIG;
var escapeHtml = window.OrochiSafe.escapeHtml;

function applySwalTheme(popup) {
  if (!popup) return;
  const isDark = document.documentElement.classList.contains('dark');
  const bg = isDark ? '#27272a' : '#ffffff';
  const color = isDark ? '#f4f4f5' : '#18181b';
  const border = isDark ? '1px solid #3f3f46' : '1px solid #e4e4e7';
  popup.style.setProperty('background', bg, 'important');
  popup.style.setProperty('background-color', bg, 'important');
  popup.style.setProperty('color', color, 'important');
  popup.style.setProperty('border', border, 'important');
}

window.Swal = Swal.mixin({
  willOpen: applySwalTheme,
  didRender: applySwalTheme,
  didOpen: applySwalTheme,
  customClass: {
    popup: 'bg-white border border-zinc-200 dark:bg-zinc-800 dark:border-zinc-700 shadow-2xl rounded-2xl p-6 text-zinc-900 dark:text-zinc-100',
    title: 'text-zinc-900 dark:text-zinc-100 font-bold text-lg',
    htmlContainer: 'text-zinc-600 dark:text-zinc-300 text-sm mt-2',
    confirmButton: 'text-white bg-blue-600 hover:bg-blue-700 focus:ring-4 focus:ring-blue-500/20 font-medium rounded-lg text-sm px-5 py-2.5 mx-1.5 mb-2 focus:outline-none transition-all shadow-sm cursor-pointer',
    cancelButton: 'text-zinc-700 dark:text-zinc-200 bg-white hover:bg-zinc-50 dark:bg-zinc-700 dark:hover:bg-zinc-600 border border-zinc-300 dark:border-zinc-600 font-medium rounded-lg text-sm px-5 py-2.5 mx-1.5 mb-2 focus:outline-none transition-all cursor-pointer shadow-2xs',
    denyButton: 'text-white bg-rose-600 hover:bg-rose-700 focus:ring-4 focus:ring-rose-500/20 font-medium rounded-lg text-sm px-5 py-2.5 mx-1.5 mb-2 focus:outline-none transition-all shadow-sm cursor-pointer'
  },
  buttonsStyling: false
});

function sanitizeToastHtml(raw) {
  return window.OrochiSafe.sanitizeToastHtml(raw);
}

function toast(options) {
  const Toast = Swal.mixin({
    toast: true,
    position: 'bottom-end',
    showConfirmButton: false,
    timer: 5000,
    timerProgressBar: true,
    willOpen: applySwalTheme,
    didRender: applySwalTheme,
    didOpen: applySwalTheme,
    showClass: {
      popup: 'swal2-show'
    },
    customClass: {
      popup: 'bg-white border border-zinc-200 dark:bg-zinc-800 dark:border-zinc-700 shadow-lg rounded-xl p-3.5 text-zinc-900 dark:text-zinc-100',
      title: 'text-zinc-900 dark:text-zinc-100 font-semibold text-xs',
      htmlContainer: 'text-zinc-600 dark:text-zinc-300 text-xs'
    }
  });
  const allowedIcons = ['success', 'error', 'warning', 'info', 'question'];
  Toast.fire({
    icon: allowedIcons.includes(options.type) ? options.type : 'success',
    title: options.title,
    html: sanitizeToastHtml(options.content)
  });
}


$(document).ready(function () {
  var gettext = typeof window.gettext === "function" ? window.gettext : function (s) { return s; };
  var ngettext = typeof window.ngettext === "function" ? window.ngettext : function (s, p, n) { return n === 1 ? s : p; };
  var interpolate =
    typeof window.interpolate === "function"
      ? window.interpolate
      : function (fmt, obj, named) {
          if (!named) return fmt;
          return fmt.replace(/%\(([^)]+)\)s/g, function (_, k) {
            return obj[k];
          });
        };

  function translateTaskState(state) {
    var s = String(state || "").trim().toLowerCase();
    if (s === "queued" || s === "submitted") return gettext("Queued");
    if (s === "running" || s === "processing") return gettext("Running");
    if (s === "completed" || s === "finished" || s === "success") return gettext("Completed");
    if (s === "failed" || s === "error") return gettext("Failed");
    return state || "";
  }

  function translateFilterName(filter) {
    var s = String(filter || "").trim().toLowerCase();
    if (s === "all") return gettext("All");
    if (s === "running") return gettext("Running");
    if (s === "completed") return gettext("Completed");
    if (s === "failed") return gettext("Failed");
    return filter || "";
  }

  // HTMX CSRF Configuration
  document.body.addEventListener('htmx:configRequest', (event) => {
    event.detail.headers['X-CSRFToken'] = OROCHI_CONFIG.csrfToken;
  });

  // HTMX Re-init Flowbite after swap (removed to prevent duplicate drawer listeners)
  document.body.addEventListener('htmx:afterSwap', function(evt) {
    // Only initialize specific components if needed in the future, not global initFlowbite()
  });

  // CLOSE SIDEBARS ON MAIN CLICK (sidemenu auto-closes on mobile/overlay viewports only)
  $(document).on("click", "main", function (e) {
    var $sidemenu = $('#sidemenu');
    var $activityDrawer = $('#activityDrawer');

    if (window.innerWidth < 1024 && !$sidemenu.hasClass('-translate-x-full')) {
        $sidemenu.addClass('-translate-x-full').removeClass('transform-none');
    }
    if (!$activityDrawer.hasClass('translate-x-full')) {
        $activityDrawer.addClass('translate-x-full').removeClass('transform-none');
    }
  });

  // TOOLTIP

  // PICK AUTOREFRESH FROM LOCAL STORAGE
  var autorefresh = localStorage.getItem("autorefresh");
  if (autorefresh == true || autorefresh == "true") {
    $("#autorefresh").prop('checked', true);
  }

  // CHANGE CHECKBOX SETS VALUE
  $(document).on("change", "#autorefresh", function () {
    localStorage.setItem("autorefresh", $("#autorefresh").prop("checked"));
    if ($("#autorefresh").prop("checked") && $(".is-running").length > 0) {
        if (typeof updateMainStage === 'function') {
            updateMainStage();
        }
    }
  });

  // CHANGELOG
  window.showChangelog = function (e) {
    e.preventDefault();
    $.get(OROCHI_CONFIG.changelogUrl)
      .done(function (data) {
        $("#changelogContent").html(marked.parse(data.note));
        // Trigger the hidden button to open the Flowbite drawer
        $("#toggleChangelogDrawer").click();
      });
  };

  // TASK & WORKER STATUS
  function formatBytes(bytes) {
    if (!bytes || bytes === 0) return "0 B";
    const k = 1024;
    const sizes = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
  }

  function formatDuration(sec) {
    if (!sec || sec <= 0) return "0s";
    sec = Math.round(sec);
    if (sec < 60) return sec + "s";
    var m = Math.floor(sec / 60);
    var s = sec % 60;
    if (m < 60) return m + "m " + s + "s";
    var h = Math.floor(m / 60);
    m = m % 60;
    return h + "h " + m + "m";
  }

  function formatTaskName(name) {
    const map = {
      "sync_volatility_plugins": gettext("Volatility Plugins Sync"),
      "_sync_volatility_plugins": gettext("Volatility Plugins Sync"),
      "sync_volatility_symbols": gettext("Volatility Symbols Sync"),
      "_sync_volatility_symbols": gettext("Volatility Symbols Sync"),
      "build_cache_in_background": gettext("Volatility Cache Generation"),
      "_build_cache_in_background": gettext("Volatility Cache Generation"),
      "sync_yara_rules": gettext("YARA Rules Sync"),
      "_sync_yara_rules": gettext("YARA Rules Sync"),
      // Queued by run_plugin after a plugin saves its rows: builds the full-text vectors of the global search
      "_index_result_values_impl": gettext("Search Indexing (plugin results)"),
      "index_result_values": gettext("Search Indexing (plugin results)"),
      "download_symbols_task": gettext("Symbols Download & ISF Build"),
      "generate_dwarf_isf_task": gettext("ISF Build (dwarf2json)"),
      "generate_btf_isf_task": gettext("ISF Build (btf2json)"),
      "manage_upload_task": gettext("Dump Processing"),
    };
    return map[name] || name.replace(/^_+/, "").replace(/_/g, " ");
  }

  window.switchActivityTab = function (tabName) {
    if (tabName === "tasks") {
      $("#tab_btn_tasks")
        .addClass("text-blue-600 border-blue-600 dark:text-blue-400 dark:border-blue-400 font-semibold")
        .removeClass("text-zinc-500 border-transparent hover:text-zinc-700 hover:border-zinc-300 dark:text-zinc-400 dark:hover:text-zinc-200 font-medium");
      $("#tab_btn_history")
        .removeClass("text-blue-600 border-blue-600 dark:text-blue-400 dark:border-blue-400 font-semibold")
        .addClass("text-zinc-500 border-transparent hover:text-zinc-700 hover:border-zinc-300 dark:text-zinc-400 dark:hover:text-zinc-200 font-medium");
      $("#panel_activity_tasks").removeClass("hidden");
      $("#panel_activity_history").addClass("hidden");
    } else if (tabName === "history") {
      $("#tab_btn_history")
        .addClass("text-blue-600 border-blue-600 dark:text-blue-400 dark:border-blue-400 font-semibold")
        .removeClass("text-zinc-500 border-transparent hover:text-zinc-700 hover:border-zinc-300 dark:text-zinc-400 dark:hover:text-zinc-200 font-medium");
      $("#tab_btn_tasks")
        .removeClass("text-blue-600 border-blue-600 dark:text-blue-400 dark:border-blue-400 font-semibold")
        .addClass("text-zinc-500 border-transparent hover:text-zinc-700 hover:border-zinc-300 dark:text-zinc-400 dark:hover:text-zinc-200 font-medium");
      $("#panel_activity_history").removeClass("hidden");
      $("#panel_activity_tasks").addClass("hidden");
      $("#activity_unread_dot").addClass("hidden");
      $("#tab_history_badge").addClass("hidden");
    }
  };

  function updateTasksUI(data) {
    if (!data) return;

    var runningCount = data.running || 0;
    var queuedCount = data.queued || 0;
    var liveCount = (data.live_tasks && data.live_tasks.length) ? data.live_tasks.length : runningCount;

    // 1. Update Navbar Indicator
    $("#tasks_running").text(runningCount);

    if (runningCount > 0) {
      $("#activity_icon").html('<i class="fas fa-spinner fa-spin text-blue-500"></i>');
      $("#activity_drawer_toggle").addClass("border-blue-500/80 shadow-blue-500/20").removeClass("border-zinc-200 dark:border-zinc-700");
    } else {
      $("#activity_icon").html('<i class="fas fa-bars-progress"></i>');
      $("#activity_drawer_toggle").removeClass("border-blue-500/80 shadow-blue-500/20").addClass("border-zinc-200 dark:border-zinc-700");
    }

    if (queuedCount > 0) {
      $("#tasks_queued_badge").text(interpolate(gettext("+%(count)s queued"), { count: queuedCount }, true)).removeClass("hidden");
    } else {
      $("#tasks_queued_badge").addClass("hidden");
    }

    // 2. Update Drawer Header / Counters
    $("#tab_tasks_badge").text(liveCount);
    $("#drawer_workers_count").text(data.workers_count || 0);
    $("#drawer_running_count").text(runningCount);
    $("#drawer_queued_count").text(queuedCount);
    $("#live_tasks_count_badge").text(interpolate(ngettext("%(count)s active", "%(count)s active", liveCount), { count: liveCount }, true));

    // 3. Update Active Live Tasks on Dask
    var liveTasksList = $("#drawer_live_tasks_list");
    if (data.live_tasks && data.live_tasks.length > 0) {
      var lHtml = "";
      data.live_tasks.forEach(function (t) {
        var isQueued = String(t.state).toLowerCase() === "queued";
        var stateLabel = escapeHtml(translateTaskState(t.state));
        var stateBadge = isQueued
          ? '<span class="px-2 py-0.5 text-[10px] font-bold rounded-full bg-amber-500 text-white"><i class="fas fa-clock mr-1"></i>' + stateLabel + '</span>'
          : '<span class="px-2 py-0.5 text-[10px] font-bold rounded-full bg-blue-500 text-white animate-pulse"><i class="fas fa-spinner fa-spin mr-1"></i>' + stateLabel + '</span>';
        var dumpInfo = t.dump_name ? `<span title="${escapeHtml(gettext("Target Dump"))}"><i class="fas fa-box-archive mr-1 text-zinc-400"></i>${escapeHtml(t.dump_name)}</span>` : '';
        var workerInfo = t.worker ? `<span title="${escapeHtml(gettext("Worker node"))}"><i class="fas fa-server mr-1 text-zinc-400"></i>${escapeHtml(t.worker.split('//').pop())}</span>` : '';
        var durationInfo = `<span title="${escapeHtml(gettext("Runtime duration"))}"><i class="fas fa-stopwatch mr-1 text-zinc-400"></i>${formatDuration(t.duration)}</span>`;
        var descInfo = t.description ? `<div class="text-[11px] text-zinc-600 dark:text-zinc-300 mt-1.5">${escapeHtml(t.description)}</div>` : '';
        var safeName = $('<div>').text(t.name).html();

        lHtml += `
          <div class="p-3 bg-blue-50/40 dark:bg-zinc-700/50 rounded-xl border border-blue-200/80 dark:border-blue-800/60 shadow-xs transition-all hover:border-blue-400 dark:hover:border-blue-600">
            <div class="flex items-start justify-between gap-2">
              <div class="flex-1 min-w-0">
                <div class="flex items-center gap-2 flex-wrap">
                  <span class="font-bold text-xs text-zinc-900 dark:text-zinc-100 truncate">${safeName}</span>
                  ${stateBadge}
                </div>
                <div class="text-[11px] text-zinc-500 dark:text-zinc-400 mt-1 flex items-center gap-3 flex-wrap">
                  ${dumpInfo}
                  ${workerInfo}
                  ${durationInfo}
                </div>
                ${descInfo}
              </div>
              <div class="flex items-center space-x-1 flex-shrink-0">
                <button type="button" data-action="showTaskInfo" data-task-id="${escapeHtml(t.task_id)}" class="p-1.5 text-xs text-zinc-500 hover:text-blue-600 dark:text-zinc-400 dark:hover:text-blue-400 hover:bg-zinc-200 dark:hover:bg-zinc-600 rounded-lg transition-colors cursor-pointer" title="${escapeHtml(gettext("View details & stats"))}">
                  <i class="fas fa-circle-info"></i>
                </button>
                ${t.can_kill ? `
                <button type="button" data-action="killLiveTask" data-task-id="${escapeHtml(t.task_id)}" data-task-name="${escapeHtml(t.name)}" class="p-1.5 text-xs text-zinc-500 hover:text-rose-600 dark:text-zinc-400 dark:hover:text-rose-400 hover:bg-rose-100 dark:hover:bg-rose-950/50 rounded-lg transition-colors cursor-pointer" title="${escapeHtml(gettext("Cancel/Kill task"))}">
                  <i class="fas fa-circle-stop"></i>
                </button>` : ''}
                ${t.can_prioritize ? `
                <button type="button" data-action="prioritizeTask" data-task-id="${escapeHtml(t.task_id)}" data-task-name="${escapeHtml(t.name)}" class="p-1.5 text-xs text-zinc-500 hover:text-amber-600 dark:text-zinc-400 dark:hover:text-amber-400 hover:bg-amber-100 dark:hover:bg-amber-950/50 rounded-lg transition-colors cursor-pointer" title="${escapeHtml(gettext("Prioritize queued task"))}">
                  <i class="fas fa-arrow-up"></i>
                </button>` : ''}
              </div>
            </div>
          </div>
        `;
      });
      liveTasksList.html(lHtml);
    } else {
      liveTasksList.html(`<div class="text-xs text-zinc-500 italic p-3 text-center bg-zinc-50 dark:bg-zinc-700/30 rounded-xl border border-dashed border-zinc-200 dark:border-zinc-700">${escapeHtml(gettext("No active tasks currently executing on Dask."))}</div>`);
    }

    // 4. Update Connected Workers
    var workersList = $("#drawer_workers_list");
    if (data.workers && data.workers.length > 0) {
      var wHtml = "";
      data.workers.forEach(function (w) {
        var isBusy = w.executing > 0;
        var badgeColor = isBusy ? "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200" : "bg-emerald-100 text-emerald-800 dark:bg-emerald-900 dark:text-emerald-200";
        var statusText = isBusy ? interpolate(gettext("%(count)s running"), { count: w.executing }, true) : gettext("Idle");
        var workerMeta = interpolate(gettext("Threads: %(threads)s | Memory: %(memory)s"), { threads: escapeHtml(w.nthreads), memory: formatBytes(w.memory_limit) }, true);
        wHtml += `
          <div class="p-2.5 bg-zinc-50 dark:bg-zinc-700/40 rounded-lg border border-zinc-200 dark:border-zinc-600 flex items-center justify-between text-xs">
            <div>
              <div class="font-semibold text-zinc-800 dark:text-zinc-200 flex items-center">
                <span class="w-2 h-2 rounded-full ${isBusy ? 'bg-blue-500 animate-pulse' : 'bg-emerald-500'} mr-2"></span>
                ${escapeHtml(w.name)}
              </div>
              <div class="text-[11px] text-zinc-500 dark:text-zinc-400 mt-0.5">
                ${workerMeta}
              </div>
            </div>
            <span class="px-2 py-0.5 font-medium text-[11px] rounded-full ${badgeColor}">
              ${escapeHtml(statusText)}
            </span>
          </div>
        `;
      });
      workersList.html(wHtml);
    } else {
      workersList.html(`<div class="text-xs text-amber-600 dark:text-amber-400 p-2 bg-amber-50 dark:bg-amber-900/20 rounded border border-amber-200 dark:border-amber-800"><i class="fas fa-exclamation-triangle mr-1"></i> ${escapeHtml(gettext("No active Dask workers detected."))}</div>`);
    }

    // 5. Update Recent Tasks Log
    window.lastTasksData = data;
    renderTasksList(data);
  }

  window.lastTasksData = null;
  window.currentTaskFilter = 'all';

  window.filterTaskDrawer = function(status) {
    window.currentTaskFilter = status;
    $(".task-filter-chip").removeClass("bg-zinc-200 dark:bg-zinc-700 text-zinc-800 dark:text-zinc-200 font-bold")
      .addClass("text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-700/50");
    $("#task_chip_" + status.toLowerCase()).addClass("bg-zinc-200 dark:bg-zinc-700 text-zinc-800 dark:text-zinc-200 font-bold")
      .removeClass("text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-700/50");
    if (window.lastTasksData) {
      renderTasksList(window.lastTasksData);
    }
  };

  // Periodic jobs, webhooks and audit entries log "Success"/"Error"; Dask tasks log "Completed"/"Failed".
  function taskDisplayStatus(status) {
    if (status === "Success") return "Completed";
    if (status === "Error") return "Failed";
    return status || "";
  }

  function renderTasksList(data) {
    var tasksList = $("#drawer_tasks_list");
    if (data.recent_tasks && data.recent_tasks.length > 0) {
      var filtered = data.recent_tasks;
      if (window.currentTaskFilter !== 'all') {
        filtered = data.recent_tasks.filter(function(t) {
          return taskDisplayStatus(t.status).toLowerCase() === window.currentTaskFilter.toLowerCase();
        });
      }

      if (filtered.length === 0) {
        tasksList.html('<div class="text-xs text-zinc-500 italic p-3 text-center">' + interpolate(gettext('No tasks match the filter "%(filter)s".'), { filter: escapeHtml(translateFilterName(window.currentTaskFilter)) }, true) + "</div>");
        return;
      }

      var tHtml = "";
      filtered.forEach(function (t) {
        var statusBadge = "";
        var status = taskDisplayStatus(t.status);
        if (status === "Running") {
          statusBadge = '<span class="px-2 py-0.5 text-[11px] font-bold rounded-full bg-blue-500 text-white animate-pulse"><i class="fas fa-spinner fa-spin mr-1"></i>' + escapeHtml(gettext("Running")) + "</span>";
        } else if (status === "Submitted") {
          statusBadge = '<span class="px-2 py-0.5 text-[11px] font-bold rounded-full bg-amber-500 text-white"><i class="fas fa-clock mr-1"></i>' + escapeHtml(gettext("Queued")) + "</span>";
        } else if (status === "Completed") {
          statusBadge = '<span class="px-2 py-0.5 text-[11px] font-bold rounded-full bg-emerald-500 text-white"><i class="fas fa-check mr-1"></i>' + escapeHtml(gettext("Completed")) + "</span>";
        } else {
          statusBadge = '<span class="px-2 py-0.5 text-[11px] font-bold rounded-full bg-rose-500 text-white"><i class="fas fa-times mr-1"></i>' + escapeHtml(gettext("Failed")) + "</span>";
        }

        var extraInfo = "";
        if (t.error) {
          extraInfo = `<div class="mt-1.5 p-1.5 text-[11px] bg-rose-50 dark:bg-rose-900/20 text-rose-600 dark:text-rose-400 rounded border border-rose-200 dark:border-rose-800 break-all font-mono">${escapeHtml(t.error)}</div>`;
        } else if (t.result) {
          extraInfo = `<div class="mt-1.5 p-1.5 text-[11px] bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300 rounded border border-zinc-200 dark:border-zinc-700 truncate font-mono">${escapeHtml(t.result)}</div>`;
        }

        var safeTaskName = $('<div>').text(formatTaskName(t.name)).html();
        var rerunBtn = "";
        var killBtn = "";
        if (OROCHI_CONFIG.isSuperuser) {
          if (t.can_retry) {
            rerunBtn = `<button type="button" data-action="rerunTask" data-task-id="${escapeHtml(t.task_id)}" class="text-[11px] text-zinc-500 hover:text-blue-600 dark:hover:text-blue-400 hover:underline transition-colors flex items-center ml-2 cursor-pointer" title="${escapeHtml(gettext("Re-run/Retry this task"))}"><i class="fas fa-redo-alt mr-1"></i>${escapeHtml(gettext("Retry"))}</button>`;
          }
          if (t.status === "Running" || t.status === "Submitted") {
            killBtn = `<button type="button" data-action="killLiveTask" data-task-id="${escapeHtml(t.task_id)}" data-task-name="${escapeHtml(formatTaskName(t.name))}" class="text-[11px] text-zinc-500 hover:text-rose-600 dark:hover:text-rose-400 hover:underline transition-colors flex items-center ml-2 cursor-pointer" title="${escapeHtml(gettext("Kill this task"))}"><i class="fas fa-stop-circle mr-1"></i>${escapeHtml(gettext("Kill"))}</button>`;
          }
        }

        tHtml += `
          <div class="p-3 bg-zinc-50 dark:bg-zinc-700/40 rounded-lg border border-zinc-200 dark:border-zinc-600 transition-all hover:border-zinc-300 dark:hover:border-zinc-500">
            <div class="flex items-center justify-between">
              <div class="font-semibold text-xs text-zinc-800 dark:text-zinc-200 truncate pr-2">
                ${safeTaskName}
              </div>
              <div class="flex items-center">
                ${statusBadge}
                ${killBtn}
                ${rerunBtn}
              </div>
            </div>
            <div class="flex items-center justify-between text-[11px] text-zinc-400 dark:text-zinc-500 mt-1">
              <span class="font-mono">${escapeHtml(String(t.task_id).substring(0, 8))}...</span>
              <span>${escapeHtml(t.created_at)}</span>
            </div>
            ${extraInfo}
          </div>
        `;
      });
      tasksList.html(tHtml);
    } else {
      tasksList.html(`<div class="text-xs text-zinc-500 italic p-3 text-center">${escapeHtml(gettext("No tasks recorded yet."))}</div>`);
    }
  }

  var tasksDrawerRequest = null;
  window.refreshTasksDrawer = function (spinIcon) {
    // The 5 s poll must not pile up requests when the server answers slowly (e.g. Dask scheduler down)
    if (tasksDrawerRequest && !spinIcon) {
      return;
    }
    if (spinIcon) {
      $("#refreshTasksIcon").addClass("fa-spin");
    }
    tasksDrawerRequest = $.ajax({
      url: OROCHI_CONFIG.daskStatusUrl,
      success: function (data) {
        updateTasksUI(data);
      },
      complete: function () {
        tasksDrawerRequest = null;
        if (spinIcon) {
          setTimeout(function () {
            $("#refreshTasksIcon").removeClass("fa-spin");
          }, 500);
        }
      },
      timeout: 4000
    });
  };

  window.showTaskInfo = function (taskId) {
    Swal.fire({
      title: gettext("Loading Task Info..."),
      allowOutsideClick: false,
      didOpen: () => {
        Swal.showLoading();
      }
    });

    $.ajax({
      url: "/api/utils/tasks/info/" + taskId,
      type: "GET",
      success: function (data) {
        var stateBadge = `<span class="px-2 py-0.5 text-xs font-bold rounded-full bg-blue-500 text-white">${escapeHtml(translateTaskState(data.state))}</span>`;
        var dumpRow = data.dump_name ? `<div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Dump:"))}</span> <span class="text-zinc-800 dark:text-zinc-200 font-medium">${escapeHtml(data.dump_name)} (${escapeHtml(data.dump_os || '')})</span></div>` : '';
        var indexRow = data.dump_index ? `<div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Index:"))}</span> <span class="font-mono text-[11px] text-zinc-600 dark:text-zinc-400">${escapeHtml(data.dump_index)}</span></div>` : '';
        var workerRow = data.worker ? `<div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Worker Node:"))}</span> <span class="font-mono text-zinc-800 dark:text-zinc-200">${escapeHtml(data.worker)}</span></div>` : '';
        var pluginRow = data.plugin_name ? `<div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Plugin:"))}</span> <span class="text-zinc-800 dark:text-zinc-200 font-mono">${escapeHtml(data.plugin_name)}</span></div>` : '';
        var startRow = data.started_at ? `<div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Started:"))}</span> <span class="text-zinc-800 dark:text-zinc-200">${escapeHtml(data.started_at)}</span></div>` : '';
        var descRow = data.description ? `<div class="py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Description:"))}</span> <p class="text-zinc-700 dark:text-zinc-300 mt-0.5">${escapeHtml(data.description)}</p></div>` : '';
        var paramsRow = data.plugin_params ? `<div class="py-1"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Parameters:"))}</span> <pre class="mt-1 p-2 bg-zinc-100 dark:bg-zinc-900 rounded text-[11px] font-mono overflow-x-auto text-left">${escapeHtml(JSON.stringify(data.plugin_params, null, 2))}</pre></div>` : '';
        var errorRow = data.error ? `<div class="py-1"><span class="font-semibold text-rose-500">${escapeHtml(gettext("Error:"))}</span> <pre class="mt-1 p-2 bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 rounded text-[11px] font-mono overflow-x-auto text-left">${escapeHtml(data.error)}</pre></div>` : '';
        var resultRow = data.result ? `<div class="py-1"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Result:"))}</span> <pre class="mt-1 p-2 bg-zinc-100 dark:bg-zinc-900 rounded text-[11px] font-mono overflow-x-auto text-left">${escapeHtml(data.result)}</pre></div>` : '';

        var extraRows = "";
        if (data.extra) {
          if (data.extra.size) {
            extraRows += `<div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Size:"))}</span> <span class="text-zinc-800 dark:text-zinc-200">${formatBytes(data.extra.size)}</span></div>`;
          }
          if (data.extra.md5) {
            extraRows += `<div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">MD5:</span> <span class="font-mono text-[11px] text-zinc-600 dark:text-zinc-400">${escapeHtml(data.extra.md5)}</span></div>`;
          }
          if (data.extra.sha256) {
            extraRows += `<div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">SHA256:</span> <span class="font-mono text-[11px] text-zinc-600 dark:text-zinc-400 truncate max-w-[280px]" title="${escapeHtml(data.extra.sha256)}">${escapeHtml(data.extra.sha256)}</span></div>`;
          }
        }

        var rows = `
          <div class="text-left text-xs space-y-1.5 mt-2 p-3.5 bg-zinc-50 dark:bg-zinc-900/60 rounded-xl border border-zinc-200 dark:border-zinc-700">
            <div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Task ID:"))}</span> <span class="font-mono text-zinc-800 dark:text-zinc-200 text-[11px] break-all">${escapeHtml(data.task_id)}</span></div>
            <div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Task Type:"))}</span> <span class="text-zinc-800 dark:text-zinc-200 font-medium">${escapeHtml(data.task_type)}</span></div>
            <div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Status:"))}</span> <span>${stateBadge}</span></div>
            ${workerRow}
            <div class="flex justify-between py-1 border-b border-zinc-200 dark:border-zinc-700"><span class="font-semibold text-zinc-500">${escapeHtml(gettext("Duration:"))}</span> <span class="text-zinc-800 dark:text-zinc-200">${formatDuration(data.duration)}</span></div>
            ${startRow}
            ${dumpRow}
            ${indexRow}
            ${extraRows}
            ${pluginRow}
            ${descRow}
            ${paramsRow}
            ${errorRow}
            ${resultRow}
          </div>
        `;

        Swal.fire({
          title: escapeHtml(data.name),
          html: rows,
          width: "600px",
          showCloseButton: true,
          showCancelButton: data.can_kill,
          cancelButtonText: gettext("Close"),
          confirmButtonText: data.can_kill ? `<i class='fas fa-stop-circle mr-1'></i> ${escapeHtml(gettext("Kill Task"))}` : gettext("Close"),
          confirmButtonColor: data.can_kill ? "#ef4444" : "#3b82f6",
        }).then((res) => {
          if (res.isConfirmed && data.can_kill) {
            killLiveTask(data.task_id, data.name);
          }
        });
      },
      error: function (xhr) {
        var err = gettext("Failed to load task details");
        if (xhr.responseJSON && xhr.responseJSON.errors) {
          err = xhr.responseJSON.errors;
        }
        Swal.fire({
          icon: "error",
          title: gettext("Error"),
          text: err,
        });
      }
    });
  };

  window.killLiveTask = function (taskId, taskName) {
    Swal.fire({
      title: gettext("Cancel / Kill Task?"),
      html: `<p class="text-sm text-zinc-600 dark:text-zinc-300">${interpolate(gettext("Are you sure you want to stop/kill <strong>%(name)s</strong>?"), { name: escapeHtml(taskName) }, true)}</p><p class="text-xs text-rose-500 mt-2">${escapeHtml(gettext("This will cancel background execution on Dask."))}</p>`,
      icon: "warning",
      showCancelButton: true,
      confirmButtonText: gettext("Yes, kill it"),
      cancelButtonText: gettext("Cancel"),
      confirmButtonColor: "#ef4444",
    }).then((result) => {
      if (result.isConfirmed) {
        $.ajax({
          url: "/api/utils/tasks/kill/" + taskId,
          type: "POST",
          headers: { "X-CSRFToken": OROCHI_CONFIG.csrfToken },
          success: function (res) {
            toast({
              title: gettext("Task cancelled"),
              content: res.message || gettext("Task cancelled successfully"),
              type: "success"
            });
            refreshTasksDrawer(true);
          },
          error: function (xhr) {
            var err = gettext("Failed to cancel task");
            if (xhr.responseJSON && xhr.responseJSON.errors) {
              err = xhr.responseJSON.errors;
            }
            Swal.fire({
              icon: "error",
              title: gettext("Error"),
              text: err,
            });
          }
        });
      }
    });
  };

  window.rerunTask = function (taskId) {
    Swal.fire({
      title: gettext("Re-run task?"),
      text: gettext("This will enqueue a new execution of this task on Dask workers."),
      icon: "question",
      showCancelButton: true,
      confirmButtonText: gettext("Yes, run it"),
      cancelButtonText: gettext("Cancel"),
      confirmButtonColor: "#3b82f6"
    }).then((result) => {
      if (result.isConfirmed) {
        $.ajax({
          url: "/api/utils/tasks/rerun/" + taskId,
          type: "POST",
          headers: { "X-CSRFToken": OROCHI_CONFIG.csrfToken },
          success: function (res) {
            toast({
              title: gettext("Task enqueued!"),
              content: res.message || gettext("Task enqueued on Dask workers"),
              type: "success"
            });
            refreshTasksDrawer(true);
          },

          error: function (xhr) {
            var err = gettext("Failed to re-run task");
            if (xhr.responseJSON && xhr.responseJSON.errors) {
              err = xhr.responseJSON.errors;
            }
            Swal.fire({
              icon: "error",
              title: gettext("Error"),
              text: err
            });
          }
        });
      }
    });
  };

  window.prioritizeTask = function (taskId, taskName) {
    Swal.fire({
      title: gettext("Prioritize queued task?"),
      text: interpolate(gettext("Move %(name)s ahead in the Dask queue?"), { name: taskName }, true),
      icon: "question",
      showCancelButton: true,
      confirmButtonText: gettext("Prioritize"),
      cancelButtonText: gettext("Cancel"),
      confirmButtonColor: "#d97706"
    }).then((result) => {
      if (result.isConfirmed) {
        $.ajax({
          url: "/api/tasks/" + encodeURIComponent(taskId) + "/prioritize?priority=100",
          type: "POST",
          headers: { "X-CSRFToken": OROCHI_CONFIG.csrfToken },
          success: function (res) {
            toast({
              title: gettext("Task prioritized"),
              content: res.message || gettext("Queued task moved ahead in the queue"),
              type: "success"
            });
            refreshTasksDrawer(true);
          },
          error: function (xhr) {
            var err = gettext("Failed to prioritize task");
            if (xhr.responseJSON && xhr.responseJSON.errors) {
              err = xhr.responseJSON.errors;
            }
            Swal.fire({ icon: "error", title: gettext("Error"), text: err });
          }
        });
      }
    });
  };

  window.bulkKillTasks = function (options) {
    Swal.fire({
      title: gettext("Cancel All Tasks?"),
      html: `<p class="text-sm text-zinc-600 dark:text-zinc-300">${gettext("Are you sure you want to stop and cancel <strong>all active and queued tasks</strong>?")}</p><p class="text-xs text-rose-500 mt-2">${escapeHtml(gettext("This will cancel executions in Dask and mark database items as cancelled."))}</p>`,
      icon: "warning",
      showCancelButton: true,
      confirmButtonText: gettext("Yes, cancel all"),
      cancelButtonText: gettext("Cancel"),
      confirmButtonColor: "#ef4444",
    }).then((result) => {
      if (result.isConfirmed) {
        $.ajax({
          url: "/api/tasks/bulk/kill",
          type: "POST",
          headers: { "X-CSRFToken": OROCHI_CONFIG.csrfToken },
          contentType: "application/json",
          data: JSON.stringify(options || { all_running: true, all_queued: true }),
          success: function (res) {
            toast({
              title: gettext("Tasks cancelled"),
              content: res.message || gettext("All active tasks cancelled"),
              type: "success"
            });
            refreshTasksDrawer(true);
          },
          error: function (xhr) {
            var err = gettext("Failed to cancel tasks");
            if (xhr.responseJSON && xhr.responseJSON.errors) {
              err = xhr.responseJSON.errors;
            }
            Swal.fire({ icon: "error", title: gettext("Error"), text: err });
          }
        });
      }
    });
  };

  window.pruneTasks = function () {
    Swal.fire({
      title: gettext("Prune Historical Task Logs?"),
      html: `<p class="text-sm text-zinc-600 dark:text-zinc-300 mb-2">${escapeHtml(gettext("Clean up finished (Completed & Failed) task log entries."))}</p>`,
      icon: "question",
      input: "select",
      inputOptions: {
        "7": gettext("Older than 7 days"),
        "14": gettext("Older than 14 days"),
        "30": gettext("Older than 30 days"),
        "all": gettext("All finished tasks (purge all)")
      },
      inputValue: "7",
      showCancelButton: true,
      confirmButtonText: gettext("Prune Logs"),
      cancelButtonText: gettext("Cancel"),
      confirmButtonColor: "#ef4444",
    }).then((result) => {
      if (result.isConfirmed) {
        var isAll = result.value === "all";
        var days = isAll ? 0 : parseInt(result.value);
        $.ajax({
          url: "/api/tasks/prune?days=" + days + "&all=" + isAll,
          type: "DELETE",
          headers: { "X-CSRFToken": OROCHI_CONFIG.csrfToken },
          success: function (res) {
            toast({
              title: gettext("Logs pruned"),
              content: res.message || gettext("Task logs pruned successfully"),
              type: "success"
            });
            refreshTasksDrawer(true);
          },
          error: function (xhr) {
            var err = gettext("Failed to prune logs");
            if (xhr.responseJSON && xhr.responseJSON.errors) {
              err = xhr.responseJSON.errors;
            }
            Swal.fire({ icon: "error", title: gettext("Error"), text: err });
          }
        });
      }
    });
  };

  window.restartWorkers = function () {
    Swal.fire({
      title: gettext("Restart Dask Workers?"),
      html: `<p class="text-sm text-zinc-600 dark:text-zinc-300">${escapeHtml(gettext("Restarting worker processes recycles worker memory and terminates any hung tasks."))}</p>`,
      icon: "warning",
      showCancelButton: true,
      confirmButtonText: gettext("Yes, restart workers"),
      cancelButtonText: gettext("Cancel"),
      confirmButtonColor: "#f59e0b",
    }).then((result) => {
      if (result.isConfirmed) {
        $.ajax({
          url: "/api/tasks/workers/restart",
          type: "POST",
          headers: { "X-CSRFToken": OROCHI_CONFIG.csrfToken },
          success: function (res) {
            toast({
              title: gettext("Workers restarted"),
              content: res.message || gettext("Dask workers restarted successfully"),
              type: "success"
            });
            refreshTasksDrawer(true);
          },
          error: function (xhr) {
            var err = gettext("Failed to restart workers");
            if (xhr.responseJSON && xhr.responseJSON.errors) {
              err = xhr.responseJSON.errors;
            }
            Swal.fire({ icon: "error", title: gettext("Error"), text: err });
          }
        });
      }
    });
  };

  if (OROCHI_CONFIG.authenticated) {
  // NOTIFICATIONS WEBSOCKET (every page)
  // Notification kinds sent by orochi.website.notifier: icon, colour and title of toasts and History Log entries
  const NOTIFY_KINDS = {
    dump: { icon: "fa-database", color: "text-blue-500", title: gettext("Dump") },
    plugin: { icon: "fa-puzzle-piece", color: "text-emerald-500", title: gettext("Plugin") },
    task: { icon: "fa-gears", color: "text-indigo-500", title: gettext("Task") },
    symbols: { icon: "fa-shapes", color: "text-amber-500", title: gettext("Symbols") },
    playbook: { icon: "fa-wand-magic-sparkles", color: "text-purple-500", title: gettext("Playbook") },
    finding: { icon: "fa-triangle-exclamation", color: "text-rose-500", title: gettext("Finding") },
    info: { icon: "fa-circle-info", color: "text-zinc-400", title: gettext("Notification") },
  };
  window.NOTIFY_KINDS = NOTIFY_KINDS;
  // Kinds whose toasts mean a dump, plugin or task changed state: the task drawer is refreshed on them
  const TASK_EVENT_KINDS = ["dump", "plugin", "task", "playbook", "symbols"];

  var notifySocketOpen = false;
  var notifyReconnectDelay = 1000;
  var taskEventTimer = null;

  function onTaskEvent() {
    // A burst of plugin updates (e.g. a playbook) becomes one status request
    clearTimeout(taskEventTimer);
    taskEventTimer = setTimeout(function () {
      refreshTasksDrawer(false);
    }, 1000);
  }

  function connectNotifySocket() {
    var wsScheme = window.location.protocol == "https:" ? "wss" : "ws";
    var socket = new WebSocket(`${wsScheme}://${window.location.host}/ws/notify/${encodeURIComponent(OROCHI_CONFIG.userPk)}/`);
    socket.onopen = function () {
      notifySocketOpen = true;
      notifyReconnectDelay = 1000;
    };
    socket.onmessage = function (e) {
      const data = JSON.parse(e.data);
      if (!data.message) {
        return;
      }
      const text = data.message.split("||")[1];
      const date = data.message.split("||")[0];
      const kind = NOTIFY_KINDS[data.kind] || NOTIFY_KINDS.info;
      $("#activity_unread_dot").removeClass("hidden");
      $("#tab_history_badge").removeClass("hidden");
      const chatLogHtml = `
        <li class="p-3 bg-zinc-50 dark:bg-zinc-700/40 rounded-xl border border-zinc-200 dark:border-zinc-700/80">
          <dl>
            <dt class="text-[11px] font-medium text-zinc-400 dark:text-zinc-400 mb-1 flex items-center gap-1.5">
              <i class="fas ${kind.icon} ${kind.color}" aria-hidden="true"></i>
              <span class="font-semibold text-zinc-500 dark:text-zinc-300">${kind.title}</span>
              <span>&middot;</span> ${escapeHtml(date)}
            </dt>
            <dd class="text-sm text-zinc-700 dark:text-zinc-200 leading-relaxed">${sanitizeToastHtml(text)}</dd>
          </dl>
        </li>`;
      $("#chat-log").prepend(chatLogHtml);
      toast({
        title: kind.title,
        content: text,
        date: date,
        type: "info"
      });
      if (TASK_EVENT_KINDS.indexOf(data.kind) > -1) {
        onTaskEvent();
      }
    };
    socket.onclose = function (e) {
      // 4401/4403: not allowed on this channel, retrying would only be refused again
      notifySocketOpen = false;
      if (e.code === 4401 || e.code === 4403) {
        return;
      }
      setTimeout(connectNotifySocket, notifyReconnectDelay);
      notifyReconnectDelay = Math.min(notifyReconnectDelay * 2, 30000);
    };
  }
  connectNotifySocket();

  // TASK STATUS POLLING
  // State changes arrive over the WebSocket; the poll only catches what sends no notification
  // (workers joining or leaving, queued tasks). It stops while the tab is hidden and runs at
  // the old 5 s rate only when the WebSocket is down.
  const POLL_WITH_SOCKET_MS = 30000;
  const POLL_WITHOUT_SOCKET_MS = 5000;
  var pollTimer = null;

  function schedulePoll() {
    clearTimeout(pollTimer);
    pollTimer = setTimeout(function () {
      if (!document.hidden) {
        refreshTasksDrawer(false);
      }
      schedulePoll();
    }, notifySocketOpen ? POLL_WITH_SOCKET_MS : POLL_WITHOUT_SOCKET_MS);
  }

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) {
      refreshTasksDrawer(false);
      schedulePoll();
    }
  });

  // Refresh immediately when opening drawer
  $("#activity_drawer_toggle").on("click", function () {
    refreshTasksDrawer(true);
  });

  // Initial fetch
  refreshTasksDrawer(false);
  schedulePoll();
  }

  // ABOUT
  window.showAbout = function (e) {
    Swal.fire({
      html: `
        <img src="${escapeHtml(OROCHI_CONFIG.logoUrl)}" width="100%" class="rounded mx-auto block mb-4" />
        <p class="text-center text-zinc-800 dark:text-zinc-200">
        ${escapeHtml(gettext("More info:"))} <a href="https://github.com/LDO-CERT/orochi" target="_blank" class="text-zinc-600 dark:text-zinc-300 hover:underline">Orochi</a>
        <br>
        <a href="https://github.com/garanews" target="_blank" class="text-zinc-600 dark:text-zinc-300 hover:underline">@garanews</a> - <a href="https://github.com/dadokkio" target="_blank" class="text-zinc-600 dark:text-zinc-300 hover:underline">@dadokkio</a>
        </p>`,
      width: '800px',
      showConfirmButton: false,
      showCloseButton: true
    });
  };

  // Universal Evidence / Case Creation Opener for all Views (tables, trees, graphs)
  window.openEvidenceModal = function (dumpIndex, pluginName, rowData, extractedFile) {
    const modal = document.getElementById('modal-update');
    const content = document.getElementById('orochi-modal-content');
    if (!modal || !content) return;

    const caseId = $("#case_detail_view").data("case-id") || "";
    let rowParam = rowData;
    if (typeof rowData === 'object' && rowData !== null) {
      try {
        rowParam = JSON.stringify(rowData);
      } catch (e) {
        rowParam = String(rowData);
      }
    }

    const url = OROCHI_CONFIG.evidenceCreateUrl;
    const params = {
      dump: dumpIndex || '',
      plugin: pluginName || '',
      result_row: rowParam || '',
      extracted_file: extractedFile || '',
      case: caseId
    };

    content.innerHTML = '';
    if (typeof htmx !== 'undefined') {
      htmx.ajax('GET', url, {
        values: params,
        target: '#orochi-modal-content',
        swap: 'innerHTML'
      }).then(function () {
        window.openOrochiModal('max-w-2xl');
      });
    } else {
      $.get(url, params).done(function (data) {
        content.innerHTML = typeof data === 'object' && data.html_form ? data.html_form : data;
        window.openOrochiModal('max-w-2xl');
      });
    }
  };

  // Buttons rendered by base.html and by the task drawer call these through data-action (no inline handlers)
  window.OrochiActions.register({
    refreshTasksDrawer: function () { window.refreshTasksDrawer(true); },
    switchActivityTab: function (el) { window.switchActivityTab(el.dataset.actionArg); },
    filterTaskDrawer: function (el) { window.filterTaskDrawer(el.dataset.actionArg); },
    bulkKillTasks: function () { window.bulkKillTasks({ all_running: true, all_queued: true }); },
    restartWorkers: function () { window.restartWorkers(); },
    pruneTasks: function () { window.pruneTasks(); },
    showTaskInfo: function (el) { window.showTaskInfo(el.dataset.taskId); },
    killLiveTask: function (el) { window.killLiveTask(el.dataset.taskId, el.dataset.taskName || ""); },
    prioritizeTask: function (el) { window.prioritizeTask(el.dataset.taskId, el.dataset.taskName || ""); },
    rerunTask: function (el) { window.rerunTask(el.dataset.taskId); },
    showAbout: function (el, event) { window.showAbout(event); },
    showChangelog: function (el, event) { window.showChangelog(event); },
    toggleMobileNav: function (el) {
      var menu = document.getElementById("mobile-nav-menu");
      if (!menu) return;
      var hidden = menu.classList.toggle("hidden");
      el.setAttribute("aria-expanded", String(!hidden));
    }
  });
});
