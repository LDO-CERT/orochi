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

  function escapeHtml(text) {
    return String(text == null ? "" : text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeInternalUrl(url, fallback) {
    // Same-origin, root-relative paths only (kept local, mirrors OrochiSafe.safeInternalUrl, so static
    // analysis sees the check at every navigation sink).
    var fb = fallback == null ? "" : String(fallback);
    if (typeof url !== "string") return fb;
    var trimmed = url.trim();
    if (!trimmed || trimmed.charAt(0) !== "/" || trimmed.charAt(1) === "/" || trimmed.charAt(1) === "\\") {
      return fb;
    }
    try {
      var parsed = new URL(trimmed, "https://orochi.invalid");
      if (parsed.origin !== "https://orochi.invalid") return fb;
      // Rebuilt from parts: a same-origin path, with every query and fragment value re-encoded.
      var query = [];
      parsed.searchParams.forEach(function (value, key) {
        query.push(encodeURIComponent(key) + "=" + encodeURIComponent(value));
      });
      var hash = parsed.hash ? "#" + encodeURIComponent(decodeURIComponent(parsed.hash.slice(1))) : "";
      return "/" + parsed.pathname.replace(/^\/+/, "") + (query.length ? "?" + query.join("&") : "") + hash;
    } catch (e) {
      return fb;
    }
  }

  function navigateInternal(url) {
    var safe = safeInternalUrl(url, "");
    if (safe) {
      window.location.assign(safe);
    }
  }

  function readPaletteConfig() {
    var el = document.getElementById("orochi-palette-config");
    if (!el) return {};
    try {
      var raw = JSON.parse(el.textContent || "{}") || {};
      var urlKeys = [
        "globalSearchUrl",
        "indexUrl",
        "playbooksUrl",
        "hostsUrl",
        "huntUrl",
        "bookmarksUrl",
        "tokensUrl",
        "ctfUrl",
        "operationsUrl",
        "auditUrl",
      ];
      urlKeys.forEach(function (k) {
        if (Object.prototype.hasOwnProperty.call(raw, k)) {
          raw[k] = safeInternalUrl(raw[k], "");
        }
      });
      return raw;
    } catch (err) {
      return {};
    }
  }

  function initOrochiSearchPalette() {
    if (typeof window.jQuery === "undefined") return;
    var $ = window.jQuery;
    var $searchModal = $("#globalSearchModal");
    if (!$searchModal.length) return;

    var config = readPaletteConfig();
    var globalSearchUrl = safeInternalUrl(config.globalSearchUrl, "/global_search") || "/global_search";
    var $searchInput = $("#global_search_modal_input");
    var $searchResults = $("#global_search_modal_results");
    var $searchSpinner = $("#search_loading_spinner");
    var $viewAllLink = $("#view_all_results_link");
    var currentSearchScope = "all";
    var searchDebounceTimer = null;

    function openGlobalSearchModal() {
      $searchModal.removeClass("hidden").addClass("flex").attr("aria-hidden", "false");
      setTimeout(function () {
        $searchInput.focus();
      }, 50);
    }

    function closeGlobalSearchModal() {
      $searchModal.addClass("hidden").removeClass("flex").attr("aria-hidden", "true");
    }

    $("#global_search_trigger, #mobile_search_trigger").on("click", function (e) {
      e.preventDefault();
      openGlobalSearchModal();
    });

    $("#close_search_modal").on("click", function () {
      closeGlobalSearchModal();
    });

    $searchModal.on("click", function (e) {
      if ($(e.target).is($searchModal)) {
        closeGlobalSearchModal();
      }
    });

    // A5: DataTables keyboard shortcuts (j/k row nav, d dossier, a annotation, p promote/add to case)
    $(document).on("keydown", function (e) {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if ($(e.target).is("input, textarea, select, [contenteditable]")) return;
      if (!$("#globalSearchModal").hasClass("hidden")) return;

      var $rows = $("table.dataTable tbody tr:visible");
      if (!$rows.length) return;

      var key = (e.key || "").toLowerCase();
      if (key === "j" || key === "k") {
        e.preventDefault();
        var idx = $rows.index($rows.filter(".orochi-kbd-row"));
        idx = key === "j" ? Math.min($rows.length - 1, idx + 1) : Math.max(0, idx <= 0 ? 0 : idx - 1);
        $rows.removeClass("orochi-kbd-row ring-2 ring-blue-500/60 bg-blue-50/40 dark:bg-blue-950/30");
        var $target = $rows.eq(idx).addClass("orochi-kbd-row ring-2 ring-blue-500/60 bg-blue-50/40 dark:bg-blue-950/30");
        if ($target[0] && $target[0].scrollIntoView) {
          $target[0].scrollIntoView({ block: "nearest" });
        }
      } else if (key === "d" || key === "a" || key === "p") {
        var $active = $rows.filter(".orochi-kbd-row").first();
        if (!$active.length) return;
        var selector =
          key === "d"
            ? '[data-row-action="dossier"], a[href*="/dossier"], button[title*="Dossier"]'
            : key === "a"
              ? '[data-row-action="annotate"], button[title*="Annotation"], button[title*="Comment"]'
              : '[data-row-action="promote"], button[title*="Add to Case"], button[title*="Promote"]';
        var $btn = $active.find(selector).first();
        if ($btn.length) {
          e.preventDefault();
          $btn[0].click();
        }
      }
    });

    // Keyboard shortcut: Ctrl+K or Cmd+K or "/"
    $(document).on("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && (e.key || "").toLowerCase() === "k") {
        e.preventDefault();
        if ($searchModal.hasClass("hidden")) {
          openGlobalSearchModal();
        } else {
          closeGlobalSearchModal();
        }
      } else if (e.key === "/" && !$(e.target).is("input, textarea, select, [contenteditable]")) {
        e.preventDefault();
        openGlobalSearchModal();
      } else if (e.key === "Escape" && !$searchModal.hasClass("hidden")) {
        closeGlobalSearchModal();
      }
    });

    // Scope button switching
    $(".modal-scope-btn").on("click", function () {
      $(".modal-scope-btn")
        .removeClass("bg-blue-600 text-white font-semibold")
        .addClass("text-zinc-600 dark:text-zinc-400 font-medium hover:bg-zinc-200 dark:hover:bg-zinc-700");
      $(this)
        .removeClass("text-zinc-600 dark:text-zinc-400 font-medium hover:bg-zinc-200 dark:hover:bg-zinc-700")
        .addClass("bg-blue-600 text-white font-semibold");
      currentSearchScope = $(this).data("scope");
      triggerSearch();
    });

    // A4: Command Palette actions (triggered when query starts with ">")
    var COMMAND_PALETTE_ACTIONS = [];
    if (config.indexUrl) {
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Go to Workbench"),
        icon: "fa-terminal",
        run: function () { navigateInternal(config.indexUrl); },
      });
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Go to Cases"),
        icon: "fa-briefcase",
        run: function () { navigateInternal(config.indexUrl + "?tab=cases"); },
      });
    }
    if (config.playbooksUrl) {
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Go to Playbooks"),
        icon: "fa-wand-magic-sparkles",
        run: function () { navigateInternal(config.playbooksUrl); },
      });
    }
    if (config.hostsUrl) {
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Go to Hosts"),
        icon: "fa-server",
        run: function () { navigateInternal(config.hostsUrl); },
      });
    }
    if (config.huntUrl) {
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Go to Retro-Hunt"),
        icon: "fa-crosshairs",
        run: function () { navigateInternal(config.huntUrl); },
      });
    }
    if (config.bookmarksUrl) {
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Go to Bookmarks"),
        icon: "fa-bookmark",
        run: function () { navigateInternal(config.bookmarksUrl); },
      });
    }
    if (config.tokensUrl) {
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Manage API Tokens"),
        icon: "fa-key",
        run: function () { navigateInternal(config.tokensUrl); },
      });
    }
    if (config.ctfUrl) {
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Go to CTF Challenges"),
        icon: "fa-flag-checkered",
        run: function () { navigateInternal(config.ctfUrl); },
      });
    }
    if (config.operationsUrl) {
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Go to Operations Dashboard"),
        icon: "fa-heart-pulse",
        run: function () { navigateInternal(config.operationsUrl); },
      });
    }
    if (config.auditUrl) {
      COMMAND_PALETTE_ACTIONS.push({
        label: gettext("Go to Audit Trail Explorer"),
        icon: "fa-clipboard-list",
        run: function () { navigateInternal(config.auditUrl); },
      });
    }
    COMMAND_PALETTE_ACTIONS.push({
      label: gettext("Toggle Dark Mode"),
      icon: "fa-moon",
      run: function () {
        var btn = document.getElementById("theme-toggle");
        if (btn) btn.click();
        closeGlobalSearchModal();
      },
    });
    COMMAND_PALETTE_ACTIONS.push({
      label: gettext("Toggle Sidebar"),
      icon: "fa-bars-staggered",
      run: function () {
        var btn = document.querySelector('[data-drawer-toggle="sidemenu"]');
        if (btn) btn.click();
        closeGlobalSearchModal();
      },
    });

    function searchResultsUrl(query) {
      return safeInternalUrl(
        globalSearchUrl + "?q=" + encodeURIComponent(query) + "&scope=" + encodeURIComponent(currentSearchScope),
        "/global_search"
      );
    }

    function triggerSearch() {
      var query = ($searchInput.val() || "").trim();
      $viewAllLink.attr("href", searchResultsUrl(query));

      if (!query) {
        $searchResults.html(
          '<div class="p-6 flex flex-col items-center gap-2 text-center text-zinc-400">' +
            '<i class="fas fa-keyboard text-2xl text-zinc-300 dark:text-zinc-600"></i>' +
            "<span>" +
            interpolate(
              gettext(
                "Type to search across cases, dumps, and Volatility plugin results, or type %(cmd)s for quick commands"
              ),
              {
                cmd: '<code class="px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-700 text-zinc-600 dark:text-zinc-200">&gt;</code>',
              },
              true
            ) +
            "</span>" +
          "</div>"
        );
        return;
      }

      if (query.startsWith(">")) {
        var needle = query.slice(1).trim().toLowerCase();
        var matched = COMMAND_PALETTE_ACTIONS.filter(function (a) {
          return !needle || a.label.toLowerCase().indexOf(needle) !== -1;
        });
        if (!matched.length) {
          $searchResults.html(
            '<div class="p-4 text-center text-xs text-zinc-400">' +
              escapeHtml(gettext("No matching commands.")) +
            "</div>"
          );
          return;
        }
        var html = matched
          .map(function (a, i) {
            return (
              '<button type="button" data-cmd-idx="' + i + '" class="cmd-palette-item w-full flex items-center gap-2.5 px-3 py-2 text-left text-xs font-medium text-zinc-700 dark:text-zinc-200 hover:bg-blue-50 dark:hover:bg-blue-950/40 rounded-lg transition-colors cursor-pointer">' +
                '<i class="fa-solid ' + escapeHtml(a.icon) + ' w-4 text-blue-500"></i>' +
                "<span>" + escapeHtml(a.label) + "</span>" +
              "</button>"
            );
          })
          .join("");
        $searchResults.html('<div class="space-y-1 p-1">' + html + "</div>");
        $searchResults.find(".cmd-palette-item").on("click", function () {
          var idx = parseInt($(this).data("cmd-idx"), 10);
          if (matched[idx]) matched[idx].run();
        });
        return;
      }

      $searchSpinner.removeClass("hidden");

      $.ajax({
        url: globalSearchUrl,
        method: "GET",
        data: {
          q: query,
          scope: currentSearchScope,
          ajax: 1,
        },
        success: function (data) {
          $searchSpinner.addClass("hidden");
          renderModalResults(data, query);
        },
        error: function () {
          $searchSpinner.addClass("hidden");
          $searchResults.html(
            '<div class="p-4 text-center text-rose-500">' +
              '<i class="fas fa-exclamation-triangle mr-1"></i> ' +
              escapeHtml(gettext("An error occurred while searching.")) +
            "</div>"
          );
        },
      });
    }

    function renderModalResults(data, query) {
      if (!data || data.total_count === 0) {
        $searchResults.html(
          '<div class="p-6 text-center text-zinc-400">' +
            '<i class="fas fa-circle-question text-2xl mb-2 text-zinc-300 dark:text-zinc-600 block"></i>' +
            "<span>" +
            escapeHtml(interpolate(gettext('No matches found for "%(query)s"'), { query: query }, true)) +
            "</span>" +
          "</div>"
        );
        return;
      }

      var html = '<div class="space-y-3 p-1">';

      if (data.cases && data.cases.length > 0) {
        html +=
          "<div>" +
            '<div class="px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-purple-600 dark:text-purple-400 flex items-center gap-1.5">' +
              '<i class="fas fa-briefcase"></i> ' + escapeHtml(gettext("Cases")) + " (" + escapeHtml(data.cases_count) + ")" +
            "</div>" +
            '<div class="space-y-1 mt-1">';
        data.cases.slice(0, 5).forEach(function (c) {
          html +=
            '<a href="' + escapeHtml(c.url) + '" class="flex items-center justify-between p-2 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-700/60 transition-colors group">' +
              '<div class="truncate">' +
                '<div class="font-semibold text-zinc-900 dark:text-white group-hover:text-purple-600 dark:group-hover:text-purple-400">' + c.name_highlighted + "</div>" +
                '<div class="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">' + (c.description_highlighted || escapeHtml(c.status)) + "</div>" +
              "</div>" +
              '<span class="text-[10px] px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-700 text-zinc-600 dark:text-zinc-300">' + escapeHtml(c.status) + "</span>" +
            "</a>";
        });
        html += "</div></div>";
      }

      if (data.dumps && data.dumps.length > 0) {
        html +=
          "<div>" +
            '<div class="px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-blue-600 dark:text-blue-400 flex items-center gap-1.5">' +
              '<i class="fas fa-database"></i> ' + escapeHtml(gettext("Dumps")) + " (" + escapeHtml(data.dumps_count) + ")" +
            "</div>" +
            '<div class="space-y-1 mt-1">';
        data.dumps.slice(0, 5).forEach(function (d) {
          html +=
            '<a href="/#dump_' + encodeURIComponent(d.index) + '" class="flex items-center justify-between p-2 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-700/60 transition-colors group">' +
              '<div class="flex items-center gap-2 truncate">' +
                '<div class="w-3 h-3 rounded shadow-2xs shrink-0" style="background-color: ' + escapeHtml(d.color) + ';"></div>' +
                '<div class="truncate">' +
                  '<div class="font-semibold text-zinc-900 dark:text-white group-hover:text-blue-600 dark:group-hover:text-blue-400">' + d.name_highlighted + "</div>" +
                  '<div class="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">' + (d.comment_highlighted || d.description_highlighted || escapeHtml(d.operating_system)) + "</div>" +
                "</div>" +
              "</div>" +
              '<span class="text-[10px] px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-700 text-zinc-600 dark:text-zinc-300 font-mono">' + escapeHtml(d.operating_system) + "</span>" +
            "</a>";
        });
        html += "</div></div>";
      }

      if (data.plugin_results && data.plugin_results.length > 0) {
        html +=
          "<div>" +
            '<div class="px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-emerald-600 dark:text-emerald-400 flex items-center gap-1.5">' +
              '<i class="fas fa-dice-d20"></i> ' + escapeHtml(gettext("Plugin Results")) + " (" + escapeHtml(data.plugin_results_count) + ")" +
            "</div>" +
            '<div class="space-y-1 mt-1">';
        data.plugin_results.slice(0, 7).forEach(function (r) {
          var summaryStr = (r.summary_fields || [])
            .map(function (f) {
              return '<span class="text-zinc-400">' + escapeHtml(f.key) + ":</span> " + f.highlighted;
            })
            .join(' <span class="text-zinc-300 dark:text-zinc-600">&bull;</span> ');
          html +=
            '<a href="' + escapeHtml(r.workbench_url) + '" class="flex items-center justify-between p-2 rounded-lg hover:bg-zinc-100 dark:hover:bg-zinc-700/60 transition-colors group">' +
              '<div class="truncate max-w-[85%]">' +
                '<div class="flex items-center gap-1.5 text-xs font-mono font-semibold text-zinc-900 dark:text-white group-hover:text-emerald-600 dark:group-hover:text-emerald-400">' +
                  '<span class="w-2 h-2 rounded-full" style="background-color: ' + escapeHtml(r.dump_color) + ';"></span>' +
                  "<span>" + escapeHtml(r.dump_name) + "</span>" +
                  '<span class="text-zinc-400">/</span>' +
                  '<span class="text-emerald-600 dark:text-emerald-400">' + escapeHtml(r.plugin_name) + "</span>" +
                "</div>" +
                '<div class="text-[11px] text-zinc-500 dark:text-zinc-400 truncate font-mono mt-0.5">' + summaryStr + "</div>" +
              "</div>" +
              '<span class="text-[10px] text-blue-600 dark:text-blue-400 font-semibold group-hover:underline shrink-0">' + escapeHtml(gettext("Open")) + " &rarr;</span>" +
            "</a>";
        });
        html += "</div></div>";
      }

      html += "</div>";
      $searchResults.html(html);
    }

    var activePaletteIdx = -1;

    function getPaletteItems() {
      return $searchResults.find("a[href], button.cmd-palette-item").filter(":visible");
    }

    function setActivePaletteItem(idx) {
      var $items = getPaletteItems();
      $items
        .removeClass("orochi-palette-active ring-2 ring-blue-500/60 bg-blue-50/70 dark:bg-blue-950/50")
        .attr("aria-selected", "false");
      if (!$items.length || idx < 0) {
        activePaletteIdx = -1;
        $searchInput.removeAttr("aria-activedescendant");
        return;
      }
      activePaletteIdx = ((idx % $items.length) + $items.length) % $items.length;
      var $el = $items.eq(activePaletteIdx);
      if (!$el.attr("id")) {
        $el.attr("id", "orochi-palette-opt-" + activePaletteIdx);
      }
      $el
        .attr("role", "option")
        .attr("aria-selected", "true")
        .addClass("orochi-palette-active ring-2 ring-blue-500/60 bg-blue-50/70 dark:bg-blue-950/50");
      $searchInput.attr("aria-activedescendant", $el.attr("id"));
      if ($el[0] && $el[0].scrollIntoView) {
        $el[0].scrollIntoView({ block: "nearest" });
      }
    }

    $searchInput.on("input", function () {
      activePaletteIdx = -1;
      $searchInput.removeAttr("aria-activedescendant");
      clearTimeout(searchDebounceTimer);
      searchDebounceTimer = setTimeout(triggerSearch, 250);
    });

    $searchInput.on("keydown", function (e) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setActivePaletteItem(activePaletteIdx + 1);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        setActivePaletteItem(activePaletteIdx <= 0 ? getPaletteItems().length - 1 : activePaletteIdx - 1);
        return;
      }
      if (e.key === "Home" && getPaletteItems().length) {
        e.preventDefault();
        setActivePaletteItem(0);
        return;
      }
      if (e.key === "End" && getPaletteItems().length) {
        e.preventDefault();
        setActivePaletteItem(getPaletteItems().length - 1);
        return;
      }
      if (e.key === "Enter") {
        e.preventDefault();
        var $items = getPaletteItems();
        if (activePaletteIdx >= 0 && activePaletteIdx < $items.length) {
          var $selected = $items.eq(activePaletteIdx);
          if ($selected.is("a[href]")) {
            navigateInternal($selected.attr("href"));
          } else {
            $selected[0].click();
          }
          return;
        }
        var query = ($searchInput.val() || "").trim();
        if (query.startsWith(">")) {
          var $firstCmd = $searchResults.find(".cmd-palette-item").first();
          if ($firstCmd.length) {
            $firstCmd[0].click();
          }
          return;
        }
        navigateInternal(searchResultsUrl(query));
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initOrochiSearchPalette);
  } else {
    initOrochiSearchPalette();
  }
})();
