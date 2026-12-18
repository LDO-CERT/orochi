/*
 * Orochi YARA Rules Management & Live Tester / Retro-Hunt Sandbox (/users/<username>/rules/).
 * Server URLs come from #orochi-rules-config data-* attributes so user_rules.html stays free of inline JS.
 */
(function () {
  "use strict";

  var gettext = typeof window.gettext === "function" ? window.gettext : function (s) { return s; };
  var interpolate = typeof window.interpolate === "function"
    ? window.interpolate
    : function (fmt, obj, named) {
        if (named) return fmt.replace(/%\(\w+\)s/g, function (m) { return String(obj[m.slice(2, -2)]); });
        var i = 0;
        return fmt.replace(/%s/g, function () { return String(obj[i++]); });
      };

  var ACTION_LABELS = { Publish: gettext("Publish"), Unpublish: gettext("Unpublish") };

  function initRulesPage() {
    var configEl = document.getElementById("orochi-rules-config");
    if (!configEl || typeof window.jQuery === "undefined") return;
    var $ = window.jQuery;
    var cfg = configEl.dataset || {};
    var escapeHtml =
      window.OrochiSafe && window.OrochiSafe.escapeHtml
        ? window.OrochiSafe.escapeHtml
        : function (v) { return String(v == null ? "" : v); };
    function errorMessage(xhr, fallback) {
      return window.OrochiSafe && window.OrochiSafe.errorMessage ? window.OrochiSafe.errorMessage(xhr, fallback) : fallback;
    }

    function dtAjaxData(d) {
      delete d.columns;
      if (d.order && d.order.length > 0) {
        var order = d.order[0];
        delete d.order;
        d.order_column = order.column;
        d.order_dir = order.dir;
      } else {
        delete d.order;
      }
      if (d.search && d.search.value) {
        var search = d.search.value;
        delete d.search;
        d.search = search;
      } else {
        delete d.search;
      }
      return d;
    }

    var table = $("#all_rules").DataTable({
      processing: true,
      serverSide: true,
      scrollY: 600,
      scrollX: true,
      orderCellsTop: true,
      lengthMenu: [[50, 100, 250, 500, 1000], [50, 100, 250, 500, 1000]],
      ajax: { url: cfg.listRulesUrl, data: dtAjaxData },
      columnDefs: [{ targets: 0, checkboxes: { selectRow: true } }],
      columns: [
        { data: "id" },
        {
          data: "ruleset_name",
          render: function (data, type, row) {
            return (
              escapeHtml(row.ruleset_name) +
              ' <span title="' + escapeHtml(row.ruleset_description) + '"><i class="fas fa-circle-info"></i></span>'
            );
          },
        },
        { data: "path_name" },
        {
          data: "headline",
          render: function (data) {
            return '<div class="max-w-md line-clamp-2 font-mono text-[11px] break-all">' + escapeHtml(data || "") + "</div>";
          },
        },
        {
          sortable: false,
          render: function (data, type, row) {
            var id = encodeURIComponent(row.id);
            var down =
              "<a href='/api/rules/" + id + "/download' type='button' class='inline-flex items-center justify-center p-1.5 text-xs text-blue-600 dark:text-blue-400 bg-blue-50 dark:bg-blue-950/40 hover:bg-blue-100 rounded-lg border border-blue-200 dark:border-blue-800/60 transition-colors shadow-2xs mr-1' target='_blank' title='" + escapeHtml(gettext("Download")) + "'><i class='fa fa-download'></i></a>";
            down +=
              "<button class='inline-flex items-center justify-center p-1.5 text-xs text-amber-600 dark:text-amber-400 bg-amber-50 dark:bg-amber-950/40 hover:bg-amber-100 rounded-lg border border-amber-200 dark:border-amber-800/60 transition-colors shadow-2xs btn-show cursor-pointer' data-id='" +
              escapeHtml(row.id) +
              "' title='" + escapeHtml(gettext("Edit")) + "'><i class='fa fa-edit'></i></button>";
            return down;
          },
        },
      ],
      select: { style: "multi" },
      order: [[1, "asc"]],
    });

    var ruletable = $("#my_rules").DataTable({
      processing: true,
      serverSide: true,
      ajax: { url: cfg.listCustomrulesUrl, data: dtAjaxData },
      columnDefs: [{ targets: 0, checkboxes: { selectRow: true } }],
      columns: [
        { data: "id" },
        { data: "name" },
        { data: "path" },
        { data: "user" },
        { data: "public" },
        {
          data: "default",
          sortable: false,
          render: function (data, type, row) {
            if (data === true) {
              return "<button class='inline-flex items-center justify-center p-1.5 text-xs text-amber-500 bg-amber-50 dark:bg-amber-950/40 rounded-lg border border-amber-200 dark:border-amber-800/60 transition-colors shadow-2xs' title='" + escapeHtml(gettext("Default Rule")) + "'><i class='fa fa-star'></i></button>";
            }
            return (
              "<button type='button' class='star-rule inline-flex items-center justify-center p-1.5 text-xs text-zinc-400 hover:text-amber-500 bg-white dark:bg-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-700 transition-colors shadow-2xs cursor-pointer' data-pk='" +
              escapeHtml(row.id) +
              "' title='" + escapeHtml(gettext("Set Default")) + "'><i class='far fa-star'></i></button>"
            );
          },
        },
        {
          sortable: false,
          render: function (data, type, row) {
            var id = encodeURIComponent(row.id);
            return (
              "<a href='/api/customrules/" +
              id +
              "/download' type='button' class='inline-flex items-center justify-center p-1.5 text-xs text-blue-600 dark:text-blue-400 bg-blue-50 dark:bg-blue-950/40 hover:bg-blue-100 rounded-lg border border-blue-200 dark:border-blue-800/60 transition-colors shadow-2xs' target='_blank' title='" + escapeHtml(gettext("Download")) + "'><i class='fa fa-download'></i></a>"
            );
          },
        },
      ],
      select: { style: "multi" },
      order: [[1, "asc"]],
    });

    // DELETE RULES
    $(document).on("click", "#delete-rules", function () {
      var rowsSelected = table.column(0).checkboxes.selected();
      if (rowsSelected.length > 0) {
        Swal.fire({
          title: gettext("Delete selected rules in your ruleset?"),
          icon: "warning",
          showCancelButton: true,
          confirmButtonText: gettext("Yes"),
        }).then(function (result) {
          if (result.isConfirmed) {
            table.column(0).checkboxes.deselectAll();
            var items = [];
            rowsSelected.each(function (val) { items.push(val); });
            $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
            $.ajax({
              url: cfg.deleteRulesUrl,
              method: "delete",
              data: JSON.stringify({ rule_ids: items }),
              dataType: "json",
              success: function (data) {
                table.ajax.reload();
                toast({ title: gettext("Rules Deleted!"), content: data.message, type: "success" });
              },
              error: function (data) {
                toast({ title: gettext("Delete Rules error!"), content: data.responseJSON.errors, type: "error" });
              },
            });
          }
        });
      }
    });

    // BUILD RULES
    $(document).on("click", "#build-rules", function () {
      var rowsSelected = table.column(0).checkboxes.selected();
      if (rowsSelected.length === 0) {
        toast({ title: gettext("No rules selected"), content: gettext("Select at least one rule to build."), type: "warning" });
        return;
      }
      Swal.fire({
        title: gettext("Select name for compiled custom rule:"),
        input: "text",
        showCancelButton: true,
        confirmButtonText: gettext("Build"),
        inputValidator: function (value) {
          if (!value || !value.trim()) {
            return gettext("Please enter a name for the compiled rule.");
          }
        },
      }).then(function (result) {
        if (result.isConfirmed && result.value) {
          var items = [];
          rowsSelected.each(function (val) { items.push(val); });
          var obj = { rule_ids: items, rulename: result.value.trim() };
          $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
          $.ajax({
            url: cfg.ruleBuildUrl,
            method: "post",
            contentType: "application/json",
            data: JSON.stringify(obj),
            dataType: "json",
            beforeSend: function () {
              if (items.length > 50) {
                Swal.fire({
                  title: gettext("Please wait..."),
                  html: escapeHtml(gettext("Building rule.")),
                  allowOutsideClick: false,
                  didOpen: function () { Swal.showLoading(); },
                });
              }
            },
            success: function (data) {
              table.column(0).checkboxes.deselectAll();
              ruletable.ajax.reload();
              if (items.length > 50) Swal.close();
              toast({ title: gettext("Build Rule status!"), content: data.message, type: "success" });
            },
            error: function (data) {
              if (items.length > 50) Swal.close();
              var errMsg = errorMessage(data, gettext("Failed to build custom rule."));
              toast({ title: gettext("Build Rule Error!"), content: errMsg, type: "error" });
              closeOrochiModal();
            },
          });
        }
      });
    });

    // UPLOAD RULE FORM
    $(document).on("click", "#upload-rules", function () {
      $.ajax({
        url: cfg.uploadUrl,
        method: "get",
        dataType: "json",
        beforeSend: function () {
          $("#orochi-modal-content").html("");
          openOrochiModal("max-w-2xl");
        },
        success: function (data) {
          $("#orochi-modal-content").html(data.html_form);
          var uploadForm = document.getElementById("upload-form");
          if (typeof initUploadFields === "function" && uploadForm && uploadForm.querySelector(".dff-uploader")) {
            initUploadFields(uploadForm);
          }
        },
      });
    });

    // UPLOAD RULE FORM SUBMIT
    $(document).on("submit", "#upload-form", function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = new FormData();
      var fileInput = form.find('input[type="file"]');
      var files = fileInput.length ? fileInput[0].files : [];
      if (!files || files.length === 0) {
        toast({ title: gettext("No file selected"), content: gettext("Choose at least one YARA rule file (or a zip of rules) to upload."), type: "error" });
        return;
      }
      for (var i = 0; i < files.length; i++) {
        formData.append("files", files[i]);
      }
      $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
      $.ajax({
        url: form.attr("action"),
        data: formData,
        type: "POST",
        contentType: false,
        processData: false,
        dataType: "json",
        success: function (data) {
          closeOrochiModal();
          table.ajax.reload();
          toast({ title: gettext("Rules added!"), content: interpolate(gettext("%(count)s rule(s) added!"), { count: data.length }, true), type: "success" });
        },
        error: function (data) {
          var _uploadFallback = gettext("Failed to upload rules.");
          var errMsg = gettext(errorMessage(data, "Failed to upload rules.")) || _uploadFallback;
          toast({ title: gettext("Error!"), content: errMsg, type: "error" });
        },
      });
    });

    // EDIT RULE FORM SUBMIT
    $(document).on("submit", "#edit-rule", function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = form.serializeArray();
      var obj = {};
      formData.forEach(function (item) {
        if (item.name !== "csrfmiddlewaretoken") {
          obj[item.name] = item.value;
        }
      });
      $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
      $.ajax({
        url: form.attr("action"),
        data: JSON.stringify(obj),
        type: "PATCH",
        dataType: "json",
        success: function (data) {
          closeOrochiModal();
          table.ajax.reload();
          toast({ title: gettext("Rules updated!"), content: data.message, type: "success" });
        },
        error: function (data) {
          toast({ title: gettext("Error!"), content: data.responseJSON.errors, type: "error" });
        },
      });
    });

    // SHOW/EDIT RULE
    $(document).on("click", ".btn-show", function (e) {
      e.preventDefault();
      var pk = $(this).data("id");
      $.ajax({
        url: cfg.detailUrl,
        data: { pk: pk },
        method: "get",
        dataType: "json",
        success: function (data) {
          $("#orochi-modal-content").html("");
          openOrochiModal("max-w-4xl");
          $("#orochi-modal-content").html(data.html_form);
        },
        error: function () {
          var modal = document.getElementById("modal-update");
          if (modal) { modal.classList.add("hidden"); modal.classList.remove("flex"); }
          toast({ title: gettext("Error!"), content: gettext("Error during rule loading."), type: "error" });
        },
      });
    });

    // DELETE CUSTOM RULES
    $(document).on("click", "#delete-crules", function () {
      var rowsSelected = ruletable.column(0).checkboxes.selected();
      if (rowsSelected.length > 0) {
        Swal.fire({
          title: gettext("Delete selected custom rules?"),
          icon: "warning",
          showCancelButton: true,
          confirmButtonText: gettext("Yes"),
        }).then(function (result) {
          if (result.isConfirmed) {
            ruletable.column(0).checkboxes.deselectAll();
            var items = [];
            rowsSelected.each(function (val) { items.push(val); });
            $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
            $.ajax({
              url: cfg.deleteCustomrulesUrl,
              method: "delete",
              data: JSON.stringify({ rule_ids: items }),
              dataType: "json",
              success: function (data) {
                ruletable.ajax.reload();
                toast({ title: gettext("Custom Rules Deleted!"), content: data.message, type: "success" });
              },
              error: function (data) {
                toast({ title: gettext("Delete Custom Rules error!"), content: data.responseJSON.errors, type: "error" });
              },
            });
          }
        });
      }
    });

    // PUBLISH/UNPUBLISH CUSTOM RULES
    $(document).on("click", ".btn-action", function () {
      var action = $(this).data("action");
      var rowsSelected = ruletable.column(0).checkboxes.selected();
      if (rowsSelected.length > 0) {
        Swal.fire({
          title: interpolate(gettext("%(action)s selected custom rules?"), { action: ACTION_LABELS[action] || gettext(action) }, true),
          icon: "question",
          showCancelButton: true,
          confirmButtonText: gettext("Yes"),
        }).then(function (result) {
          if (result.isConfirmed) {
            ruletable.column(0).checkboxes.deselectAll();
            var items = [];
            rowsSelected.each(function (val) { items.push(val); });
            $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
            $.ajax({
              url: cfg.publishCustomruleUrl,
              method: "post",
              data: JSON.stringify({ rule_ids: items, action: action }),
              dataType: "json",
              success: function () {
                ruletable.ajax.reload();
              },
              error: function (data) {
                toast({ title: gettext("Error performing action!"), content: data.responseJSON.errors, type: "error" });
              },
            });
          }
        });
      }
    });

    // MAKE DEFAULT
    $(document).on("click", ".star-rule", function () {
      var rule = $(this).data("pk");
      Swal.fire({
        title: gettext("Make selected rule as default?"),
        icon: "question",
        showCancelButton: true,
        confirmButtonText: gettext("Yes"),
      }).then(function (result) {
        if (result.isConfirmed) {
          $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
          $.ajax({
            url: cfg.defaultCustomruleUrl.replace(/123/, rule),
            method: "post",
            dataType: "json",
            success: function () {
              ruletable.ajax.reload();
            },
            error: function (data) {
              toast({ title: gettext("Error performing action!"), content: data.responseJSON.errors, type: "error" });
            },
          });
        }
      });
    });

    // YARA LIVE TESTER & RETRO-HUNT SANDBOX
    function activateRulesTab(targetSel) {
      $(".rules-tab-btn")
        .removeClass("text-blue-600 dark:text-blue-400 border-blue-600 dark:border-blue-400")
        .addClass("border-transparent text-zinc-500 dark:text-zinc-400")
        .attr("aria-selected", "false");
      var $btn = $('.rules-tab-btn[data-target="' + targetSel + '"]');
      $btn
        .removeClass("border-transparent text-zinc-500 dark:text-zinc-400")
        .addClass("text-blue-600 dark:text-blue-400 border-blue-600 dark:border-blue-400")
        .attr("aria-selected", "true");
      $(".rules-tab-panel").removeClass("block").addClass("hidden");
      $(targetSel).removeClass("hidden").addClass("block");
      if (targetSel === "#rules_manage_panel") {
        $.fn.dataTable.tables({ visible: true, api: true }).columns.adjust();
      }
    }

    $(".rules-tab-btn").on("click", function () {
      var target = $(this).data("target");
      activateRulesTab(target);
      history.replaceState(null, "", target === "#rules_hunt_panel" ? "#hunt" : "#");
    });
    if (window.location.hash === "#hunt") {
      activateRulesTab("#rules_hunt_panel");
    }

    function syncYaraModeUI(mode) {
      $("#yara-sandbox-mode").val(mode);
      $("#yara-sandbox-text-wrap").toggleClass("hidden", mode !== "text");
      $("#yara-sandbox-file-wrap").toggleClass("hidden", mode !== "upload_file");
      $(".yara-mode-card")
        .removeClass("border-emerald-500 bg-emerald-50/70 dark:bg-emerald-950/30")
        .addClass("border-zinc-200 dark:border-zinc-700 bg-zinc-50/60 dark:bg-zinc-900/40");
      $('.yara-mode-card[data-mode="' + mode + '"]')
        .removeClass("border-zinc-200 dark:border-zinc-700 bg-zinc-50/60 dark:bg-zinc-900/40")
        .addClass("border-emerald-500 bg-emerald-50/70 dark:bg-emerald-950/30");
    }

    $("#yara-sandbox-mode").on("change", function () {
      syncYaraModeUI($(this).val());
    });

    $(".yara-mode-card").on("click", function () {
      syncYaraModeUI($(this).data("mode"));
    });

    $("#btn-yara-clear").on("click", function () {
      $("#yara-sandbox-source").val("");
      $("#yara-sandbox-sample-text").val("");
      $("#yara-sandbox-file").val("");
      $("#yara-sandbox-results").html(
        '<div class="text-zinc-400 dark:text-zinc-500 italic flex items-center gap-2">' +
          '<i class="fas fa-radar"></i> ' + gettext('Ready — configure a YARA-X rule and click <strong>Run YARA Hunt</strong>.') +
        "</div>"
      );
    });

    $("#btn-yara-load-template").on("click", function () {
      $("#yara-sandbox-source").val(
        "rule Suspicious_Execution_Indicator {\n" +
        "  meta:\n" +
        '    author = "Orochi"\n' +
        '    description = "Detects suspicious command-line or shell execution markers"\n' +
        '    mitre_att = "T1059"\n' +
        "  strings:\n" +
        '    $s1 = "powershell" nocase\n' +
        '    $s2 = "/bin/bash" nocase\n' +
        '    $s3 = "cmd.exe" nocase\n' +
        "  condition:\n" +
        "    any of them\n" +
        "}"
      );
    });

    function renderYaraSandboxResults(data) {
      var $out = $("#yara-sandbox-results");
      if (data.mode === "text" || data.filename) {
        if (!data.matches || data.matches.length === 0) {
          $out.html('<div class="text-emerald-600 dark:text-emerald-400 font-semibold"><i class="fas fa-circle-check mr-1"></i> ' + escapeHtml(gettext("No YARA matches found.")) + "</div>");
          return;
        }
        var html = '<div class="font-bold text-rose-600 dark:text-rose-400 mb-2"><i class="fas fa-triangle-exclamation mr-1"></i> ' + escapeHtml(interpolate(gettext("%(count)s Rule(s) Matched"), { count: data.matches.length }, true)) + '</div><div class="space-y-2">';
        data.matches.forEach(function (m) {
          var mitreBadges = (m.mitre_techniques || [])
            .map(function (t) {
              return '<span class="px-1.5 py-0.5 rounded bg-purple-100 dark:bg-purple-950/60 text-purple-700 dark:text-purple-300 font-mono text-[10px] font-bold">' + escapeHtml(t) + "</span>";
            })
            .join(" ");
          var strCount = (m.strings || []).length;
          html +=
            '<div class="p-2 rounded-lg bg-white dark:bg-zinc-800 border border-rose-200 dark:border-rose-900/50">' +
              '<div class="flex items-center justify-between gap-2"><span class="font-mono font-bold text-rose-700 dark:text-rose-300">' + escapeHtml(m.rule) + '</span><span class="text-[10px] text-zinc-500">' + escapeHtml(interpolate(gettext("%(count)s string hit(s)"), { count: strCount }, true)) + "</span></div>" +
              (mitreBadges ? '<div class="mt-1 flex flex-wrap gap-1">' + mitreBadges + "</div>" : "") +
            "</div>";
        });
        html += "</div>";
        $out.html(html);
        return;
      }

      var hits = data.hits || [];
      var summary =
        data.mode === "dump_files"
          ? interpolate(gettext("Scanned %(files)s extracted file(s) across %(dumps)s dump(s) — %(hits)s matched."), { files: data.scanned_files || 0, dumps: data.dumps_scanned || 0, hits: hits.length }, true)
          : interpolate(gettext("Scanned %(rows)s indexed artifact row(s) across %(dumps)s dump(s) — %(hits)s matched."), { rows: data.scanned_rows || 0, dumps: data.dumps_scanned || 0, hits: hits.length }, true);
      if (hits.length === 0) {
        $out.html('<div class="text-zinc-600 dark:text-zinc-400 font-medium"><i class="fas fa-circle-info mr-1"></i> ' + escapeHtml(summary) + "</div>");
        return;
      }
      var listHtml = '<div class="font-bold text-rose-600 dark:text-rose-400 mb-2"><i class="fas fa-crosshairs mr-1"></i> ' + escapeHtml(summary) + '</div><div class="space-y-1.5">';
      hits.slice(0, 30).forEach(function (h) {
        var ruleNames = (h.matches || []).map(function (m) { return m.rule; }).join(", ");
        var label = h.file ? h.dump_name + " / " + h.relative_path : h.dump_name + " [" + h.plugin + "]";
        listHtml +=
          '<div class="p-2 rounded-lg bg-white dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700">' +
            '<div class="flex items-center justify-between gap-2"><span class="font-semibold text-zinc-800 dark:text-zinc-200 truncate">' + escapeHtml(label) + '</span><span class="font-mono text-[10px] font-bold text-rose-600 dark:text-rose-400 shrink-0">' + escapeHtml(ruleNames) + "</span></div>" +
            (h.preview ? '<div class="mt-1 font-mono text-[10px] text-zinc-500 dark:text-zinc-400 truncate">' + escapeHtml(h.preview) + "</div>" : "") +
          "</div>";
      });
      listHtml += "</div>";
      $out.html(listHtml);
    }

    $("#btn-yara-run-hunt").on("click", function () {
      var $btn = $(this);
      var origHtml = $btn.html();
      var mode = $("#yara-sandbox-mode").val();
      var ruleSource = $("#yara-sandbox-source").val();
      var csrfToken = $('input[name="csrfmiddlewaretoken"]').val();

      $btn.prop("disabled", true).html('<i class="fas fa-spinner fa-spin"></i> ' + escapeHtml(gettext("Hunting...")));

      if (mode === "upload_file") {
        var fileInput = document.getElementById("yara-sandbox-file");
        if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
          $btn.prop("disabled", false).html(origHtml);
          toast({ title: gettext("YARA Scan"), content: gettext("Please select a sample file first."), type: "error" });
          return;
        }
        var fd = new FormData();
        fd.append("sample", fileInput.files[0]);
        if (ruleSource && ruleSource.trim()) {
          fd.append("rule_source", ruleSource);
        }
        $.ajax({
          url: cfg.scanFileYaraUrl,
          headers: { "X-CSRFToken": csrfToken },
          method: "POST",
          data: fd,
          processData: false,
          contentType: false,
          success: function (data) {
            $btn.prop("disabled", false).html(origHtml);
            renderYaraSandboxResults(data);
          },
          error: function (xhr) {
            $btn.prop("disabled", false).html(origHtml);
            var err = xhr.responseJSON && xhr.responseJSON.errors ? xhr.responseJSON.errors : gettext("YARA scan failed.");
            $("#yara-sandbox-results").html('<div class="text-rose-600 dark:text-rose-400 font-semibold">' + escapeHtml(err) + "</div>");
          },
        });
        return;
      }

      var payload = {
        rule_source: ruleSource || null,
        target_mode: mode,
        sample_text: $("#yara-sandbox-sample-text").val() || "",
        save_sidecars: mode === "dump_files",
      };
      $.ajax({
        url: cfg.testYaraRuleUrl,
        headers: { "X-CSRFToken": csrfToken },
        contentType: "application/json",
        method: "POST",
        data: JSON.stringify(payload),
        dataType: "json",
        success: function (data) {
          $btn.prop("disabled", false).html(origHtml);
          renderYaraSandboxResults(data);
        },
        error: function (xhr) {
          $btn.prop("disabled", false).html(origHtml);
          var err = xhr.responseJSON && xhr.responseJSON.errors ? xhr.responseJSON.errors : gettext("YARA hunt failed.");
          $("#yara-sandbox-results").html('<div class="text-rose-600 dark:text-rose-400 font-semibold">' + escapeHtml(err) + "</div>");
        },
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initRulesPage);
  } else {
    initRulesPage();
  }
})();
