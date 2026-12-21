/*
 * Orochi Symbols Manager (/list_symbols).
 * Server URLs come from #manage_panel data-* attributes so list_symbols.html stays free of inline JS.
 */
(function () {
  "use strict";

  var gettext = typeof window.gettext === "function" ? window.gettext : function (s) { return s; };

  function initSymbolsPage() {
    var panel = document.getElementById("manage_panel");
    if (!panel || typeof window.jQuery === "undefined") return;
    var $ = window.jQuery;
    var cfg = panel.dataset || {};
    var escapeHtml =
      window.OrochiSafe && window.OrochiSafe.escapeHtml
        ? window.OrochiSafe.escapeHtml
        : function (v) { return String(v == null ? "" : v); };

    var table = $("#symbols_list").DataTable({
      processing: true,
      serverSide: true,
      ajax: {
        url: cfg.listSymbolsUrl,
        data: function (d) {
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
        },
        error: function (xhr, error, code) {
          if (typeof toast === "function") {
            toast({
              title: gettext("Symbols load issue"),
              content:
                xhr.status === 502
                  ? gettext("Backend is temporarily reloading. Please retry in a few seconds.")
                  : (xhr.responseJSON && xhr.responseJSON.message) || gettext("Error communicating with symbols API."),
              type: "error",
            });
          }
          console.warn("Symbols DataTable error:", error, code, xhr);
        },
      },
      columns: [
        { data: "id" },
        { data: "path" },
        {
          sortable: false,
          className: "text-right",
          render: function (data, type, row) {
            if (row && row.action && row.action.length >= 2) {
              if (row.action[0] === "down") {
                return (
                  '<a class="inline-flex items-center justify-center p-1.5 text-xs text-blue-600 dark:text-blue-400 bg-blue-50 dark:bg-blue-950/40 hover:bg-blue-100 rounded-lg border border-blue-200 dark:border-blue-800/60 transition-colors shadow-2xs" href="' +
                  escapeHtml(row.action[1]) +
                  '"><i class="fas fa-download"></i></a>'
                );
              } else if (row.action[0] === "delete") {
                return (
                  '<a class="inline-flex items-center justify-center p-1.5 text-xs text-rose-600 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/40 hover:bg-rose-100 rounded-lg border border-rose-200 dark:border-rose-900/60 transition-colors shadow-2xs symbol-delete" data-path="' +
                  escapeHtml(row.action[1]) +
                  '" href="#"><i class="fas fa-trash"></i></a>'
                );
              }
            }
            return "";
          },
        },
      ],
      order: [[1, "asc"]],
    });

    function showModal() {
      var modal = document.getElementById("modal-update");
      if (modal) {
        modal.classList.remove("hidden");
        modal.classList.add("flex");
        modal.setAttribute("aria-hidden", "false");
      }
    }

    function hideModal() {
      var modal = document.getElementById("modal-update");
      if (modal) {
        modal.classList.add("hidden");
        modal.classList.remove("flex");
        modal.setAttribute("aria-hidden", "true");
      }
    }

    // DOWNLOAD FROM ISF FORM
    $(document).on("click", "#download-isf", function () {
      $.ajax({
        url: cfg.downloadIsfUrl,
        method: "get",
        dataType: "json",
        beforeSend: function () {
          $("#modal-update .modal-dialog").removeClass("modal-xl");
          $("#orochi-modal-content").html("");
          showModal();
        },
        success: function (data) {
          $("#orochi-modal-content").html(data.html_form);
        },
      });
    });

    // UPLOAD PACKAGE FORM
    $(document).on("click", "#upload-packages", function () {
      $.ajax({
        url: cfg.uploadPackagesUrl,
        method: "get",
        dataType: "json",
        beforeSend: function () {
          $("#modal-update .modal-dialog").removeClass("modal-xl");
          $("#orochi-modal-content").html("");
          showModal();
        },
        success: function (data) {
          $("#orochi-modal-content").html(data.html_form);
          $("#btn_package_add").prop("disabled", true);
          $("#btn_symbol_add").prop("disabled", true);
          $("#create_loading").hide();
          initUploadFields(document.getElementById("packages-upload-index"), {
            callbacks: {
              onSuccess: function () {
                $("#btn_package_add").prop("disabled", false);
              },
            },
          });
        },
      });
    });

    // UPLOAD SYMBOLS FORM
    $(document).on("click", "#upload-symbols", function () {
      $.ajax({
        url: cfg.uploadSymbolsUrl,
        method: "get",
        dataType: "json",
        beforeSend: function () {
          $("#modal-update .modal-dialog").removeClass("modal-xl");
          $("#orochi-modal-content").html("");
          showModal();
        },
        success: function (data) {
          $("#orochi-modal-content").html(data.html_form);
          $("#btn_symbol_add").prop("disabled", true);
          initUploadFields(document.getElementById("symbols-upload-index"), {
            callbacks: {
              onSuccess: function () {
                $("#btn_symbol_add").prop("disabled", false);
              },
            },
          });
        },
      });
    });

    // UPLOAD SYMBOLS FORM SUBMIT
    $(document).on("submit", "#symbols-upload-index", function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = new FormData(this);
      var jsonData = form.serializeArray();
      var obj = { info: [] };
      jsonData.forEach(function (item) {
        if (["csrfmiddlewaretoken", "symbols-uploads", "upload_url", "form_id", "symbols-metadata"].indexOf(item.name) === -1) {
          obj[item.name] = item.value;
        } else if (item.name === "symbols-uploads" && item.value) {
          try {
            var uploads = JSON.parse(item.value);
            if (Array.isArray(uploads)) {
              uploads.forEach(function (u) {
                if (u && u.id) {
                  obj.info.push({
                    local_folder: "/media/tmp/" + u.id,
                    original_name: u.name,
                  });
                }
              });
            }
          } catch (err) {
            console.warn("Could not parse symbols-uploads:", err);
          }
        }
      });
      formData.append("payload", JSON.stringify(obj));
      $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
      $.ajax({
        url: form.attr("action"),
        data: formData,
        type: form.attr("method"),
        processData: false,
        contentType: false,
        dataType: "json",
        success: function (data) {
          hideModal();
          table.ajax.reload();
          toast({
            title: gettext("Symbols added!"),
            content: data && data.message ? data.message : gettext("Symbols added."),
            type: "success",
          });
        },
        error: function (xhr) {
          var errMsg = xhr && xhr.responseJSON && xhr.responseJSON.errors ? xhr.responseJSON.errors : gettext("Error during symbols upload.");
          toast({ title: gettext("Error!"), content: errMsg, type: "error" });
        },
      });
    });

    // ISF SERVER DOWNLOAD FORM SUBMIT
    $(document).on("submit", "#isf-download-index", function (e) {
      e.preventDefault();
      var form = $(this);
      var isfPath = form.find('input[name="path"]').val();
      $("#btn_isf_download").html('<i class="fa fa-spinner fa-spin mr-1.5"></i> ' + escapeHtml(gettext("Downloading..."))).prop("disabled", true);

      $.ajax({
        url: form.attr("action"),
        headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() },
        contentType: "application/json",
        data: JSON.stringify({ path: isfPath }),
        type: form.attr("method") || "POST",
        dataType: "json",
        success: function (data) {
          hideModal();
          table.ajax.reload();
          toast({
            title: gettext("Symbols downloaded!"),
            content: data.message || gettext("Symbols downloaded successfully."),
            type: "success",
          });
        },
        error: function (xhr) {
          hideModal();
          var errMsg = xhr && xhr.responseJSON && xhr.responseJSON.errors ? xhr.responseJSON.errors : gettext("Failed to download from ISF server.");
          toast({ title: gettext("Error!"), content: errMsg, type: "error" });
        },
      });
    });

    // PACKAGES UPLOAD FORM SUBMIT
    $(document).on("submit", "#packages-upload-index", function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = new FormData(this);
      var jsonData = form.serializeArray();
      var obj = { info: [] };
      jsonData.forEach(function (item) {
        if (["csrfmiddlewaretoken", "packages-uploads", "upload_url", "form_id", "packages-metadata"].indexOf(item.name) === -1) {
          obj[item.name] = item.value;
        } else if (item.name === "packages-uploads" && item.value) {
          try {
            var uploads = JSON.parse(item.value);
            if (Array.isArray(uploads)) {
              uploads.forEach(function (u) {
                if (u && u.id) {
                  obj.info.push({
                    local_folder: "/media/tmp/" + u.id,
                    original_name: u.name,
                  });
                }
              });
            }
          } catch (err) {
            console.warn("Could not parse packages-uploads:", err);
          }
        }
      });
      formData.append("payload", JSON.stringify(obj));
      $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });

      $("#create_loading").show();
      $("#btn_package_add").prop("disabled", true);
      $("#btn_symbol_add").prop("disabled", true);
      $.ajax({
        url: form.attr("action"),
        data: formData,
        type: form.attr("method"),
        processData: false,
        contentType: false,
        dataType: "json",
        success: function (data) {
          hideModal();
          table.ajax.reload();
          toast({ title: gettext("Symbols added!"), content: data.message, type: "success" });
        },
        error: function (data) {
          hideModal();
          toast({
            title: gettext("Error!"),
            content: data && data.responseJSON && data.responseJSON.errors ? data.responseJSON.errors : gettext("Error uploading packages."),
            type: "error",
          });
        },
      });
    });

    // BUILD DWARF ISF MODAL (vmlinux + System.map)
    $(document).on("click", "#build-dwarf-isf", function () {
      var modalHtml =
        '<form method="post" action="' + escapeHtml(cfg.dwarfGenerateUrl) + '" id="dwarf-generate-form" enctype="multipart/form-data">' +
          '<div class="flex items-center justify-between p-4 md:p-5 border-b border-zinc-200 dark:border-zinc-700">' +
            '<h3 class="text-base font-bold text-zinc-900 dark:text-white flex items-center gap-2">' +
              '<i class="fa fa-microchip text-purple-500"></i> ' + escapeHtml(gettext("Build Linux/ARM ISF via dwarf2json")) +
            "</h3>" +
            '<button type="button" class="text-zinc-400 hover:bg-zinc-100 hover:text-zinc-900 dark:hover:bg-zinc-700 dark:hover:text-white rounded-lg text-sm w-8 h-8 ms-auto inline-flex justify-center items-center transition-colors cursor-pointer" data-action="closeModal" aria-label="' + escapeHtml(gettext("Close")) + '">' +
              '<i class="fas fa-times"></i>' +
            "</button>" +
          "</div>" +
          '<div class="p-4 md:p-5 space-y-4">' +
            '<p class="text-xs text-zinc-500 dark:text-zinc-400">' +
              gettext('Compile a Volatility 3 <code class="font-mono">.json.xz</code> ISF symbol table directly from an unstripped Linux or ARM64 kernel <code class="font-mono">vmlinux</code> ELF binary and optional <code class="font-mono">System.map</code> on Dask workers.') +
            "</p>" +
            "<div>" +
              '<label for="dwarf_elf_file" class="block mb-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">' + escapeHtml(gettext("Kernel ELF Binary (vmlinux) *")) + "</label>" +
              '<input type="file" id="dwarf_elf_file" name="elf" required class="block w-full text-xs text-zinc-700 dark:text-zinc-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-purple-50 file:text-purple-700 dark:file:bg-purple-950/50 dark:file:text-purple-300 hover:file:bg-purple-100 border border-zinc-300 dark:border-zinc-600 rounded-lg bg-zinc-50 dark:bg-zinc-900/50 p-1">' +
            "</div>" +
            "<div>" +
              '<label for="dwarf_sysmap_file" class="block mb-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">' + escapeHtml(gettext("System.map (Optional)")) + "</label>" +
              '<input type="file" id="dwarf_sysmap_file" name="system_map" class="block w-full text-xs text-zinc-700 dark:text-zinc-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-zinc-100 file:text-zinc-700 dark:file:bg-zinc-700 dark:file:text-zinc-200 hover:file:bg-zinc-200 border border-zinc-300 dark:border-zinc-600 rounded-lg bg-zinc-50 dark:bg-zinc-900/50 p-1">' +
            "</div>" +
            "<div>" +
              '<label for="dwarf_output_name" class="block mb-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">' + escapeHtml(gettext("Output ISF Filename (Optional)")) + "</label>" +
              '<input type="text" id="dwarf_output_name" name="output_name" placeholder="added_custom_kernel.json.xz" class="bg-white dark:bg-zinc-700/60 border border-zinc-300 dark:border-zinc-600 text-zinc-900 dark:text-white text-xs rounded-lg focus:ring-2 focus:ring-purple-500/20 focus:border-purple-500 block w-full p-2.5 shadow-2xs font-mono">' +
            "</div>" +
          "</div>" +
          '<div class="flex items-center justify-end p-4 md:p-5 border-t border-zinc-200 dark:border-zinc-700 gap-2">' +
            '<button type="button" class="py-2 px-4 text-xs font-medium text-zinc-700 dark:text-zinc-200 bg-white dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg hover:bg-zinc-50 dark:hover:bg-zinc-700 transition-all shadow-sm cursor-pointer" data-action="closeModal">' + escapeHtml(gettext("Cancel")) + "</button>" +
            '<button type="submit" id="btn_dwarf_generate" class="py-2 px-4 text-xs font-semibold text-white bg-purple-600 hover:bg-purple-700 focus:ring-4 focus:ring-purple-500/20 rounded-lg shadow-sm transition-all cursor-pointer inline-flex items-center gap-1.5">' +
              '<i class="fa fa-gears"></i> ' + escapeHtml(gettext("Generate ISF")) +
            "</button>" +
          "</div>" +
        "</form>";
      $("#modal-update .modal-dialog").removeClass("modal-xl");
      $("#orochi-modal-content").html(modalHtml);
      showModal();
    });

    $(document).on("submit", "#dwarf-generate-form", function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = new FormData(this);
      var $btn = $("#btn_dwarf_generate");
      var origHtml = $btn.html();
      $btn.prop("disabled", true).html('<i class="fa fa-spinner fa-spin mr-1.5"></i> ' + escapeHtml(gettext("Queueing dwarf2json...")));

      $.ajax({
        url: form.attr("action"),
        headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() },
        method: "POST",
        data: formData,
        processData: false,
        contentType: false,
        success: function (data) {
          hideModal();
          table.ajax.reload();
          toast({
            title: gettext("DWARF ISF Generation Queued"),
            content: data.message || gettext("dwarf2json task queued on Dask worker."),
            type: "success",
          });
        },
        error: function (xhr) {
          $btn.prop("disabled", false).html(origHtml);
          var errMsg = xhr && xhr.responseJSON && xhr.responseJSON.errors ? xhr.responseJSON.errors : gettext("Failed to queue dwarf2json task.");
          toast({ title: gettext("Error!"), content: errMsg, type: "error" });
        },
      });
    });

    // BUILD BTF ISF MODAL (BTF / stripped vmlinux + System.map + banner)
    $(document).on("click", "#build-btf-isf", function () {
      var modalHtml =
        '<form method="post" action="' + escapeHtml(cfg.btfGenerateUrl) + '" id="btf-generate-form" enctype="multipart/form-data">' +
          '<div class="flex items-center justify-between p-4 md:p-5 border-b border-zinc-200 dark:border-zinc-700">' +
            '<h3 class="text-base font-bold text-zinc-900 dark:text-white flex items-center gap-2">' +
              '<i class="fa fa-bolt text-teal-500"></i> ' + escapeHtml(gettext("Build Linux ISF via btf2json")) +
            "</h3>" +
            '<button type="button" class="text-zinc-400 hover:bg-zinc-100 hover:text-zinc-900 dark:hover:bg-zinc-700 dark:hover:text-white rounded-lg text-sm w-8 h-8 ms-auto inline-flex justify-center items-center transition-colors cursor-pointer" data-action="closeModal" aria-label="' + escapeHtml(gettext("Close")) + '">' +
              '<i class="fas fa-times"></i>' +
            "</button>" +
          "</div>" +
          '<div class="p-4 md:p-5 space-y-4">' +
            '<p class="text-xs text-zinc-500 dark:text-zinc-400">' +
              gettext('Generate a Volatility 3 <code class="font-mono">.json.xz</code> ISF symbol table using <code class="font-mono">btf2json</code> from a BTF file (<code class="font-mono">/sys/kernel/btf/vmlinux</code>) or a stripped Linux <code class="font-mono">vmlinux</code> image with <code class="font-mono">CONFIG_DEBUG_INFO_BTF=y</code>.') +
            "</p>" +
            "<div>" +
              '<label for="btf_file" class="block mb-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">' + escapeHtml(gettext("BTF File or Stripped vmlinux *")) + "</label>" +
              '<input type="file" id="btf_file" name="btf" required class="block w-full text-xs text-zinc-700 dark:text-zinc-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-teal-50 file:text-teal-700 dark:file:bg-teal-950/50 dark:file:text-teal-300 hover:file:bg-teal-100 border border-zinc-300 dark:border-zinc-600 rounded-lg bg-zinc-50 dark:bg-zinc-900/50 p-1">' +
            "</div>" +
            "<div>" +
              '<label for="btf_sysmap_file" class="block mb-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">' + escapeHtml(gettext("System.map (Recommended)")) + "</label>" +
              '<input type="file" id="btf_sysmap_file" name="system_map" class="block w-full text-xs text-zinc-700 dark:text-zinc-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-zinc-100 file:text-zinc-700 dark:file:bg-zinc-700 dark:file:text-zinc-200 hover:file:bg-zinc-200 border border-zinc-300 dark:border-zinc-600 rounded-lg bg-zinc-50 dark:bg-zinc-900/50 p-1">' +
            "</div>" +
            "<div>" +
              '<label for="btf_banner" class="block mb-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">' + escapeHtml(gettext("Linux Kernel Banner (Required for raw BTF)")) + "</label>" +
              '<input type="text" id="btf_banner" name="banner" placeholder="Linux version 6.8.0-45-generic (...)" class="bg-white dark:bg-zinc-700/60 border border-zinc-300 dark:border-zinc-600 text-zinc-900 dark:text-white text-xs rounded-lg focus:ring-2 focus:ring-teal-500/20 focus:border-teal-500 block w-full p-2.5 shadow-2xs font-mono">' +
            "</div>" +
            "<div>" +
              '<label for="btf_output_name" class="block mb-1.5 text-xs font-semibold uppercase tracking-wider text-zinc-700 dark:text-zinc-300">' + escapeHtml(gettext("Output ISF Filename (Optional)")) + "</label>" +
              '<input type="text" id="btf_output_name" name="output_name" placeholder="added_btf_kernel.json.xz" class="bg-white dark:bg-zinc-700/60 border border-zinc-300 dark:border-zinc-600 text-zinc-900 dark:text-white text-xs rounded-lg focus:ring-2 focus:ring-teal-500/20 focus:border-teal-500 block w-full p-2.5 shadow-2xs font-mono">' +
            "</div>" +
          "</div>" +
          '<div class="flex items-center justify-end p-4 md:p-5 border-t border-zinc-200 dark:border-zinc-700 gap-2">' +
            '<button type="button" class="py-2 px-4 text-xs font-medium text-zinc-700 dark:text-zinc-200 bg-white dark:bg-zinc-800 border border-zinc-200 dark:border-zinc-700 rounded-lg hover:bg-zinc-50 dark:hover:bg-zinc-700 transition-all shadow-sm cursor-pointer" data-action="closeModal">' + escapeHtml(gettext("Cancel")) + "</button>" +
            '<button type="submit" id="btn_btf_generate" class="py-2 px-4 text-xs font-semibold text-white bg-teal-600 hover:bg-teal-700 focus:ring-4 focus:ring-teal-500/20 rounded-lg shadow-sm transition-all cursor-pointer inline-flex items-center gap-1.5">' +
              '<i class="fa fa-bolt"></i> ' + escapeHtml(gettext("Generate BTF ISF")) +
            "</button>" +
          "</div>" +
        "</form>";
      $("#modal-update .modal-dialog").removeClass("modal-xl");
      $("#orochi-modal-content").html(modalHtml);
      showModal();
    });

    $(document).on("submit", "#btf-generate-form", function (e) {
      e.preventDefault();
      var form = $(this);
      var formData = new FormData(this);
      var $btn = $("#btn_btf_generate");
      var origHtml = $btn.html();
      $btn.prop("disabled", true).html('<i class="fa fa-spinner fa-spin mr-1.5"></i> ' + escapeHtml(gettext("Queueing btf2json...")));

      $.ajax({
        url: form.attr("action"),
        headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() },
        method: "POST",
        data: formData,
        processData: false,
        contentType: false,
        success: function (data) {
          hideModal();
          table.ajax.reload();
          toast({
            title: gettext("BTF ISF Generation Queued"),
            content: data.message || gettext("btf2json task queued on Dask worker."),
            type: "success",
          });
        },
        error: function (xhr) {
          $btn.prop("disabled", false).html(origHtml);
          var errMsg = xhr && xhr.responseJSON && xhr.responseJSON.errors ? xhr.responseJSON.errors : gettext("Failed to queue btf2json task.");
          toast({ title: gettext("Error!"), content: errMsg, type: "error" });
        },
      });
    });

    // DELETE SYMBOL
    $(document).on("click", ".symbol-delete", function () {
      var path = $(this).data("path");
      $.ajaxSetup({ headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() } });
      $.ajax({
        url: cfg.deleteSymbolUrl + "?path=" + encodeURIComponent(path),
        method: "delete",
        dataType: "json",
        success: function (data) {
          table.ajax.reload();
          toast({ title: gettext("Symbols deleted!"), content: data.message, type: "success" });
        },
        error: function (data) {
          toast({ title: gettext("Error!"), content: data.responseJSON.errors, type: "error" });
        },
      });
    });

    // SYNC WORKERS ACTION
    $(document).on("click", "#btn-sync-workers", function () {
      var btn = $(this);
      var originalHtml = btn.html();
      btn.prop("disabled", true).html('<i class="fa fa-spinner fa-spin mr-1"></i> ' + escapeHtml(gettext("Syncing Workers...")));

      $.ajax({
        url: cfg.syncWorkersUrl,
        method: "POST",
        headers: { "X-CSRFToken": $('input[name="csrfmiddlewaretoken"]').val() },
        success: function (data) {
          toast({ title: gettext("Workers Synchronized!"), content: data.message, type: "success" });
          btn.prop("disabled", false).html(originalHtml);
          table.ajax.reload();
        },
        error: function (xhr) {
          var err = xhr.responseJSON && xhr.responseJSON.errors ? xhr.responseJSON.errors : gettext("Failed to sync workers");
          toast({ title: gettext("Sync Error!"), content: err, type: "error" });
          btn.prop("disabled", false).html(originalHtml);
        },
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSymbolsPage);
  } else {
    initSymbolsPage();
  }
})();
