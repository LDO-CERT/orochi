(function () {
  "use strict";
  var gettext = typeof window.gettext === "function" ? window.gettext : function (s) { return s; };

  // DataTables 2 compatibility shim for the v1 plugins and the shared defaults (loaded right after dataTables.js)
  if ($.fn.dataTable && $.fn.dataTable.feature && $.fn.dataTable.feature.register && (!$.fn.dataTable.ext.features || !$.fn.dataTable.ext.features.register)) {
    $.fn.dataTable.ext.features = $.fn.dataTable.ext.features || {};
    $.fn.dataTable.ext.features.register = $.fn.dataTable.feature.register;
  }
  if (typeof $.fn.dataTable !== "undefined") {
    $.extend(true, $.fn.dataTable.defaults, {
      language: {
        search: "",
        searchPlaceholder: gettext("Search records..."),
        lengthMenu: gettext("Show _MENU_ entries"),
        info: gettext("Showing _START_ to _END_ of _TOTAL_ entries"),
        infoEmpty: gettext("Showing 0 to 0 of 0 entries"),
        infoFiltered: gettext("(filtered from _MAX_ total entries)"),
        paginate: {
          first: '<i class="fas fa-angles-left text-[11px]"></i>',
          previous: '<i class="fas fa-chevron-left text-[11px]"></i>',
          next: '<i class="fas fa-chevron-right text-[11px]"></i>',
          last: '<i class="fas fa-angles-right text-[11px]"></i>'
        }
      }
    });
  }
})();
