/*
 * HTML-escaping helpers shared by the page scripts.
 * Use these whenever a value is concatenated into an HTML string (DataTables renderers, template
 * literals passed to .html()/innerHTML/Swal): values from plugins, dumps or users are untrusted.
 * Loaded as a classic script (window.OrochiSafe) and, for the tests, as a CommonJS module.
 */
(function (root) {
  "use strict";

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  // Values that are not an address worth a GeoIP lookup
  var NOT_AN_IP = ["0.0.0.0", "*", "::", "-", "None", ""];

  /*
   * DataTables renderer of the address columns: the escaped value plus, for a real address,
   * the MaxMind lookup button. The cell value comes from a plugin row (i.e. from the memory dump).
   */
  function maxmindCell(data, type) {
    if (!data) return data;
    if (type && type !== "display") return data;
    var ip = String(data).replace(/^"(.*)"$/, "$1").trim();
    if (ip && ip.indexOf(":") !== -1 && !ip.includes("::") && !ip.startsWith("groups:")) {
      ip = ip.split(":")[0];
    }
    var cell = escapeHtml(data);
    if (NOT_AN_IP.includes(ip) || ip.startsWith("groups:") || ip.startsWith("/")) {
      return cell;
    }
    return (
      cell +
      ' <a class="text-blue-700 dark:text-blue-300 bg-blue-50 dark:bg-blue-950/50 hover:bg-blue-100 dark:hover:bg-blue-900/60 focus:ring-2 focus:outline-none focus:ring-blue-500/30 font-medium rounded-lg text-xs px-2 py-1 text-center transition-colors border border-blue-200 dark:border-blue-800/60 inline-flex items-center maxmind-info ml-1" title="GeoIP / MaxMind lookup" data-ip="' +
      escapeHtml(ip) +
      '" href="#"><i class="fa-solid fa-map-location"></i></a>'
    );
  }

  var api = { escapeHtml: escapeHtml, maxmindCell: maxmindCell };
  root.OrochiSafe = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
