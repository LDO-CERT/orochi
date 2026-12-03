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

  // Plain text of an error payload: a string, a list (Ninja's `detail`) or an object of field errors
  function flattenError(value) {
    if (value == null) return "";
    if (typeof value === "string") return value.trim();
    if (typeof value === "number" || typeof value === "boolean") return String(value);
    if (Array.isArray(value)) {
      return value.map(flattenError).filter(Boolean).join("; ");
    }
    if (typeof value === "object") {
      if (value.msg) {
        var loc = Array.isArray(value.loc) && value.loc.length ? value.loc[value.loc.length - 1] : "";
        return (loc && loc !== "body" ? loc + ": " : "") + flattenError(value.msg);
      }
      return Object.keys(value).map(function (key) {
        var text = flattenError(value[key]);
        return text ? (key === "__all__" ? text : key + ": " + text) : "";
      }).filter(Boolean).join("; ");
    }
    return "";
  }

  /*
   * Message to show for a failed jQuery/fetch-style request: `errors`, `detail`, `message` or `error`
   * of the JSON body in whatever shape it comes, else a short non-HTML text body, else `fallback`.
   * The result is plain text: escape it before inserting it as HTML.
   */
  function errorMessage(xhr, fallback) {
    var body = xhr ? xhr.responseJSON : null;
    if (body == null && xhr && typeof xhr.responseText === "string") {
      var text = xhr.responseText.trim();
      try {
        body = JSON.parse(text);
      } catch (e) {
        body = text && text.length <= 300 && text.charAt(0) !== "<" ? text : null;
      }
    }
    var picked = body;
    if (body && typeof body === "object" && !Array.isArray(body)) {
      picked = [body.errors, body.detail, body.message, body.error].filter(function (v) { return v != null && v !== ""; })[0];
    }
    return flattenError(picked) || fallback;
  }

  var api = { escapeHtml: escapeHtml, maxmindCell: maxmindCell, errorMessage: errorMessage };
  root.OrochiSafe = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
