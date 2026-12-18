/*
 * HTML-escaping helpers shared by the page scripts.
 * Use these whenever a value is concatenated into an HTML string (DataTables renderers, template
 * literals passed to .html()/innerHTML/Swal): values from plugins, dumps or users are untrusted.
 * Loaded as a classic script (window.OrochiSafe) and, for the tests, as a CommonJS module.
 */
(function (root) {
  "use strict";

  var gettext = typeof root.gettext === "function" ? root.gettext : function (s) { return s; };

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
      ' <a class="text-blue-700 dark:text-blue-300 bg-blue-50 dark:bg-blue-950/50 hover:bg-blue-100 dark:hover:bg-blue-900/60 focus:ring-2 focus:outline-none focus:ring-blue-500/30 font-medium rounded-lg text-xs px-2 py-1 text-center transition-colors border border-blue-200 dark:border-blue-800/60 inline-flex items-center maxmind-info ml-1" title="' +
      escapeHtml(gettext("GeoIP / MaxMind lookup")) +
      '" data-ip="' +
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

  // Validate same-origin root-relative URLs (rejects "//", "/\", and non-relative schemes).
  function safeInternalUrl(url, fallback) {
    var fb = fallback == null ? "" : String(fallback);
    if (typeof url !== "string") return fb;
    var trimmed = url.trim();
    if (!trimmed || trimmed.charAt(0) !== "/" || trimmed.charAt(1) === "/" || trimmed.charAt(1) === "\\") {
      return fb;
    }
    try {
      var parsed = new URL(trimmed, "https://orochi.invalid");
      if (parsed.origin !== "https://orochi.invalid") return fb;
      return parsed.pathname + parsed.search + parsed.hash;
    } catch (e) {
      return fb;
    }
  }

  var ALLOWED_TOAST_TAGS = { b: true, strong: true, i: true, em: true, code: true, br: true, a: true };

  function _extractHref(rawAttrs) {
    if (!rawAttrs) return "";
    var m = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(rawAttrs);
    if (!m) return "";
    return (m[1] != null ? m[1] : m[2] != null ? m[2] : m[3] || "").trim();
  }

  /*
   * Linear-time allowlist HTML sanitizer for toast messages (no DOMParser or innerHTML).
   * Preserves <b>, <strong>, <i>, <em>, <code>, <br> (no attributes) and <a href="...">
   * ONLY when href passes safeInternalUrl (same-origin root-relative path). Strips all
   * other tags/attributes and escapes untrusted angle brackets and quotes.
   */
  function sanitizeToastHtml(raw) {
    if (raw == null) return "";
    var src = String(raw);
    var out = "";
    var stack = [];
    var pos = 0;
    while (pos < src.length) {
      var lt = src.indexOf("<", pos);
      if (lt === -1) {
        out += escapeHtml(src.slice(pos));
        break;
      }
      if (lt > pos) {
        out += escapeHtml(src.slice(pos, lt));
      }
      var gt = src.indexOf(">", lt + 1);
      if (gt === -1) {
        out += escapeHtml(src.slice(lt));
        break;
      }
      var nextLt = src.indexOf("<", lt + 1);
      if (nextLt !== -1 && nextLt < gt) {
        out += escapeHtml(src.slice(lt, nextLt));
        pos = nextLt;
        continue;
      }
      // As in HTML, "<" followed by whitespace is text ("a < b > c"), not a tag.
      var token = src.slice(lt + 1, gt).replace(/\s+$/, "");
      var match = /^(\/?)([a-zA-Z][a-zA-Z0-9]*)(\s[^>]*)?\/?$/.exec(token);
      if (!match) {
        out += escapeHtml(src.slice(lt, gt + 1));
        pos = gt + 1;
        continue;
      }
      var isClosing = match[1] === "/";
      var tag = match[2].toLowerCase();
      if (!Object.prototype.hasOwnProperty.call(ALLOWED_TOAST_TAGS, tag)) {
        pos = gt + 1;
        continue;
      }
      if (tag === "br") {
        if (!isClosing) out += "<br>";
      } else if (tag === "a" && !isClosing) {
        var safeHref = safeInternalUrl(_extractHref(match[3]), "");
        if (safeHref) {
          out += '<a href="' + escapeHtml(safeHref) + '" class="underline font-semibold">';
          stack.push("a");
        }
      } else if (!isClosing) {
        out += "<" + tag + ">";
        stack.push(tag);
      } else {
        var idx = stack.lastIndexOf(tag);
        if (idx !== -1) {
          while (stack.length > idx) {
            out += "</" + stack.pop() + ">";
          }
        }
      }
      pos = gt + 1;
    }
    while (stack.length) {
      out += "</" + stack.pop() + ">";
    }
    return out;
  }

  var api = {
    escapeHtml: escapeHtml,
    maxmindCell: maxmindCell,
    errorMessage: errorMessage,
    safeInternalUrl: safeInternalUrl,
    sanitizeToastHtml: sanitizeToastHtml,
  };
  root.OrochiSafe = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
