// Let htmx.process() accept jQuery objects and ignore anything that is not a DOM node (loaded right after htmx)
if (typeof htmx !== "undefined" && htmx.process) {
  const _origHtmxProcess = htmx.process;
  htmx.process = function (elt) {
    if (!elt) return;
    if (window.jQuery && (elt instanceof jQuery || typeof elt.jquery !== "undefined")) {
      if (!elt.length || !elt[0]) return;
      elt = elt[0];
    }
    if (elt instanceof Element || elt instanceof Document || elt instanceof DocumentFragment) {
      return _origHtmxProcess.call(htmx, elt);
    }
  };
}
