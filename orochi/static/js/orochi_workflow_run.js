/*
 * Live view of a workflow run (U4): the workflow snapshot drawn read-only with Drawflow, each block coloured by
 * its state, refreshed by polling the run's JSON endpoint while the run is running.
 */
(function () {
  "use strict";

  var gettext = typeof window.gettext === "function" ? window.gettext : function (s) { return s; };

  var ICONS = {
    start: "fa-play", run_plugins: "fa-puzzle-piece", has_result: "fa-list-check", filter: "fa-filter",
    if: "fa-code-branch", triage: "fa-shield-virus", enrich_iocs: "fa-globe", notify: "fa-bell",
  };
  var STATE_LABELS = {
    pending: gettext("not reached"), waiting: gettext("waiting"), done: gettext("done"), yes: gettext("yes"), no: gettext("no"), error: gettext("error"), aborted: gettext("aborted"),
  };
  var RUN_STATUS_LABELS = {
    running: gettext("running"), done: gettext("done"), error: gettext("error"), aborted: gettext("aborted"),
  };
  var STATES = Object.keys(STATE_LABELS);
  var POLL_MS = 3000;

  function esc(value) {
    return String(value === undefined || value === null ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function RunView(root, data) {
    this.root = root;
    this.blocks = data.blocks || {};
    this.byNid = {};
    this.editor = new Drawflow(root.querySelector("#drawflow"));
    this.editor.reroute = false;
    this.editor.start();
    this.editor.editor_mode = "view";
    this.draw(data.workflow || { nodes: [], edges: [] });
    this.fit();
    this.update(data.snapshot);
  }

  RunView.prototype.ports = function (type) {
    return (this.blocks[type] || {}).ports || ["out"];
  };

  RunView.prototype.draw = function (graph) {
    var self = this;
    (graph.nodes || []).forEach(function (node, i) {
      var type = node.type;
      var pos = node.position || { x: 60 + 270 * i, y: 160 };
      var label = (self.blocks[type] || {}).label || type;
      var html = '<div class="wf-node"><div class="wf-title"><i class="fa-solid ' + (ICONS[type] || "fa-square") + '"></i> ' +
        esc(label) + '</div><div class="wf-summary font-mono">' + esc(node.id) + '</div><div class="wf-state"></div></div>';
      var inputs = (self.blocks[type] || {}).inputs === 0 ? 0 : 1;
      self.byNid[node.id] = self.editor.addNode(type, inputs, self.ports(type).length, pos.x, pos.y, "wf-state-pending", {}, html);
    });
    (graph.edges || []).forEach(function (edge) {
      var src = self.byNid[edge.from];
      var dst = self.byNid[edge.to];
      if (!src || !dst) return;
      var type = self.editor.getNodeFromId(src).name;
      var index = Math.max(0, self.ports(type).indexOf(edge.port || "out"));
      self.editor.addConnection(src, dst, "output_" + (index + 1), "input_1");
    });
  };

  RunView.prototype.fit = function () {
    var editor = this.editor;
    var nodes = editor.precanvas.querySelectorAll(".drawflow-node");
    var width = editor.container.clientWidth;
    var height = editor.container.clientHeight;
    if (!nodes.length || !width || !height) return;
    var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    Array.prototype.forEach.call(nodes, function (node) {
      minX = Math.min(minX, node.offsetLeft);
      minY = Math.min(minY, node.offsetTop);
      maxX = Math.max(maxX, node.offsetLeft + node.offsetWidth);
      maxY = Math.max(maxY, node.offsetTop + node.offsetHeight);
    });
    var zoom = Math.min(1, (width - 80) / Math.max(1, maxX - minX), (height - 80) / Math.max(1, maxY - minY));
    zoom = Math.max(0.2, Math.round(zoom * 100) / 100);
    editor.zoom_min = Math.min(0.5, zoom);
    editor.zoom = zoom;
    editor.zoom_last_value = zoom;
    editor.canvas_x = zoom * (width / 2 - (minX + maxX) / 2);
    editor.canvas_y = zoom * (height / 2 - (minY + maxY) / 2);
    editor.precanvas.style.transform = "translate(" + editor.canvas_x + "px, " + editor.canvas_y + "px) scale(" + zoom + ")";
  };

  RunView.prototype.update = function (snapshot) {
    var self = this;
    if (!snapshot) return;
    Object.keys(snapshot.nodes || {}).forEach(function (nid) {
      var id = self.byNid[nid];
      var el = id && self.root.querySelector("#node-" + id);
      if (!el) return;
      var info = snapshot.nodes[nid];
      STATES.forEach(function (s) { el.classList.remove("wf-state-" + s); });
      el.classList.add("wf-state-" + (STATE_LABELS[info.state] ? info.state : "pending"));
      var badge = el.querySelector(".wf-state");
      badge.textContent = STATE_LABELS[info.state] || info.state;
      el.title = info.detail || "";
    });
    var status = this.root.querySelector("#wf-run-status");
    status.textContent = RUN_STATUS_LABELS[snapshot.status] || snapshot.status;
    this.root.querySelector("#wf-run-steps").textContent = snapshot.steps;
    var log = this.root.querySelector("#wf-run-log");
    if (snapshot.log && snapshot.log.length) {
      log.innerHTML = snapshot.log.map(function (e) {
        return '<li><span class="font-mono">' + esc(e.node) + "</span> &rarr; <b>" + esc(e.outcome) + "</b>" +
          (e.detail ? ' <span class="text-zinc-500">' + esc(e.detail) + "</span>" : "") + "</li>";
      }).join("");
    }
    if (snapshot.status === "running") this.schedule();
  };

  RunView.prototype.schedule = function () {
    var self = this;
    window.setTimeout(function () {
      if (document.hidden) return self.schedule();
      fetch(self.root.getAttribute("data-poll-url"), { credentials: "same-origin" })
        .then(function (resp) { return resp.ok ? resp.json() : null; })
        .then(function (json) { if (json) self.update(json); else self.schedule(); })
        .catch(function () { self.schedule(); });
    }, POLL_MS);
  };

  document.addEventListener("DOMContentLoaded", function () {
    var root = document.getElementById("workflow-run");
    var dataEl = document.getElementById("workflow-run-data");
    if (root && dataEl && window.Drawflow) new RunView(root, JSON.parse(dataEl.textContent));
  });
})();
