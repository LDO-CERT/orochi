/*
 * Graphical editor of workflow playbooks (audit B3), built on Drawflow.
 *
 * The workflow is saved in Orochi's own format (see orochi/website/workflows.py), not in Drawflow's export:
 *   {version: 1, nodes: [{id, type, config, position}], edges: [{from, port, to}]}
 * Condition blocks have two outputs: output_1 = "yes", output_2 = "no"; the others one output ("out").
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

  var ICONS = {
    start: "fa-play",
    run_plugins: "fa-puzzle-piece",
    has_result: "fa-list-check",
    filter: "fa-filter",
    if: "fa-code-branch",
    triage: "fa-shield-virus",
    enrich_iocs: "fa-globe",
    notify: "fa-bell",
  };
  var OPERATOR_LABELS = {
    equals: gettext("equals"), not_equals: gettext("does not equal"), contains: gettext("contains"), regex: gettext("matches regex"),
    gt: gettext("greater than"), lt: gettext("less than"),
    gte: "≥", lte: "≤", eq: "=", neq: "≠",
  };
  var METRIC_LABELS = {
    risk_score: gettext("Risk score"), triage_high_critical: gettext("High/Critical triage findings"),
    malicious_iocs: gettext("Malicious IOCs"), os: gettext("Operating system"),
  };

  function esc(value) {
    return String(value === undefined || value === null ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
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

  function iconClass(type) {
    return Object.prototype.hasOwnProperty.call(ICONS, type) ? ICONS[type] : "fa-square";
  }

  function shortName(plugin) {
    var parts = String(plugin || "").split(".");
    return parts.length > 1 ? parts.slice(-2).join(".") : String(plugin || "");
  }

  function WorkflowEditor(root, data) {
    this.root = root;
    this.editorConfig = data;
    this.blocks = data.blocks;
    this.selected = null;
    this.counter = 1;
    this.editor = new Drawflow(root.querySelector("#drawflow"));
    this.editor.reroute = false;
    this.editor.force_first_input = false;
    this.editor.start();
    this.bind();
    this.load(data.workflow);
    this.setEditable(!!data.can_edit);
    if (data.workflow) {
      // An existing workflow may be wider than the canvas: show all of it now (stylesheets are applied by
      // DOMContentLoaded) and again once fonts and images are in, unless the user has zoomed or panned since
      var self = this;
      this.fit();
      var fitted = { x: this.editor.canvas_x, y: this.editor.canvas_y, zoom: this.editor.zoom };
      var refit = function () {
        var e = self.editor;
        if (e.canvas_x === fitted.x && e.canvas_y === fitted.y && e.zoom === fitted.zoom) self.fit();
      };
      if (document.readyState === "complete") refit();
      else window.addEventListener("load", refit, { once: true });
    }
  }

  WorkflowEditor.prototype.ports = function (type) {
    return (this.blocks[type] || {}).ports || ["out"];
  };

  WorkflowEditor.prototype.summary = function (type, cfg) {
    cfg = cfg || {};
    switch (type) {
      case "start": return gettext("When the playbook is launched");
      case "run_plugins":
        var names = (cfg.plugins || []).map(shortName).join(", ") || gettext("choose plugins");
        return names + (cfg.param_from ? " " + interpolate(gettext("(%(param)s ← filtered values)"), { param: cfg.param_from }, true) : "");
      case "has_result": return interpolate(gettext("%(plugin)s has ≥ %(rows)s row(s)"), { plugin: cfg.plugin ? shortName(cfg.plugin) : gettext("plugin?"), rows: cfg.min_rows === undefined ? 1 : cfg.min_rows }, true);
      case "filter": return (cfg.plugin ? shortName(cfg.plugin) : gettext("plugin?")) + ": " + (cfg.field || gettext("column?")) + " " + (OPERATOR_LABELS[cfg.operator || "equals"] || cfg.operator) + " " + (cfg.value === undefined ? "" : cfg.value);
      case "if": return (METRIC_LABELS[cfg.metric] || gettext("metric?")) + " " + (OPERATOR_LABELS[cfg.operator || "gte"] || "") + " " + (cfg.value === undefined ? "" : cfg.value);
      case "triage": return gettext("Re-evaluate triage and risk score");
      case "enrich_iocs": return gettext("Enrich the dump's indicators");
      case "notify": return cfg.message || gettext("Notify me");
      default: return "";
    }
  };

  WorkflowEditor.prototype.nodeHtml = function (type, cfg) {
    var label = (this.blocks[type] || {}).label || type;
    return '<div class="wf-node"><div class="wf-title"><i class="fa-solid ' + iconClass(type) + '"></i> ' +
      esc(label) + '</div><div class="wf-summary">' + esc(this.summary(type, cfg)) + "</div></div>";
  };

  WorkflowEditor.prototype.addBlock = function (type, x, y, cfg, nid) {
    var ports = this.ports(type);
    var inputs = (this.blocks[type] || {}).inputs === 0 ? 0 : 1;
    var id = nid || this.nextId(type);
    var nodeData = { nid: id, type: type, config: cfg || this.defaults(type) };
    var cls = "wf-" + type.replace("_", "-") + (ports.length > 1 ? " wf-condition" : "");
    return this.editor.addNode(type, inputs, ports.length, x, y, cls, nodeData, this.nodeHtml(type, nodeData.config));
  };

  WorkflowEditor.prototype.nextId = function (type) {
    var used = this.usedIds();
    var id;
    do { id = type + "_" + this.counter++; } while (used[id]);
    return id;
  };

  WorkflowEditor.prototype.usedIds = function () {
    var used = {};
    var nodes = this.editor.export().drawflow.Home.data;
    Object.keys(nodes).forEach(function (k) { used[nodes[k].data.nid] = true; });
    return used;
  };

  WorkflowEditor.prototype.defaults = function (type) {
    var plugins = this.osPlugins();
    switch (type) {
      case "run_plugins": return { plugins: [] };
      case "has_result": return { plugin: plugins[0] || "", min_rows: 1 };
      case "filter": return { plugin: plugins[0] || "", field: "PID", operator: "gt", value: "0" };
      case "if": return { metric: "risk_score", operator: "gte", value: 70 };
      case "notify": return { message: gettext("Workflow step reached") };
      default: return {};
    }
  };

  WorkflowEditor.prototype.osPlugins = function () {
    var os = this.root.querySelector("#wf-os").value;
    return this.editorConfig.plugins_by_os[os] || [];
  };

  WorkflowEditor.prototype.load = function (graph) {
    var self = this;
    this.editor.clear();
    graph = graph || { nodes: [{ id: "start", type: "start", position: { x: 60, y: 160 } }], edges: [] };
    var byNid = {};
    (graph.nodes || []).forEach(function (node, i) {
      var pos = node.position || { x: 60 + 270 * i, y: 160 };
      byNid[node.id] = self.addBlock(node.type, pos.x, pos.y, node.config || {}, String(node.id));
    });
    (graph.edges || []).forEach(function (edge) {
      var src = byNid[edge.from];
      var dst = byNid[edge.to];
      if (!src || !dst) return;
      var type = self.editor.getNodeFromId(src).data.type;
      var index = Math.max(0, self.ports(type).indexOf(edge.port || "out"));
      self.editor.addConnection(src, dst, "output_" + (index + 1), "input_1");
    });
  };

  WorkflowEditor.prototype.toGraph = function () {
    var self = this;
    var data = this.editor.export().drawflow.Home.data;
    var nodes = [];
    var edges = [];
    Object.keys(data).forEach(function (key) {
      var node = data[key];
      var entry = { id: node.data.nid, type: node.data.type, position: { x: Math.round(node.pos_x), y: Math.round(node.pos_y) } };
      if (node.data.config && Object.keys(node.data.config).length) entry.config = node.data.config;
      nodes.push(entry);
      var ports = self.ports(node.data.type);
      Object.keys(node.outputs || {}).forEach(function (out) {
        var port = ports[parseInt(out.replace("output_", ""), 10) - 1] || "out";
        (node.outputs[out].connections || []).forEach(function (conn) {
          edges.push({ from: node.data.nid, port: port, to: data[conn.node].data.nid });
        });
      });
    });
    return { version: 1, nodes: nodes, edges: edges };
  };

  WorkflowEditor.prototype.setEditable = function (editable) {
    this.editable = editable;
    this.editor.editor_mode = editable ? "edit" : "view";
    this.root.classList.toggle("wf-readonly", !editable);
    this.root.querySelectorAll("[data-edit-only]").forEach(function (el) { el.classList.toggle("hidden", !editable); });
    this.root.querySelectorAll("[data-view-only]").forEach(function (el) { el.classList.toggle("hidden", editable); });
    ["#wf-name", "#wf-os", "#wf-description", "#wf-tags"].forEach(function (sel) {
      var el = this.root.querySelector(sel);
      if (el) el.disabled = !editable;
    }, this);
    this.renderPanel();
  };

  // ---------------------------------------------------------------- configuration panel

  WorkflowEditor.prototype.renderPanel = function () {
    var panel = this.root.querySelector("#wf-panel");
    if (!this.selected) {
      panel.innerHTML = '<p class="text-xs text-zinc-500 italic">' +
        gettext("Select a block to configure it. Connect the output of a block to the input of the next one; conditions have a <b>yes</b> and a <b>no</b> output.") +
        "</p>";
      return;
    }
    var node = this.editor.getNodeFromId(this.selected);
    if (!node) { this.selected = null; return this.renderPanel(); }
    var type = node.data.type;
    var cfg = node.data.config || {};
    var dis = this.editable ? "" : " disabled";
    var html = '<div class="space-y-3"><div class="text-xs font-bold text-zinc-800 dark:text-zinc-100"><i class="fa-solid ' +
      iconClass(type) + '"></i> ' + esc((this.blocks[type] || {}).label || type) +
      ' <span class="font-mono font-normal text-zinc-400">' + esc(node.data.nid) + "</span></div>";
    var plugins = this.osPlugins();
    var pluginOptions = function (selected, multiple) {
      return plugins.map(function (p) {
        var isSel = multiple ? (selected || []).indexOf(p) > -1 : selected === p;
        return '<option value="' + esc(p) + '"' + (isSel ? " selected" : "") + ">" + esc(p) + "</option>";
      }).join("");
    };
    var field = function (label, input, help) {
      return '<label class="block"><span class="block mb-1 text-[11px] font-semibold uppercase tracking-wider text-zinc-500">' +
        esc(label) + "</span>" + input + (help ? '<span class="block text-[11px] text-zinc-500 mt-1">' + esc(help) + "</span>" : "") + "</label>";
    };
    var options = function (values, labels, selected) {
      return values.map(function (v) {
        return '<option value="' + esc(v) + '"' + (String(v) === String(selected) ? " selected" : "") + ">" + esc(labels[v] || v) + "</option>";
      }).join("");
    };
    var cls = 'class="w-full text-xs rounded-lg border-zinc-300 dark:border-zinc-600 dark:bg-zinc-900 dark:text-zinc-100"';

    if (type === "run_plugins") {
      html += field(gettext("Plugins"), '<select multiple size="8" data-cfg="plugins" ' + cls + dis + ">" + pluginOptions(cfg.plugins, true) + "</select>",
        gettext("Ctrl/Cmd-click to pick several. The next block runs when all of them have finished."));
      html += field(gettext("Parameter from filtered values"), '<input data-cfg="param_from" placeholder="' + esc(gettext("e.g. pid")) + '" value="' + esc(cfg.param_from || "") + '" ' + cls + dis + ">",
        gettext("Passes the values kept by an earlier Filter block as this plugin parameter (re-runs the plugins)."));
      html += '<label class="inline-flex items-center gap-2 text-xs"><input type="checkbox" data-cfg="force"' + (cfg.force ? " checked" : "") + dis + "> " + esc(gettext("Re-run completed plugins")) + "</label>";
    } else if (type === "has_result" || type === "filter") {
      html += field(gettext("Plugin"), '<select data-cfg="plugin" ' + cls + dis + ">" + pluginOptions(cfg.plugin, false) + "</select>",
        gettext("If the plugin is still running, the block waits for it."));
      if (type === "has_result") {
        html += field(gettext("Minimum rows"), '<input type="number" min="0" data-cfg="min_rows" value="' + esc(cfg.min_rows === undefined ? 1 : cfg.min_rows) + '" ' + cls + dis + ">");
      } else {
        html += field(gettext("Column"), '<input data-cfg="field" value="' + esc(cfg.field || "") + '" placeholder="' + esc(gettext("e.g. PID, Process")) + '" ' + cls + dis + ">");
        html += field(gettext("Operator"), "<select data-cfg=\"operator\" " + cls + dis + ">" + options(this.editorConfig.filter_operators, OPERATOR_LABELS, cfg.operator || "equals") + "</select>");
        html += field(gettext("Value"), '<input data-cfg="value" value="' + esc(cfg.value === undefined ? "" : cfg.value) + '" ' + cls + dis + ">",
          gettext("Yes when at least one row matches; its distinct column values (max 20) go to the next blocks."));
      }
    } else if (type === "if") {
      html += field(gettext("Compare"), "<select data-cfg=\"metric\" " + cls + dis + ">" + options(this.editorConfig.if_metrics, METRIC_LABELS, cfg.metric) + "</select>");
      html += field(gettext("Operator"), "<select data-cfg=\"operator\" " + cls + dis + ">" + options(this.editorConfig.if_operators, OPERATOR_LABELS, cfg.operator || "gte") + "</select>");
      html += field(gettext("Value"), '<input data-cfg="value" value="' + esc(cfg.value === undefined ? "" : cfg.value) + '" ' + cls + dis + ">");
    } else if (type === "notify") {
      html += field(gettext("Message"), '<input data-cfg="message" maxlength="300" value="' + esc(cfg.message || "") + '" ' + cls + dis + ">",
        gettext("Sent to whoever launched the playbook, with the filtered values if any."));
    } else {
      html += '<p class="text-xs text-zinc-500">' + esc(this.summary(type, cfg)) + ". " + esc(gettext("No settings.")) + "</p>";
    }
    if (this.editable && type !== "start") {
      html += '<button type="button" data-action="delete-node" class="px-2.5 py-1.5 text-xs font-semibold rounded-lg bg-rose-50 dark:bg-rose-950/40 text-rose-600">' +
        '<i class="fa-solid fa-trash"></i> ' + esc(gettext("Remove block")) + "</button>";
    }
    panel.innerHTML = html + "</div>";
  };

  WorkflowEditor.prototype.readPanel = function () {
    if (!this.selected) return;
    var node = this.editor.getNodeFromId(this.selected);
    var cfg = Object.assign({}, node.data.config || {});
    this.root.querySelectorAll("#wf-panel [data-cfg]").forEach(function (el) {
      var key = el.getAttribute("data-cfg");
      if (el.multiple) cfg[key] = Array.prototype.filter.call(el.options, function (o) { return o.selected; }).map(function (o) { return o.value; });
      else if (el.type === "checkbox") cfg[key] = el.checked;
      else if (el.type === "number") cfg[key] = el.value === "" ? 0 : Number(el.value);
      else cfg[key] = el.value;
      if (key === "param_from" && !cfg[key]) delete cfg[key];
      if (key === "force" && !cfg[key]) delete cfg[key];
    });
    node.data.config = cfg;
    this.editor.updateNodeDataFromId(this.selected, node.data);
    var summary = this.root.querySelector("#node-" + this.selected + " .wf-summary");
    if (summary) summary.textContent = this.summary(node.data.type, cfg);
  };

  // ---------------------------------------------------------------- events, validation, saving

  WorkflowEditor.prototype.bind = function () {
    var self = this;
    var root = this.root;
    this.editor.on("nodeSelected", function (id) { self.selected = id; self.renderPanel(); });
    this.editor.on("nodeUnselected", function () { self.selected = null; self.renderPanel(); });
    this.editor.on("nodeRemoved", function (id) { if (String(self.selected) === String(id)) { self.selected = null; self.renderPanel(); } });

    root.querySelector("#wf-panel").addEventListener("input", function () { self.readPanel(); });
    root.querySelector("#wf-panel").addEventListener("change", function () { self.readPanel(); });
    root.querySelector("#wf-panel").addEventListener("click", function (e) {
      if (e.target.closest('[data-action="delete-node"]') && self.selected) {
        self.editor.removeNodeId("node-" + self.selected);
      }
    });

    root.querySelectorAll("[data-block]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (!self.editable) return;
        var canvas = root.querySelector("#drawflow").getBoundingClientRect();
        var zoom = self.editor.zoom || 1;
        var count = Object.keys((self.editor.drawflow.drawflow.Home || {}).data || {}).length;
        var offset = (count % 6) * 28;
        // The canvas scales around its centre: the visible centre is at (W/2 - canvas_x/zoom, H/2 - canvas_y/zoom)
        var x = canvas.width / 2 - self.editor.canvas_x / zoom - 90 + offset;
        var y = canvas.height / 2 - self.editor.canvas_y / zoom - 40 + offset;
        self.addBlock(btn.getAttribute("data-block"), x, y);
      });
      btn.addEventListener("dragstart", function (e) { e.dataTransfer.setData("text/plain", btn.getAttribute("data-block")); });
    });
    var canvasEl = root.querySelector("#drawflow");
    canvasEl.addEventListener("dragover", function (e) { e.preventDefault(); });
    canvasEl.addEventListener("drop", function (e) {
      e.preventDefault();
      var type = e.dataTransfer.getData("text/plain");
      if (!self.editable || !self.blocks[type]) return;
      var pre = self.editor.precanvas;
      var zoom = self.editor.zoom || 1;
      var rect = pre.getBoundingClientRect();
      self.addBlock(type, (e.clientX - rect.x) / zoom, (e.clientY - rect.y) / zoom);
    });

    root.querySelector("#wf-os").addEventListener("change", function () { self.renderPanel(); });
    root.querySelector("#wf-validate").addEventListener("click", function () { self.validate(); });
    var save = root.querySelector("#wf-save");
    if (save) save.addEventListener("click", function () { self.save(); });
    var dup = root.querySelector("#wf-duplicate");
    if (dup) dup.addEventListener("click", function () {
      self.editorConfig.playbook_id = null;
      root.querySelector("#wf-name").value = (root.querySelector("#wf-name").value || gettext("Workflow")) + " " + gettext("(copy)");
      self.setEditable(true);
    });
    root.querySelector("#wf-zoom-in").addEventListener("click", function () { self.editor.zoom_in(); });
    root.querySelector("#wf-zoom-out").addEventListener("click", function () { self.editor.zoom_out(); });
    root.querySelector("#wf-zoom-reset").addEventListener("click", function () { self.fit(); });
  };

  /*
   * Zoom and pan so every node is visible and centred. Drawflow draws the canvas (.drawflow) with
   * `translate(canvas_x, canvas_y) scale(zoom)` around its centre, so a node point p lands on screen at
   * W/2 + zoom * (p - W/2) + canvas_x: centring the nodes' bounding box gives canvas_x = zoom * (W/2 - mid).
   */
  WorkflowEditor.prototype.fit = function () {
    var editor = this.editor;
    var container = editor.container;
    var nodes = editor.precanvas.querySelectorAll(".drawflow-node");
    var width = container.clientWidth;
    var height = container.clientHeight;
    if (!nodes.length || !width || !height) {
      editor.zoom_reset();
      return;
    }
    var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    Array.prototype.forEach.call(nodes, function (node) {
      minX = Math.min(minX, node.offsetLeft);
      minY = Math.min(minY, node.offsetTop);
      maxX = Math.max(maxX, node.offsetLeft + node.offsetWidth);
      maxY = Math.max(maxY, node.offsetTop + node.offsetHeight);
    });
    var pad = 40;
    var zoom = Math.min(1, (width - 2 * pad) / Math.max(1, maxX - minX), (height - 2 * pad) / Math.max(1, maxY - minY));
    zoom = Math.max(0.2, Math.round(zoom * 100) / 100);
    // Let the - button go on from a fitted zoom below Drawflow's default minimum
    editor.zoom_min = Math.min(0.5, zoom);
    editor.zoom = zoom;
    editor.zoom_last_value = zoom;
    editor.canvas_x = zoom * (width / 2 - (minX + maxX) / 2);
    editor.canvas_y = zoom * (height / 2 - (minY + maxY) / 2);
    editor.precanvas.style.transform = "translate(" + editor.canvas_x + "px, " + editor.canvas_y + "px) scale(" + zoom + ")";
    editor.dispatch("zoom", zoom);
  };

  WorkflowEditor.prototype.csrf = function () {
    var input = document.querySelector("[name=csrfmiddlewaretoken]");
    return input ? input.value : "";
  };

  WorkflowEditor.prototype.showErrors = function (errors, ok) {
    var box = this.root.querySelector("#wf-errors");
    if (!errors || !errors.length) {
      box.className = "text-xs rounded-lg p-2.5 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300";
      box.textContent = ok || gettext("The workflow is valid.");
      return;
    }
    box.className = "text-xs rounded-lg p-2.5 bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300";
    box.textContent = "";
    var list = document.createElement("ul");
    list.className = "list-disc ps-4 space-y-0.5";
    errors.forEach(function (e) {
      var li = document.createElement("li");
      li.textContent = String(e == null ? "" : e);
      list.appendChild(li);
    });
    box.appendChild(list);
  };

  WorkflowEditor.prototype.request = function (method, url, body) {
    return fetch(url, {
      method: method,
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRFToken": this.csrf() },
      body: body ? JSON.stringify(body) : undefined,
    }).then(function (resp) {
      return resp.json().catch(function () { return {}; }).then(function (json) { return { ok: resp.ok, json: json }; });
    });
  };

  WorkflowEditor.prototype.validate = function () {
    var self = this;
    return this.request("POST", "/api/playbooks/workflow/validate", {
      operating_system: this.root.querySelector("#wf-os").value,
      workflow: this.toGraph(),
    }).then(function (res) {
      self.showErrors(res.json.errors || [gettext("Validation failed.")]);
      return res.ok && res.json.errors && !res.json.errors.length;
    }).catch(function () {
      self.showErrors([gettext("Validation request failed.")]);
      return false;
    });
  };

  WorkflowEditor.prototype.save = function () {
    var self = this;
    var root = this.root;
    var name = root.querySelector("#wf-name").value.trim();
    if (!name) { this.showErrors([gettext("Give the playbook a name.")]); return; }
    var tags = root.querySelector("#wf-tags").value.split(",").map(function (t) { return t.trim(); }).filter(Boolean);
    var body = {
      name: name,
      operating_system: root.querySelector("#wf-os").value,
      description: root.querySelector("#wf-description").value,
      tags: tags,
      workflow: this.toGraph(),
    };
    var id = this.editorConfig.playbook_id;
    var call = id ? this.request("PUT", "/api/playbooks/" + encodeURIComponent(id), body)
      : this.request("POST", "/api/playbooks/", Object.assign({ plugin_names: [], icon: "fa-diagram-project", color: "indigo" }, body));
    call.then(function (res) {
      if (!res.ok) { self.showErrors([res.json.errors || res.json.detail || gettext("Save failed.")]); return; }
      self.showErrors([], gettext("Saved."));
      if (!id && res.json.id) {
        var nextUrl = safeInternalUrl(
          (root.getAttribute("data-editor-url") || "").replace("__ID__", encodeURIComponent(res.json.id)),
          ""
        );
        if (nextUrl) window.location.assign(nextUrl);
      }
    }).catch(function () {
      self.showErrors([gettext("Save request failed.")]);
    });
  };

  window.OrochiWorkflowEditor = WorkflowEditor;
  document.addEventListener("DOMContentLoaded", function () {
    var root = document.getElementById("workflow-editor");
    var dataEl = document.getElementById("workflow-editor-data");
    if (root && dataEl && window.Drawflow) {
      try {
        window.orochiWorkflowEditor = new WorkflowEditor(root, JSON.parse(dataEl.textContent || "{}"));
      } catch (e) {
        /* ignore malformed bootstrap JSON */
      }
    }
  });
})();
