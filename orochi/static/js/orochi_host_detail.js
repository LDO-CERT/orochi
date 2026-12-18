// Host page: risk chart (data from json_script) and the "compare two dumps" form
(function () {
  var gettext = typeof window.gettext === "function" ? window.gettext : function (s) { return s; };
  var form = document.getElementById("host-diff-form");
  if (form) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var a = form.elements.a.value;
      var b = form.elements.b.value;
      if (a && b && a !== b) {
        window.location = form.dataset.diffUrl
          .replace("AAA", encodeURIComponent(a))
          .replace("BBB", encodeURIComponent(b));
      }
    });
  }

  var dataEl = document.getElementById("host-risk-data");
  if (!dataEl || typeof Plotly === "undefined") return;
  var data = JSON.parse(dataEl.textContent);
  var dark = document.documentElement.classList.contains("dark");
  Plotly.newPlot("host-risk-chart", [{
    x: data.x, y: data.y, text: data.text, mode: "lines+markers", type: "scatter",
    hovertemplate: "%{text}<br>" + gettext("Risk") + " %{y}<extra></extra>", line: { color: "#2563eb" }
  }], {
    margin: { l: 40, r: 10, t: 10, b: 40 },
    paper_bgcolor: "rgba(0,0,0,0)", plot_bgcolor: "rgba(0,0,0,0)",
    font: { color: dark ? "#d4d4d8" : "#3f3f46", size: 11 },
    yaxis: { title: gettext("Risk score"), rangemode: "tozero", gridcolor: dark ? "#3f3f46" : "#e4e4d7" },
    xaxis: { gridcolor: dark ? "#3f3f46" : "#e4e4e7" }
  }, { displayModeBar: false, responsive: true });
})();
