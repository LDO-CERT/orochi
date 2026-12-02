// Watchlists page: show the fields of the selected kind only
(function () {
  var kind = document.getElementById("id_kind");
  if (!kind) return;
  function sync() {
    var yara = kind.value === "yara";
    document.querySelector('[data-field="query"]').classList.toggle("hidden", yara);
    ["yara_source", "custom_rule"].forEach(function (name) {
      document.querySelector('[data-field="' + name + '"]').classList.toggle("hidden", !yara);
    });
  }
  kind.addEventListener("change", sync);
  sync();
})();
