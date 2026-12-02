// Prevent FOUC: apply the stored/preferred colour theme before the first paint (loaded in <head>)
(function () {
  var stored = null;
  try { stored = localStorage.getItem("color-theme"); } catch (e) {}
  var isDark = stored === "dark" || (!stored && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", isDark);
  var meta = document.querySelector('meta[name="color-scheme"]');
  if (meta && stored) meta.content = isDark ? "dark" : "light";
})();
