// Digital Certificate Platform - small UI enhancements

document.addEventListener("DOMContentLoaded", function () {
  // Auto-dismiss flash messages after 5 seconds
  document.querySelectorAll(".flash").forEach(function (el) {
    setTimeout(function () {
      el.style.transition = "opacity .4s";
      el.style.opacity = "0";
      setTimeout(function () { el.remove(); }, 400);
    }, 5000);
  });

  // Close modal when clicking outside its panel
  var modal = document.getElementById("revokeModal");
  if (modal) {
    modal.addEventListener("click", function (e) {
      if (e.target === modal) modal.style.display = "none";
    });
  }

  // Dark mode toggle
  var toggleBtn = document.getElementById("themeToggle");
  function currentTheme() {
    return document.documentElement.getAttribute("data-theme") || "light";
  }
  function setToggleIcon() {
    if (toggleBtn) toggleBtn.textContent = currentTheme() === "dark" ? "☀️" : "🌙";
  }
  setToggleIcon();
  if (toggleBtn) {
    toggleBtn.addEventListener("click", function () {
      var next = currentTheme() === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("dcp-theme", next);
      setToggleIcon();
    });
  }

  // Animated counters for the homepage stats (elements with .num[data-count])
  document.querySelectorAll(".num[data-count]").forEach(function (el) {
    var target = parseInt(el.getAttribute("data-count"), 10) || 0;
    var duration = 900;
    var start = null;
    function step(ts) {
      if (!start) start = ts;
      var progress = Math.min((ts - start) / duration, 1);
      el.textContent = Math.floor(progress * target);
      if (progress < 1) requestAnimationFrame(step);
      else el.textContent = target;
    }
    requestAnimationFrame(step);
  });
});
