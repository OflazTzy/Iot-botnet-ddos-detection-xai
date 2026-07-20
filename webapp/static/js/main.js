// Main JavaScript for DDoS Detection Web App
console.log("🚀 DDoS Detection System Loaded");

// Smooth scroll
document.querySelectorAll('a[href^="#"]').forEach((anchor) => {
  anchor.addEventListener("click", function (e) {
    e.preventDefault();
    const target = document.querySelector(this.getAttribute("href"));
    if (target) {
      target.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    }
  });
});

// Add animation on scroll
const observerOptions = {
  threshold: 0.1,
  rootMargin: "0px 0px -50px 0px",
};

const observer = new IntersectionObserver((entries) => {
  entries.forEach((entry) => {
    if (entry.isIntersecting) {
      entry.target.style.opacity = "1";
      entry.target.style.transform = "translateY(0)";
    }
  });
}, observerOptions);

// Observe elements that should animate
document.addEventListener("DOMContentLoaded", () => {
  const animateElements = document.querySelectorAll(
    ".feature-card, .stat-card, .summary-card",
  );
  animateElements.forEach((el) => {
    el.style.opacity = "0";
    el.style.transform = "translateY(30px)";
    el.style.transition = "all 0.6s ease-out";
    observer.observe(el);
  });
});

// Utility functions
function formatNumber(num) {
  return new Intl.NumberFormat("id-ID").format(num);
}

function formatPercentage(num) {
  return (num * 100).toFixed(2) + "%";
}

// Console welcome message
console.log(
  "%c DDoS Detection System ",
  "background: #00D9FF; color: #0a192f; font-size: 20px; font-weight: bold; padding: 10px;",
);
console.log(
  "%c Powered by Random Forest & SHAP ",
  "background: #b19cd9; color: white; font-size: 14px; padding: 5px;",
);
