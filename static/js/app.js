// Dismissible flash notifications
document.querySelectorAll('.alert').forEach((alert) => {
  const close = alert.querySelector('.alert-close');
  const dismiss = () => {
    alert.classList.add('is-hiding');
    window.setTimeout(() => alert.remove(), 250);
  };
  close?.addEventListener('click', dismiss);
  window.setTimeout(dismiss, 5200);
});

// Mobile navigation
const menuToggle = document.querySelector('.menu-toggle');
const mainNav = document.querySelector('.main-nav');
menuToggle?.addEventListener('click', () => {
  const expanded = menuToggle.getAttribute('aria-expanded') === 'true';
  menuToggle.setAttribute('aria-expanded', String(!expanded));
  mainNav?.classList.toggle('is-open', !expanded);
});

// Normalize MAC address input
const macInput = document.getElementById('macInput');
macInput?.addEventListener('input', () => {
  macInput.value = macInput.value.toUpperCase();
});

// Admin table search
const tableSearch = document.getElementById('tableSearch');
tableSearch?.addEventListener('input', (event) => {
  const query = event.target.value.toLowerCase().trim();
  document.querySelectorAll('#deviceTable tbody tr').forEach((row) => {
    row.hidden = !row.innerText.toLowerCase().includes(query);
  });
});
