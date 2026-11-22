document.querySelectorAll('.alert').forEach(el => {
  setTimeout(() => { el.style.opacity = '0'; el.style.transform = 'translateY(-5px)'; }, 4500);
});
const macInput = document.getElementById('macInput');
if (macInput) {
  macInput.addEventListener('input', () => {
    macInput.value = macInput.value.toUpperCase();
  });
}
