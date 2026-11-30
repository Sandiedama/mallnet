
// ==========================================
// DISMISSIBLE FLASH NOTIFICATIONS
// ==========================================

document.querySelectorAll(".alert").forEach((alert) => {
  const close = alert.querySelector(".alert-close");

  const dismiss = () => {
    alert.classList.add("is-hiding");
    window.setTimeout(() => alert.remove(), 250);
  };

  close?.addEventListener("click", dismiss);
  window.setTimeout(dismiss, 5200);
});


// ==========================================
// MOBILE NAVIGATION
// ==========================================

const menuToggle = document.querySelector(".menu-toggle");
const mainNav = document.querySelector(".main-nav");

menuToggle?.addEventListener("click", () => {
  const expanded = menuToggle.getAttribute("aria-expanded") === "true";

  menuToggle.setAttribute("aria-expanded", String(!expanded));
  mainNav?.classList.toggle("is-open", !expanded);
});


// ==========================================
// MAC ADDRESS DETECTION
// ==========================================

const registerForm = document.getElementById("registerForm");
const macInput = document.getElementById("macInput");
const detectionStatus = document.getElementById("macDetectionStatus");
const registerSubmit = document.getElementById("registerSubmit");

if (registerForm && macInput && detectionStatus) {
  const detectUrl = registerForm.dataset.detectUrl;
  let detectionTimer = null;
  let isDetected = false;
  let isChecking = false;

  const updateDetection = (detected, message) => {
    isDetected = detected;

    detectionStatus.textContent = message;

    if (registerSubmit) {
      registerSubmit.disabled = !detected;
    }
  };

  const detectDevice = async () => {
    if (isChecking || !detectUrl) return;

    isChecking = true;

    try {
      const response = await fetch(detectUrl, {
        method: "GET",
        cache: "no-store",
        headers: {
          "Accept": "application/json"
        }
      });

      if (!response.ok) {
        throw new Error(`Detection request failed: ${response.status}`);
      }

      const data = await response.json();

      if (data.detected && data.mac_address) {
        macInput.value = data.mac_address.toUpperCase();

        updateDetection(
          true,
          `Device detected successfully. IP: ${data.ip_address}`
        );
      } else {
        macInput.value = "";

        updateDetection(
          false,
          "Device not detected yet. Make sure you are connected to MallNet Wi-Fi."
        );
      }
    } catch (error) {
      macInput.value = "";

      updateDetection(
        false,
        "Unable to contact MallNet server. Retrying..."
      );

      console.error("[MallNet] MAC detection error:", error);
    } finally {
      isChecking = false;
    }
  };

  registerForm.addEventListener("submit", (event) => {
    if (!isDetected || !macInput.value) {
      event.preventDefault();
      updateDetection(
        false,
        "Your device must be detected before registration."
      );
    }
  });

  detectDevice();
  detectionTimer = window.setInterval(detectDevice, 3000);
}


// ==========================================
// NORMALIZE MAC ADDRESS INPUT
// ==========================================

macInput?.addEventListener("input", () => {
  macInput.value = macInput.value.toUpperCase();
});


// ==========================================
// ADMIN TABLE SEARCH
// ==========================================

const tableSearch = document.getElementById("tableSearch");

tableSearch?.addEventListener("input", (event) => {
  const query = event.target.value.toLowerCase().trim();

  document.querySelectorAll("#deviceTable tbody tr").forEach((row) => {
    row.hidden = !row.innerText.toLowerCase().includes(query);
  });
});
