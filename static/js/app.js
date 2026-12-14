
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

  // Manual entry is a first-class path, not a failure state. It unlocks
  // whenever the agent cannot confirm this device.
  const setManualMode = (enabled, placeholder) => {
    macInput.readOnly = !enabled;
    macInput.placeholder = placeholder;

    if (enabled) {
      macInput.value = macInput.value || "";
    }
  };

  const updateDetection = (detected, message, manualMode) => {
    isDetected = detected;

    detectionStatus.textContent = message;

    if (manualMode) {
      setManualMode(true, "AA:BB:CC:11:22:33");
    } else {
      setManualMode(false, "Detecting your device...");
    }

    if (registerSubmit) {
      registerSubmit.disabled = false;
    }
  };

  const detectDevice = async () => {
    if (isChecking || !detectUrl) return;

    // Never fight the user while they are typing a manual MAC address.
    if (macInput.readOnly === false && macInput.value) {
      return;
    }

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
          `Device detected successfully. IP: ${data.ip_address}`,
          false
        );
      } else {
        const reason =
          (data.detection && data.detection.reason) ||
          "Automatic detection is not available.";

        updateDetection(
          false,
          `${reason} Enter your MAC address manually.`,
          true
        );
      }
    } catch (error) {
      updateDetection(
        false,
        "Unable to reach the MallNet server. Enter your MAC address manually.",
        true
      );

      console.error("[MallNet] MAC detection error:", error);
    } finally {
      isChecking = false;
    }
  };

  registerForm.addEventListener("submit", (event) => {
    const value = macInput.value.trim().toUpperCase();
    const valid = /^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$/.test(value);

    if (!valid) {
      event.preventDefault();
      macInput.value = value;

      updateDetection(
        false,
        "Enter a valid MAC address, for example AA:BB:CC:11:22:33.",
        true
      );
    }
  });

  detectDevice();
  detectionTimer = window.setInterval(detectDevice, 3000);
}


// ==========================================
// NORMALIZE MAC ADDRESS INPUT
// ==========================================

if (macInput) {
  macInput.addEventListener("input", () => {
    const cleaned = macInput.value
      .toUpperCase()
      .replace(/[^0-9A-F:]/g, "");

    if (cleaned !== macInput.value) {
      macInput.value = cleaned;
    }
  });

  macInput.addEventListener("blur", () => {
    let value = macInput.value.trim().toUpperCase().replace(/-/g, ":");

    // Accept a bare 12-character MAC and insert separators.
    if (/^[0-9A-F]{12}$/.test(value)) {
      value = value.match(/.{2}/g).join(":");
    }

    macInput.value = value;
  });
}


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
