/**
 * CSRF protection for ZORBOX
 * Handles CSRF token generation and validation
 */

const CSRF_API_BASE = "http://localhost:8000/api";

class CSRFProtection {
  constructor() {
    this.token = null;
    this.tokenName = "X-CSRF-Token";
    this.tokenHeader = "X-CSRF-Token";
  }

  // Get CSRF token from meta tag or generate new one
  getToken() {
    if (this.token) {
      return this.token;
    }

    // Try to get from meta tag
    const metaTag = document.querySelector('meta[name="csrf-token"]');
    if (metaTag) {
      this.token = metaTag.getAttribute("content");
      return this.token;
    }

    // Generate a simple token (in production, this should come from server)
    this.token = this.generateToken();
    return this.token;
  }

  // Generate a simple CSRF token
  generateToken() {
    const array = new Uint8Array(32);
    crypto.getRandomValues(array);
    return Array.from(array, (byte) => byte.toString(16).padStart(2, "0")).join(
      "",
    );
  }

  // Set CSRF token
  setToken(token) {
    this.token = token;

    // Update meta tag if exists
    let metaTag = document.querySelector('meta[name="csrf-token"]');
    if (!metaTag) {
      metaTag = document.createElement("meta");
      metaTag.name = "csrf-token";
      document.head.appendChild(metaTag);
    }
    metaTag.setAttribute("content", token);
  }

  // Add CSRF token to headers
  addTokenToHeaders(headers = {}) {
    const token = this.getToken();
    if (token) {
      headers[this.tokenHeader] = token;
    }
    return headers;
  }

  // Add CSRF token to form data
  addTokenToFormData(formData) {
    const token = this.getToken();
    if (token) {
      formData.append("csrf_token", token);
    }
    return formData;
  }

  // Validate CSRF token (client-side basic check)
  validateToken(token) {
    const currentToken = this.getToken();
    return currentToken && currentToken === token;
  }

  // Initialize CSRF protection
  async initialize() {
    try {
      // Try to get token from server
      const response = await fetch(`${CSRF_API_BASE}/csrf-token`, {
        method: "GET",
        credentials: "include",
      });

      if (response.ok) {
        const data = await response.json();
        if (data.token) {
          this.setToken(data.token);
          return;
        }
      }
    } catch (error) {
      // If server doesn't provide CSRF token endpoint, generate client-side
      if (window.DEBUG_MODE) {
        debugLog.warn(
          "CSRF token endpoint not available, using client-side token",
        );
      }
    }

    // Fallback: generate client-side token
    this.setToken(this.generateToken());
  }
}

// Create global CSRF protection instance
const csrfProtection = new CSRFProtection();

// Initialize on page load
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () =>
    csrfProtection.initialize(),
  );
} else {
  csrfProtection.initialize();
}

// Export for module systems
if (typeof module !== "undefined" && module.exports) {
  module.exports = { CSRFProtection, csrfProtection };
}
