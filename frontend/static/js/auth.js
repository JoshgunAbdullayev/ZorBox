/**
 * Authentication and token management for ZORBOX
 * Centralized token management service
 */

const AUTH_API_BASE = "http://localhost:8000/api";

class AuthService {
  constructor() {
    this.TOKEN_KEY = "auth_token";
    this.REMEMBER_KEY = "remember_me";
    this.COOKIE_NAME = "auth_token";
    this.tokenRefreshInterval = null;
  }

  // Get token from localStorage (primary source)
  getToken() {
    try {
      return localStorage.getItem(this.TOKEN_KEY);
    } catch (e) {
      console.warn("localStorage access failed:", e);
      return null;
    }
  }

  // Set token in localStorage
  setToken(token, remember = false) {
    try {
      localStorage.setItem(this.TOKEN_KEY, token);
      if (remember) {
        localStorage.setItem(this.REMEMBER_KEY, "true");
      }
      // Also set cookie for server-side access
      this.setCookie(this.COOKIE_NAME, token, remember ? 30 : 1);
    } catch (e) {
      console.error("Failed to store token:", e);
      throw new Error("Failed to store authentication token");
    }
  }

  // Remove token from all storage
  clearToken() {
    try {
      localStorage.removeItem(this.TOKEN_KEY);
      localStorage.removeItem(this.REMEMBER_KEY);
      this.deleteCookie(this.COOKIE_NAME);
    } catch (e) {
      console.warn("Failed to clear token:", e);
    }
  }

  // Check if user is authenticated
  isAuthenticated() {
    return !!this.getToken();
  }

  // Get remember me preference
  getRememberMe() {
    try {
      return localStorage.getItem(this.REMEMBER_KEY) === "true";
    } catch (e) {
      return false;
    }
  }

  // Set cookie helper
  setCookie(name, value, days) {
    const expires = new Date();
    expires.setTime(expires.getTime() + days * 24 * 60 * 60 * 1000);
    document.cookie = `${name}=${value};expires=${expires.toUTCString()};path=/;SameSite=Lax`;
  }

  // Delete cookie helper
  deleteCookie(name) {
    document.cookie = `${name}=;expires=Thu, 01 Jan 1970 00:00:00 UTC;path=/;`;
  }

  // Get auth headers for API requests
  getAuthHeaders(includeContentType = false) {
    const headers = {};
    const token = this.getToken();

    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }

    if (includeContentType) {
      headers["Content-Type"] = "application/json";
    }

    return headers;
  }

  // Verify token with server
  async verifyToken() {
    const token = this.getToken();
    if (!token) {
      return false;
    }

    try {
      const response = await fetch(`${AUTH_API_BASE}/auth/verify`, {
        method: "GET",
        headers: this.getAuthHeaders(),
      });
      return response.ok;
    } catch (error) {
      console.warn("Token verification failed:", error);
      return false;
    }
  }

  // Token refresh mechanism (if needed)
  startTokenRefresh() {
    // Clear existing interval
    if (this.tokenRefreshInterval) {
      clearInterval(this.tokenRefreshInterval);
    }

    // Refresh token every 25 minutes (if token expires in 30 days)
    this.tokenRefreshInterval = setInterval(
      async () => {
        const isValid = await this.verifyToken();
        if (!isValid) {
          this.clearToken();
          this.stopTokenRefresh();
          // Redirect to login if token is invalid
          if (window.location.pathname !== "/login.html") {
            window.location.replace("login.html");
          }
        }
      },
      25 * 60 * 1000,
    ); // 25 minutes
  }

  // Stop token refresh
  stopTokenRefresh() {
    if (this.tokenRefreshInterval) {
      clearInterval(this.tokenRefreshInterval);
      this.tokenRefreshInterval = null;
    }
  }

  // Logout
  async logout() {
    const token = this.getToken();

    // Try to call logout API (non-blocking)
    if (token) {
      try {
        fetch(`${AUTH_API_BASE}/auth/logout`, {
          method: "POST",
          headers: this.getAuthHeaders(),
        }).catch(() => {
          // Ignore errors - logout should proceed anyway
        });
      } catch (e) {
        // Ignore errors
      }
    }

    // Clear token and stop refresh
    this.clearToken();
    this.stopTokenRefresh();

    // Redirect to login
    window.location.replace("login.html");
  }
}

// Create global auth service instance
const authService = new AuthService();

// Export for module systems
if (typeof module !== "undefined" && module.exports) {
  module.exports = { AuthService, authService };
}
