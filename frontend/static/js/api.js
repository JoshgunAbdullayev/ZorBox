/**
 * API client for ZORBOX
 * Centralized API calls with error handling
 */

class ApiClient {
  constructor() {
    this.baseURL = "http://localhost:8000/api";
    this.timeout = 30000; // 30 seconds
  }

  // Create fetch request with timeout
  async fetchWithTimeout(url, options = {}) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);

    try {
      const response = await fetch(url, {
        ...options,
        signal: controller.signal,
      });
      clearTimeout(timeoutId);
      return response;
    } catch (error) {
      clearTimeout(timeoutId);
      if (error.name === "AbortError") {
        throw new Error("Request timeout. Please try again.");
      }
      throw error;
    }
  }

  // Handle API response
  async handleResponse(response) {
    const contentType = response.headers.get("content-type");

    if (!response.ok) {
      let errorMessage = `Request failed with status ${response.status}`;

      try {
        if (contentType && contentType.includes("application/json")) {
          const error = await response.json();
          errorMessage = error.detail || error.message || errorMessage;
        } else {
          const text = await response.text();
          if (text) {
            errorMessage = text.substring(0, 200); // Limit error message length
          }
        }
      } catch (e) {
        // Use default error message
      }

      const error = new Error(errorMessage);
      error.status = response.status;
      error.response = response;
      throw error;
    }

    if (contentType && contentType.includes("application/json")) {
      return await response.json();
    }

    return await response.text();
  }

  // Make API request
  async request(endpoint, options = {}) {
    const url = `${this.baseURL}${endpoint}`;

    // Get auth headers
    const authHeaders = authService.getAuthHeaders();

    // Get CSRF token headers
    let csrfHeaders = {};
    if (typeof csrfProtection !== "undefined") {
      csrfHeaders = csrfProtection.addTokenToHeaders({});
    }

    const defaultOptions = {
      headers: {
        ...authHeaders,
        ...csrfHeaders,
        ...options.headers,
      },
    };

    // Merge options
    const requestOptions = {
      ...defaultOptions,
      ...options,
      headers: {
        ...defaultOptions.headers,
        ...options.headers,
      },
    };

    try {
      const response = await this.fetchWithTimeout(url, requestOptions);
      return await this.handleResponse(response);
    } catch (error) {
      // Handle network errors
      if (error.name === "TypeError" && error.message.includes("fetch")) {
        throw new Error("Network error. Please check your connection.");
      }
      throw error;
    }
  }

  // GET request
  async get(endpoint, options = {}) {
    return this.request(endpoint, {
      ...options,
      method: "GET",
    });
  }

  // POST request
  async post(endpoint, data = null, options = {}) {
    const requestOptions = {
      ...options,
      method: "POST",
    };

    if (data instanceof FormData) {
      requestOptions.body = data;
    } else if (data) {
      requestOptions.body = JSON.stringify(data);
      requestOptions.headers = {
        ...requestOptions.headers,
        "Content-Type": "application/json",
      };
    }

    return this.request(endpoint, requestOptions);
  }

  // PUT request
  async put(endpoint, data = null, options = {}) {
    const requestOptions = {
      ...options,
      method: "PUT",
    };

    if (data instanceof FormData) {
      requestOptions.body = data;
    } else if (data) {
      requestOptions.body = JSON.stringify(data);
      requestOptions.headers = {
        ...requestOptions.headers,
        "Content-Type": "application/json",
      };
    }

    return this.request(endpoint, requestOptions);
  }

  // DELETE request
  async delete(endpoint, options = {}) {
    return this.request(endpoint, {
      ...options,
      method: "DELETE",
    });
  }

  // Upload file
  async uploadFile(file, password = null, analysisMode = "standard") {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("analysis_mode", analysisMode);
    if (password) {
      formData.append("password", password);
    }

    // Add CSRF token to form data
    if (typeof csrfProtection !== "undefined") {
      csrfProtection.addTokenToFormData(formData);
    }

    return this.post("/upload", formData);
  }

  // Analyze URL
  async analyzeUrl(url, password = null, analysisMode = "standard") {
    const formData = new FormData();
    formData.append("url", url);
    formData.append("analysis_mode", analysisMode);
    if (password) {
      formData.append("password", password);
    }

    // Add CSRF token to form data
    if (typeof csrfProtection !== "undefined") {
      csrfProtection.addTokenToFormData(formData);
    }

    return this.post("/analyze-url", formData);
  }

  // Get analysis results
  async getResults(fileId) {
    return this.get(`/results/${encodeURIComponent(fileId)}`);
  }

  // Get analysis history
  async getHistory(limit = 50, offset = 0, riskLevel = null) {
    const params = new URLSearchParams({
      limit: limit.toString(),
      offset: offset.toString(),
    });
    if (riskLevel) {
      params.append("risk_level", riskLevel);
    }
    return this.get(`/history?${params.toString()}`);
  }

  // AI analysis
  async analyzeWithAI(fileId, question = null) {
    const formData = new FormData();
    formData.append("file_id", fileId);
    if (question) {
      formData.append("question", question);
    }
    return this.post("/analyze/ai", formData);
  }

  // User profile
  async getUserProfile() {
    return this.get("/user/profile");
  }

  async updateUserProfile(firstName = null, lastName = null) {
    const formData = new FormData();
    if (firstName !== null) formData.append("first_name", firstName);
    if (lastName !== null) formData.append("last_name", lastName);
    return this.put("/user/profile", formData);
  }

  async changePassword(currentPassword, newPassword) {
    const formData = new FormData();
    formData.append("current_password", currentPassword);
    formData.append("new_password", newPassword);
    return this.post("/user/change-password", formData);
  }

  async getUserStatistics() {
    return this.get("/user/statistics");
  }

  // Reviews
  async getReviews(limit = 50, offset = 0) {
    return this.get(`/reviews?limit=${limit}&offset=${offset}`);
  }

  async createReview(rating, comment = null) {
    const formData = new FormData();
    formData.append("rating", rating.toString());
    if (comment) {
      formData.append("comment", comment);
    }
    return this.post("/reviews", formData);
  }

  // Chat
  async getChatSessions() {
    return this.get("/chat/sessions");
  }

  async getChatHistory(sessionId) {
    return this.get(`/chat/history/${encodeURIComponent(sessionId)}`);
  }

  async sendChatMessage(
    message,
    sessionId = null,
    language = "ru",
    fileId = null,
  ) {
    const formData = new FormData();
    formData.append("message", message);
    formData.append("language", language);
    if (sessionId) {
      formData.append("session_id", sessionId);
    }
    if (fileId) {
      formData.append("file_id", fileId);
    }
    return this.post("/chat", formData);
  }

  async deleteChatSession(sessionId) {
    return this.delete(`/chat/session/${encodeURIComponent(sessionId)}`);
  }
}

// Create global API client instance
const apiClient = new ApiClient();

// Export for module systems
if (typeof module !== "undefined" && module.exports) {
  module.exports = { ApiClient, apiClient };
}
