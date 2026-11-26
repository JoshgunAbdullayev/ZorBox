/**
 * Centralized error handling for ZORBOX frontend
 */

class ErrorHandler {
    constructor() {
        this.errorCallbacks = [];
    }

    // Register error callback
    onError(callback) {
        this.errorCallbacks.push(callback);
    }

    // Handle error
    handleError(error, context = {}) {
        // Log error (only in development)
        if (window.DEBUG_MODE) {
            console.error('Error:', error, 'Context:', context);
        }

        // Get user-friendly error message
        const message = this.getErrorMessage(error);

        // Notify all registered callbacks
        this.errorCallbacks.forEach(callback => {
            try {
                callback(error, message, context);
            } catch (e) {
                // Ignore callback errors
            }
        });

        return message;
    }

    // Get user-friendly error message
    getErrorMessage(error) {
        if (!error) {
            return 'An unknown error occurred';
        }

        // Network errors
        if (error.message && error.message.includes('Network error')) {
            return 'Network error. Please check your internet connection and try again.';
        }

        if (error.message && error.message.includes('timeout')) {
            return 'Request timeout. The server took too long to respond. Please try again.';
        }

        if (error.message && error.message.includes('fetch')) {
            return 'Connection error. Please check your network connection.';
        }

        // HTTP status errors
        if (error.status) {
            switch (error.status) {
                case 400:
                    return error.message || 'Invalid request. Please check your input.';
                case 401:
                    return 'Authentication required. Please log in again.';
                case 403:
                    return 'Access denied. You do not have permission to perform this action.';
                case 404:
                    return 'Resource not found.';
                case 413:
                    return 'File too large. Please select a smaller file.';
                case 429:
                    return 'Too many requests. Please wait a moment and try again.';
                case 500:
                    return 'Server error. Please try again later.';
                case 503:
                    return 'Service unavailable. Please try again later.';
                default:
                    return error.message || `Error ${error.status}. Please try again.`;
            }
        }

        // Generic error message
        if (error.message) {
            // Sanitize error message to prevent XSS
            return escapeHtml(error.message);
        }

        return 'An unexpected error occurred. Please try again.';
    }

    // Wrap async function with error handling
    async wrapAsync(fn, context = {}) {
        try {
            return await fn();
        } catch (error) {
            this.handleError(error, context);
            throw error;
        }
    }
}

// Create global error handler instance
const errorHandler = new ErrorHandler();

// Export for module systems
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { ErrorHandler, errorHandler };
}

