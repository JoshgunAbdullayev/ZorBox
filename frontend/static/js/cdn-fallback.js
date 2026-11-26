/**
 * CDN fallback mechanism for ZORBOX
 * Handles fallback to local resources if CDN fails
 */

class CDNFallback {
    constructor() {
        this.failedResources = new Set();
        this.localResources = {
            'font-awesome': '/static/libs/font-awesome/css/all.min.css',
            'chart.js': '/static/libs/chart.js/chart.min.js',
            'dompurify': '/static/libs/dompurify/purify.min.js'
        };
    }

    // Check if resource loaded successfully
    checkResourceLoaded(name, checkFunction) {
        if (checkFunction()) {
            return true;
        }

        this.failedResources.add(name);
        return false;
    }

    // Load Font Awesome with fallback
    loadFontAwesome() {
        const link = document.createElement('link');
        link.rel = 'stylesheet';
        link.href = 'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css';
        link.crossOrigin = 'anonymous';
        
        link.onerror = () => {
            if (window.DEBUG_MODE) {
                debugLog.warn('Font Awesome CDN failed, using fallback');
            }
            // Fallback would be to load local version
            // For now, just log the error
        };

        document.head.appendChild(link);
    }

    // Load Chart.js with fallback
    loadChartJS() {
        return new Promise((resolve, reject) => {
            // Check if already loaded
            if (typeof Chart !== 'undefined') {
                resolve();
                return;
            }

            const script = document.createElement('script');
            script.src = 'https://cdn.jsdelivr.net/npm/chart.js@3.9.1/dist/chart.min.js';
            script.crossOrigin = 'anonymous';
            script.async = true;

            script.onload = () => {
                if (typeof Chart !== 'undefined') {
                    resolve();
                } else {
                    reject(new Error('Chart.js failed to load'));
                }
            };

            script.onerror = () => {
                if (window.DEBUG_MODE) {
                    debugLog.warn('Chart.js CDN failed, attempting fallback');
                }
                // Try local fallback
                this.loadLocalChartJS()
                    .then(resolve)
                    .catch(reject);
            };

            document.head.appendChild(script);
        });
    }

    // Load local Chart.js fallback
    loadLocalChartJS() {
        return new Promise((resolve, reject) => {
            const script = document.createElement('script');
            script.src = this.localResources['chart.js'];
            script.async = true;

            script.onload = () => {
                if (typeof Chart !== 'undefined') {
                    resolve();
                } else {
                    reject(new Error('Chart.js local fallback failed'));
                }
            };

            script.onerror = () => {
                reject(new Error('Chart.js local fallback failed to load'));
            };

            document.head.appendChild(script);
        });
    }

    // Load DOMPurify with fallback
    loadDOMPurify() {
        return new Promise((resolve, reject) => {
            // Check if already loaded
            if (typeof DOMPurify !== 'undefined') {
                resolve();
                return;
            }

            const script = document.createElement('script');
            script.src = 'https://cdn.jsdelivr.net/npm/dompurify@3.0.6/dist/purify.min.js';
            script.crossOrigin = 'anonymous';
            script.async = true;

            script.onload = () => {
                if (typeof DOMPurify !== 'undefined') {
                    resolve();
                } else {
                    reject(new Error('DOMPurify failed to load'));
                }
            };

            script.onerror = () => {
                if (window.DEBUG_MODE) {
                    debugLog.warn('DOMPurify CDN failed, using basic sanitization');
                }
                // Fallback: use basic escapeHtml (already in utils.js)
                resolve(); // Continue without DOMPurify
            };

            document.head.appendChild(script);
        });
    }

    // Initialize all CDN resources with fallbacks
    async initialize() {
        try {
            // Load Font Awesome (no async needed for CSS)
            this.loadFontAwesome();

            // Load Chart.js
            await this.loadChartJS();

            // Load DOMPurify
            await this.loadDOMPurify();

            if (window.DEBUG_MODE) {
                debugLog.log('CDN resources loaded successfully');
            }
        } catch (error) {
            if (window.DEBUG_MODE) {
                debugLog.error('CDN fallback error:', error);
            }
        }
    }
}

// Create global CDN fallback instance
const cdnFallback = new CDNFallback();

// Initialize on page load
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => cdnFallback.initialize());
} else {
    cdnFallback.initialize();
}

// Export for module systems
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { CDNFallback, cdnFallback };
}

