/**
 * Debug logging utility for ZORBOX
 * Conditional logging based on DEBUG_MODE flag
 */

class DebugLogger {
    constructor() {
        this.enabled = window.DEBUG_MODE === true;
        this.logs = [];
        this.maxLogs = 100;
    }

    log(...args) {
        if (this.enabled) {
            console.log('[ZORBOX]', ...args);
            this.addLog('log', args);
        }
    }

    warn(...args) {
        if (this.enabled) {
            console.warn('[ZORBOX]', ...args);
            this.addLog('warn', args);
        }
    }

    error(...args) {
        // Always log errors, even in production
        console.error('[ZORBOX]', ...args);
        this.addLog('error', args);
    }

    info(...args) {
        if (this.enabled) {
            console.info('[ZORBOX]', ...args);
            this.addLog('info', args);
        }
    }

    debug(...args) {
        if (this.enabled) {
            console.debug('[ZORBOX]', ...args);
            this.addLog('debug', args);
        }
    }

    addLog(level, args) {
        this.logs.push({
            level,
            args: Array.from(args),
            timestamp: new Date().toISOString()
        });

        // Keep only last maxLogs entries
        if (this.logs.length > this.maxLogs) {
            this.logs.shift();
        }
    }

    getLogs() {
        return this.logs;
    }

    clearLogs() {
        this.logs = [];
    }

    exportLogs() {
        return JSON.stringify(this.logs, null, 2);
    }
}

// Create global debug logger instance
const debugLog = new DebugLogger();

// Export for global access
window.debugLog = debugLog;

// Convenience functions
window.log = (...args) => debugLog.log(...args);
window.warn = (...args) => debugLog.warn(...args);
window.logError = (...args) => debugLog.error(...args);
window.logInfo = (...args) => debugLog.info(...args);
window.logDebug = (...args) => debugLog.debug(...args);

// Export for module systems
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { DebugLogger, debugLog };
}

