/**
 * Loading states and skeleton screens for ZORBOX
 */

class LoadingManager {
    constructor() {
        this.activeLoaders = new Set();
    }

    // Show loading indicator
    showLoading(element, message = 'Loading...') {
        if (!element) return null;

        const loaderId = generateId('loader');
        this.activeLoaders.add(loaderId);

        const loader = document.createElement('div');
        loader.id = loaderId;
        loader.className = 'loading-overlay';
        loader.innerHTML = `
            <div class="loading-spinner">
                <div class="spinner"></div>
                <p>${escapeHtml(message)}</p>
            </div>
        `;

        element.style.position = 'relative';
        element.appendChild(loader);

        return loaderId;
    }

    // Hide loading indicator
    hideLoading(loaderId) {
        if (!loaderId) return;

        const loader = document.getElementById(loaderId);
        if (loader) {
            loader.remove();
            this.activeLoaders.delete(loaderId);
        }
    }

    // Show skeleton screen
    showSkeleton(container, skeletonType = 'default') {
        if (!container) return null;

        const skeletonId = generateId('skeleton');
        const skeleton = document.createElement('div');
        skeleton.id = skeletonId;
        skeleton.className = 'skeleton-container';

        switch (skeletonType) {
            case 'table':
                skeleton.innerHTML = this.generateTableSkeleton();
                break;
            case 'card':
                skeleton.innerHTML = this.generateCardSkeleton();
                break;
            case 'list':
                skeleton.innerHTML = this.generateListSkeleton();
                break;
            default:
                skeleton.innerHTML = this.generateDefaultSkeleton();
        }

        container.innerHTML = '';
        container.appendChild(skeleton);

        return skeletonId;
    }

    // Generate table skeleton
    generateTableSkeleton() {
        return `
            <div class="skeleton-table">
                ${Array(5).fill(0).map(() => `
                    <div class="skeleton-row">
                        <div class="skeleton-cell"></div>
                        <div class="skeleton-cell"></div>
                        <div class="skeleton-cell"></div>
                    </div>
                `).join('')}
            </div>
        `;
    }

    // Generate card skeleton
    generateCardSkeleton() {
        return `
            <div class="skeleton-card">
                <div class="skeleton-line skeleton-title"></div>
                <div class="skeleton-line"></div>
                <div class="skeleton-line"></div>
                <div class="skeleton-line skeleton-short"></div>
            </div>
        `;
    }

    // Generate list skeleton
    generateListSkeleton() {
        return `
            <div class="skeleton-list">
                ${Array(3).fill(0).map(() => `
                    <div class="skeleton-item">
                        <div class="skeleton-avatar"></div>
                        <div class="skeleton-content">
                            <div class="skeleton-line"></div>
                            <div class="skeleton-line skeleton-short"></div>
                        </div>
                    </div>
                `).join('')}
            </div>
        `;
    }

    // Generate default skeleton
    generateDefaultSkeleton() {
        return `
            <div class="skeleton-default">
                <div class="skeleton-line skeleton-title"></div>
                <div class="skeleton-line"></div>
                <div class="skeleton-line"></div>
                <div class="skeleton-line skeleton-short"></div>
            </div>
        `;
    }

    // Show progress bar
    showProgress(container, progress = 0, message = '') {
        if (!container) return null;

        const progressId = generateId('progress');
        const progressBar = document.createElement('div');
        progressBar.id = progressId;
        progressBar.className = 'progress-container';
        progressBar.innerHTML = `
            <div class="progress-bar">
                <div class="progress-fill" style="width: ${progress}%"></div>
            </div>
            ${message ? `<p class="progress-message">${escapeHtml(message)}</p>` : ''}
        `;

        container.appendChild(progressBar);

        return {
            id: progressId,
            update: (newProgress, newMessage = '') => {
                const fill = progressBar.querySelector('.progress-fill');
                if (fill) {
                    fill.style.width = `${newProgress}%`;
                }
                const msg = progressBar.querySelector('.progress-message');
                if (msg && newMessage) {
                    msg.textContent = newMessage;
                }
            },
            remove: () => {
                progressBar.remove();
            }
        };
    }

    // Cleanup all loaders
    cleanup() {
        this.activeLoaders.forEach(loaderId => {
            this.hideLoading(loaderId);
        });
        this.activeLoaders.clear();
    }
}

// Create global loading manager instance
const loadingManager = new LoadingManager();

// Export for module systems
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { LoadingManager, loadingManager };
}

