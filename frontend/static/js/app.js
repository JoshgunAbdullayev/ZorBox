        // ============================================
        // SCRIPT START - TEST LOG
        // ============================================
        console.log('Script started!');
        console.log('Document ready state:', document.readyState);
        
        // Global variables
        let currentFile = null;
        let analysisCount = 0;
        let threatCount = 0;
        let suspiciousCount = 0;
        let cleanCount = 0;
        const API_BASE = window.location.origin + '/api';
        console.log('API_BASE initialized:', API_BASE);
        
        // Make functions globally accessible
        window.showSection = function(section, event) {
            console.log('showSection called:', section, event);
            
            if (!section) {
                console.error('showSection: section parameter is required!');
                return;
            }
            
            // Update active link
            document.querySelectorAll('.nav-links a').forEach(link => {
                link.classList.remove('active');
            });
            
            // Find and activate the clicked link
            if (event && event.target) {
                const clickedLink = event.target.closest('a');
                if (clickedLink) {
                    clickedLink.classList.add('active');
                }
            } else {
                // Fallback: find link by data-section attribute
                const links = document.querySelectorAll('.nav-links a[data-section]');
                links.forEach(link => {
                    if (link.getAttribute('data-section') === section) {
                        link.classList.add('active');
                    }
                });
            }
            
            // Show/hide sections based on section name
            const mainContent = document.getElementById('mainContent');
            if (!mainContent) {
                console.error('mainContent element not found!');
                return;
            }
            
            try {
                if (section === 'reviews') {
                    mainContent.innerHTML = generateReviewsSection();
                    setTimeout(() => {
                        initializeStarRating();
                        loadReviews();
                    }, 100);
                } else if (section === 'dashboard') {
                    location.reload(); // Reload to show dashboard
                } else if (section === 'file-analysis') {
                    // Reload to show dashboard with file tab active
                    sessionStorage.setItem('activeTab', 'file-tab');
                    location.reload();
                } else if (section === 'url-analysis') {
                    // Reload to show dashboard with URL tab active
                    sessionStorage.setItem('activeTab', 'url-tab');
                    location.reload();
                } else if (section === 'api') {
                    mainContent.innerHTML = generateApiSection();
                } else if (section === 'chat') {
                    mainContent.innerHTML = generateChatSection();
                    setTimeout(() => {
                        initChat();
                    }, 100);
                } else if (section === 'history') {
                    mainContent.innerHTML = generateHistorySection();
                    setTimeout(() => {
                        loadHistory();
                    }, 100);
                } else if (section === 'user-panel') {
                    mainContent.innerHTML = generateUserPanelSection();
                    setTimeout(() => {
                        loadUserProfile();
                        loadUserStatistics();
                    }, 100);
                } else {
                    console.warn('Unknown section:', section);
                    location.reload();
                }
            } catch (error) {
                console.error('Error in showSection:', error);
                showAlert('Error loading section: ' + error.message, 'error');
            }
        };
        
        // Global logout function - MUST be accessible
        window.handleLogout = function(event) {
            console.log('handleLogout called!', event);
            
            if (event) {
                event.preventDefault();
                event.stopPropagation();
                event.stopImmediatePropagation();
            }
            
            // Show loading state immediately
            const logoutBtn = document.getElementById('logoutBtn');
            if (logoutBtn) {
                logoutBtn.style.opacity = '0.6';
                logoutBtn.style.pointerEvents = 'none';
                logoutBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Logging out...';
            }
            
            // Get token BEFORE clearing (important!)
            let token = null;
            try {
                token = localStorage.getItem('auth_token');
            } catch (e) {
                console.log('Error getting token:', e);
            }
            
            // Try API call but don't wait for it
            if (token) {
                try {
                    fetch(`${API_BASE}/auth/logout`, {
                        method: 'POST',
                        headers: { 'Authorization': `Bearer ${token}` }
                    }).catch(err => console.log('Logout API call failed (non-critical):', err));
                } catch (e) {
                    console.log('Logout API error (non-critical):', e);
                }
            }
            
            // Force logout - clear everything immediately
            console.log('Clearing tokens...');
            try {
                localStorage.removeItem('auth_token');
                localStorage.removeItem('remember_me');
                // Clear cookie
                document.cookie = 'auth_token=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/;';
            } catch (e) {
                console.log('Error clearing storage:', e);
            }
            
            // Redirect immediately - use replace to prevent back button
            console.log('Redirecting to login...');
            try {
                window.location.replace('/static/login.html');
            } catch (e) {
                // Fallback if replace fails
                window.location.href = '/static/login.html';
            }
            
            return false;
        };
        
        // Authentication helper functions
        function getAuthToken() {
            return localStorage.getItem('auth_token');
        }
        
        function getAuthHeaders(includeContentType = false) {
            const token = getAuthToken();
            const headers = {};
            if (token) {
                headers['Authorization'] = `Bearer ${token}`;
            }
            if (includeContentType) {
                headers['Content-Type'] = 'application/json';
            }
            return headers;
        }
        
        function redirectToLogin() {
            localStorage.removeItem('auth_token');
            localStorage.removeItem('remember_me');
            // Clear cookie
            document.cookie = 'auth_token=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/;';
            // Use replace to prevent back button issues
            window.location.replace('/static/login.html');
        }
        
        // Setup logout button event listener
        // Duplicate handleLogout removed - using window.handleLogout defined above
        
        // Authentication check is now handled in the main DOMContentLoaded event

        // Initialize menu navigation with event listeners
        function initializeMenuNavigation() {
            console.log('🔧 Initializing menu navigation...');
            
            // Add click listeners to all nav links
            const navLinks = document.querySelectorAll('.nav-link[data-section]');
            console.log('Found nav links:', navLinks.length);
            
            navLinks.forEach((link, index) => {
                console.log(`  Link ${index + 1}:`, link.getAttribute('data-section'));
                link.addEventListener('click', function(e) {
                    e.preventDefault();
                    e.stopPropagation();
                    const section = this.getAttribute('data-section');
                    console.log('Nav link clicked:', section);
                    if (window.showSection) {
                        window.showSection(section, e);
                    } else {
                        console.error('window.showSection is not defined!');
                        alert('Error: showSection function not found!');
                    }
                    return false;
                });
            });
            
            // Add click listener to logout button
            const logoutBtn = document.getElementById('logoutBtn');
            console.log('Logout button element:', logoutBtn);
            if (logoutBtn) {
                logoutBtn.addEventListener('click', function(e) {
                    e.preventDefault();
                    e.stopPropagation();
                    console.log('🚪 Logout button clicked');
                    if (window.handleLogout) {
                        window.handleLogout(e);
                    } else {
                        console.error('window.handleLogout is not defined!');
                        // Fallback: direct logout
                        localStorage.removeItem('auth_token');
                        localStorage.removeItem('remember_me');
                        window.location.href = '/static/login.html';
                    }
                    return false;
                });
                console.log('Logout button initialized');
            } else {
                console.warn('Logout button not found');
            }
            
            console.log('Menu navigation initialized:', navLinks.length, 'links');
        }
        
        // Try to initialize immediately if DOM is already loaded
        if (document.readyState === 'loading') {
            console.log('Document is still loading, waiting for DOMContentLoaded...');
        } else {
            console.log('Document already loaded, initializing menu now...');
            initializeMenuNavigation();
        }

        // Initialize the application
        let appInitialized = false;
        let authCheckInProgress = false;
        
        document.addEventListener('DOMContentLoaded', async function() {
            // Prevent multiple auth checks
            if (authCheckInProgress) {
                console.log('Auth check already in progress, skipping...');
                return;
            }
            
            console.log('========== DOMContentLoaded FIRED ==========');
            console.log('window.showSection available:', typeof window.showSection);
            console.log('window.handleLogout available:', typeof window.handleLogout);
            
            // Initialize menu navigation FIRST (before auth check)
            console.log('Calling initializeMenuNavigation...');
            initializeMenuNavigation();
            
            // Setup mode selection handlers
            setupModeSelection();
            
            // Initialize drag and drop
            initializeDragAndDrop();
            
            // Check auth - but be lenient since backend already authenticated us
            const token = getAuthToken();
            console.log('Checking authentication...');
            console.log('Token from localStorage:', token ? `Token exists (${token.length} chars)` : 'No token');
            
            if (!token) {
                console.log('No token found, redirecting to login');
                authCheckInProgress = true;
                setTimeout(() => {
                    redirectToLogin();
                }, 100);
                return;
            }
            
            // Mark auth check as in progress
            authCheckInProgress = true;
            
            // Try to verify token, but don't block if it fails
            // Backend root endpoint already authenticated us to show this page
            let tokenValid = false;
            try {
                const verifyUrl = `${API_BASE}/auth/verify`;
                console.log('Attempting token verification at:', verifyUrl);
                
                const authHeaders = getAuthHeaders();
                console.log('Request headers:', authHeaders);
                
                // Try verification with short timeout
                const controller = new AbortController();
                const timeoutId = setTimeout(() => controller.abort(), 2000);
                
                const response = await fetch(verifyUrl, {
                    method: 'GET',
                    headers: authHeaders,
                    credentials: 'include',
                    signal: controller.signal
                });
                
                clearTimeout(timeoutId);
                
                console.log('Verify response status:', response.status);
                console.log('Verify response ok:', response.ok);
                
                if (response.ok) {
                    const data = await response.json();
                    console.log('Token verified successfully!');
                    console.log('👤 User data:', data.user || data);
                    tokenValid = true;
                } else {
                    const errorText = await response.text();
                    console.warn('Token verification returned:', response.status, errorText);
                    // Continue anyway - backend already authenticated us
                }
            } catch (error) {
                if (error.name === 'AbortError') {
                    console.warn('Token verification timeout - continuing anyway (backend authenticated us)');
                } else {
                    console.warn('Token verification error:', error.message);
                    console.warn('Continuing anyway - backend already authenticated us to show this page');
                }
            }
            
            // Initialize app regardless of verification result
            // Backend already authenticated us to show this page
            if (!appInitialized) {
                appInitialized = true;
                console.log('========== INITIALIZING APPLICATION ==========');
                
                // Show welcome message only once
                if (!sessionStorage.getItem('welcome_shown')) {
                    setTimeout(() => {
                        showAlert('Welcome to ZORBOX - The Best Malware Analysis Platform', 'info');
                    }, 500);
                    sessionStorage.setItem('welcome_shown', 'true');
                }
                
                // Initialize app features
                try {
                    updateStats();
                    initializeLoadingAnimation();
                    
                    // Check for pending result from history
                    const pendingResult = sessionStorage.getItem('pendingResult');
                    if (pendingResult) {
                        try {
                            const result = JSON.parse(pendingResult);
                            sessionStorage.removeItem('pendingResult');
                            setTimeout(() => {
                                if (typeof displayResults === 'function') {
                                    displayResults(result);
                                }
                            }, 500);
                        } catch (e) {
                            console.error('Error parsing pending result:', e);
                        }
                    }
                    
                    console.log('Application initialized successfully!');
                } catch (initError) {
                    console.error('Error initializing app features:', initError);
                }
            } else {
                console.log('Application already initialized');
            }
        });

        // Tab switching function
        function switchTab(tabId, event) {
            console.log('switchTab called with:', tabId);
            
            // Hide all tab contents
            document.querySelectorAll('.tab-content').forEach(content => {
                content.classList.remove('active');
            });
            
            // Remove active class from all tabs
            document.querySelectorAll('.tab').forEach(tab => {
                tab.classList.remove('active');
            });
            
            // Show selected tab content
            const tabContent = document.getElementById(tabId);
            if (tabContent) {
                tabContent.classList.add('active');
            } else {
                console.error('Tab content not found:', tabId);
            }
            
            // Add active class to clicked tab
            if (event && event.currentTarget) {
                event.currentTarget.classList.add('active');
            } else {
                // Fallback: find tab button by tabId
                const tabButton = document.querySelector(`.tab[onclick*="${tabId}"]`);
                if (tabButton) {
                    tabButton.classList.add('active');
                }
            }
            
            // Check and enable/disable based on mode selection
            if (tabId === 'file-tab') {
                const selectedMode = document.querySelector('input[name="analysisMode"]:checked');
                if (selectedMode) {
                    enableFileUpload();
                } else {
                    disableFileUpload();
                }
            } else if (tabId === 'url-tab') {
                const selectedMode = document.querySelector('input[name="urlAnalysisMode"]:checked');
                if (selectedMode) {
                    enableUrlAnalysis();
                } else {
                    disableUrlAnalysis();
                }
            }
        }
        
        // Check for saved tab preference on page load
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', function() {
                const savedTab = sessionStorage.getItem('activeTab');
                if (savedTab) {
                    sessionStorage.removeItem('activeTab');
                    setTimeout(() => {
                        switchTab(savedTab);
                    }, 300);
                }
            });
        } else {
            // DOM already loaded
            const savedTab = sessionStorage.getItem('activeTab');
            if (savedTab) {
                sessionStorage.removeItem('activeTab');
                setTimeout(() => {
                    switchTab(savedTab);
                }, 300);
            }
        }

        // Setup mode selection handlers
        function setupModeSelection() {
            // File upload mode selection
            const fileModeRadios = document.querySelectorAll('input[name="analysisMode"]');
            fileModeRadios.forEach(radio => {
                radio.addEventListener('change', function() {
                    // Show country selection when mode is selected
                    const countryGroup = document.getElementById('countrySelectionGroup');
                    if (countryGroup) {
                        countryGroup.style.display = 'block';
                    }
                    checkFileUploadReady();
                });
            });
            
            // Server location selection for file upload
            const serverLocationRadios = document.querySelectorAll('input[name="serverLocation"]');
            serverLocationRadios.forEach(radio => {
                radio.addEventListener('change', function() {
                    checkFileUploadReady();
                });
            });
            
            // URL analysis mode selection
            const urlModeRadios = document.querySelectorAll('input[name="urlAnalysisMode"]');
            urlModeRadios.forEach(radio => {
                radio.addEventListener('change', function() {
                    // Show country selection for URL analysis
                    const urlCountryGroup = document.getElementById('urlCountrySelectionGroup');
                    if (urlCountryGroup) {
                        urlCountryGroup.style.display = 'block';
                    }
                    checkUrlAnalysisReady();
                });
            });
            
            // Server location selection for URL analysis
            const urlServerLocationRadios = document.querySelectorAll('input[name="urlServerLocation"]');
            urlServerLocationRadios.forEach(radio => {
                radio.addEventListener('change', function() {
                    checkUrlAnalysisReady();
                });
            });
            
            // Initially disable both (user must select mode first)
            disableFileUpload();
            disableUrlAnalysis();
        }
        
        function checkFileUploadReady() {
            const selectedMode = document.querySelector('input[name="analysisMode"]:checked');
            const selectedCountry = document.querySelector('input[name="serverLocation"]:checked');
            
            if (selectedMode && selectedCountry) {
                enableFileUpload();
            } else {
                disableFileUpload();
            }
        }
        
        function checkUrlAnalysisReady() {
            const selectedMode = document.querySelector('input[name="urlAnalysisMode"]:checked');
            const selectedCountry = document.querySelector('input[name="urlServerLocation"]:checked');
            
            if (selectedMode && selectedCountry) {
                enableUrlAnalysis();
            } else {
                disableUrlAnalysis();
            }
        }
        
        function checkModeBeforeBrowse() {
            const selectedMode = document.querySelector('input[name="analysisMode"]:checked');
            const selectedCountry = document.querySelector('input[name="serverLocation"]:checked');
            
            if (!selectedMode) {
                showAlert('Please select an analysis mode first (Standard or Premium)', 'error');
                return;
            }
            if (!selectedCountry) {
                showAlert('Please select a server location first', 'error');
                return;
            }
            document.getElementById('fileInput').click();
        }
        
        function enableFileUpload() {
            const dropZone = document.getElementById('dropZone');
            const fileInput = document.getElementById('fileInput');
            const browseBtn = document.getElementById('browseBtn');
            const overlay = document.getElementById('modeSelectionOverlay');
            
            if (dropZone && fileInput && browseBtn) {
                dropZone.style.opacity = '1';
                dropZone.style.pointerEvents = 'auto';
                dropZone.style.cursor = 'pointer';
                fileInput.disabled = false;
                browseBtn.disabled = false;
                browseBtn.style.cursor = 'pointer';
                browseBtn.style.opacity = '1';
                browseBtn.setAttribute('onclick', "document.getElementById('fileInput').click()");
                
                if (overlay) {
                    overlay.style.display = 'none';
                }
            }
        }
        
        function disableFileUpload() {
            const dropZone = document.getElementById('dropZone');
            const fileInput = document.getElementById('fileInput');
            const browseBtn = document.getElementById('browseBtn');
            const overlay = document.getElementById('modeSelectionOverlay');
            
            if (dropZone && fileInput && browseBtn) {
                dropZone.style.opacity = '0.5';
                dropZone.style.pointerEvents = 'none';
                dropZone.style.cursor = 'not-allowed';
                fileInput.disabled = true;
                browseBtn.disabled = true;
                browseBtn.style.cursor = 'not-allowed';
                browseBtn.style.opacity = '0.5';
                
                if (overlay) {
                    overlay.style.display = 'flex';
                    overlay.style.zIndex = '1000';
                }
            }
        }
        
        function enableUrlAnalysis() {
            const fileUrl = document.getElementById('fileUrl');
            const urlPassword = document.getElementById('urlPassword');
            const urlAnalyzeBtn = document.getElementById('urlAnalyzeBtn');
            const urlModeWarning = document.getElementById('urlModeWarning');
            
            if (fileUrl && urlPassword && urlAnalyzeBtn) {
                fileUrl.disabled = false;
                urlPassword.disabled = false;
                urlAnalyzeBtn.disabled = false;
                
                if (urlModeWarning) {
                    urlModeWarning.style.display = 'none';
                }
            }
        }
        
        function disableUrlAnalysis() {
            const fileUrl = document.getElementById('fileUrl');
            const urlPassword = document.getElementById('urlPassword');
            const urlAnalyzeBtn = document.getElementById('urlAnalyzeBtn');
            const urlModeWarning = document.getElementById('urlModeWarning');
            
            if (fileUrl && urlPassword && urlAnalyzeBtn) {
                fileUrl.disabled = true;
                urlPassword.disabled = true;
                urlAnalyzeBtn.disabled = true;
                
                if (urlModeWarning) {
                    urlModeWarning.style.display = 'block';
                }
            }
        }
        
        // Drag and drop functionality - Initialize after DOM is loaded
        function initializeDragAndDrop() {
            const dropZone = document.getElementById('dropZone');
            if (!dropZone) return;
            
            ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(eventName => {
                dropZone.addEventListener(eventName, preventDefaults, false);
            });

            function preventDefaults(e) {
                e.preventDefault();
                e.stopPropagation();
            }

            ['dragenter', 'dragover'].forEach(eventName => {
                dropZone.addEventListener(eventName, highlight, false);
            });

            ['dragleave', 'drop'].forEach(eventName => {
                dropZone.addEventListener(eventName, unhighlight, false);
            });

            function highlight(e) {
                // Check if mode is selected before allowing drag
                const selectedMode = document.querySelector('input[name="analysisMode"]:checked');
                if (!selectedMode) {
                    e.preventDefault();
                    return;
                }
                dropZone.classList.add('dragover');
            }

            function unhighlight() {
                dropZone.classList.remove('dragover');
            }

            dropZone.addEventListener('drop', handleDrop, false);

            function handleDrop(e) {
                // Check if mode is selected
                const selectedMode = document.querySelector('input[name="analysisMode"]:checked');
                if (!selectedMode) {
                    showAlert('Please select an analysis mode first (Standard or Premium)', 'error');
                    e.preventDefault();
                    e.stopPropagation();
                    return;
                }
                
                const dt = e.dataTransfer;
                const files = dt.files;
                handleFileSelect(files);
            }
        }

        function handleFileSelect(files) {
            // Check if mode is selected
            const selectedMode = document.querySelector('input[name="analysisMode"]:checked');
            if (!selectedMode) {
                showAlert('Please select an analysis mode first (Standard or Premium)', 'error');
                // Reset file input
                const fileInput = document.getElementById('fileInput');
                if (fileInput) {
                    fileInput.value = '';
                }
                return;
            }
            
            if (files.length > 0) {
                currentFile = files[0];
                showAlert(`File selected: ${currentFile.name}`, 'success');
                
                // Show password section for archives
                const isArchive = currentFile.name.match(/\.(zip|rar|7z)$/i);
                document.getElementById('passwordSection').style.display = isArchive ? 'block' : 'none';
                
                if (!isArchive) {
                    // Auto-analyze non-archive files after a brief delay
                    setTimeout(() => analyzeFile(), 1500);
                }
            }
        }

        // File analysis function
        async function analyzeFile() {
            // Check if mode is selected
            const selectedMode = document.querySelector('input[name="analysisMode"]:checked');
            if (!selectedMode) {
                showAlert('Please select an analysis mode first (Standard or Premium)', 'error');
                return;
            }
            
            if (!currentFile) {
                showAlert('Please select a file first', 'error');
                return;
            }
            
            showLoading(true);
            
            const formData = new FormData();
            formData.append('file', currentFile);
            
            // Add analysis mode
            const modeInput = document.querySelector('input[name="analysisMode"]:checked');
            const analysisMode = modeInput ? modeInput.value : 'standard';
            formData.append('analysis_mode', analysisMode);
            
            const password = document.getElementById('filePassword').value;
            if (password) {
                formData.append('password', password);
            }
            
            try {
                // Güvenlik mesajını sadece premium modda göster
                if (analysisMode === 'premium') {
                    showAlert('File securely being written to RAM...', 'info');
                }
                
                const response = await fetch(`${API_BASE}/upload`, {
                    method: 'POST',
                    headers: getAuthHeaders(),
                    body: formData
                });
                
                const result = await response.json();
                
                if (response.ok) {
                    analysisCount++;
                    threatCount += result.threats.length;
                    if (result.threats.length > 0) {
                        suspiciousCount++;
                    } else {
                        cleanCount++;
                    }
                    updateStats();
                    // Store file ID
                    currentFileId = result.file_id || result.file_info?.sha256 || null;
                    displayResults(result);
                    
                    // Güvenlik mesajını göster
                    if (result.security_message) {
                        showAlert(result.security_message, 'success');
                    } else {
                        showAlert('Advanced malware analysis completed successfully!', 'success');
                    }
                } else {
                    throw new Error(result.detail || 'Analysis failed');
                }
            } catch (error) {
                showAlert(`Analysis error: ${error.message}`, 'error');
                console.error('Analysis error:', error);
            } finally {
                showLoading(false);
            }
        }

        // URL analysis function
        async function analyzeUrl() {
            // Check if mode is selected
            const selectedMode = document.querySelector('input[name="urlAnalysisMode"]:checked');
            const selectedCountry = document.querySelector('input[name="urlServerLocation"]:checked');
            
            if (!selectedMode) {
                showAlert('Please select an analysis mode first (Standard or Premium)', 'error');
                const urlModeWarning = document.getElementById('urlModeWarning');
                if (urlModeWarning) {
                    urlModeWarning.style.display = 'block';
                }
                return;
            }
            if (!selectedCountry) {
                showAlert('Please select a server location first', 'error');
                return;
            }
            
            const url = document.getElementById('fileUrl').value;
            const password = document.getElementById('urlPassword').value;
            
            if (!url) {
                showAlert('Please enter a URL', 'error');
                return;
            }
            
            showLoading(true);
            
            const formData = new FormData();
            formData.append('url', url);
            if (password) {
                formData.append('password', password);
            }
            
            // Add analysis mode
            const modeInput = document.querySelector('input[name="urlAnalysisMode"]:checked');
            const analysisMode = modeInput ? modeInput.value : 'standard';
            formData.append('analysis_mode', analysisMode);
            
            try {
                // Güvenlik mesajını sadece premium modda göster
                if (analysisMode === 'premium') {
                    showAlert('File from URL securely being written to RAM...', 'info');
                }
                
                const response = await fetch(`${API_BASE}/analyze-url`, {
                    method: 'POST',
                    headers: getAuthHeaders(),
                    body: formData
                });
                
                const result = await response.json();
                
                if (response.ok) {
                    analysisCount++;
                    threatCount += result.threats.length;
                    if (result.threats.length > 0) {
                        suspiciousCount++;
                    } else {
                        cleanCount++;
                    }
                    updateStats();
                    // Store file ID
                    currentFileId = result.file_id || result.file_info?.sha256 || null;
                    displayResults(result);
                    
                    // Güvenlik mesajını göster
                    if (result.security_message) {
                        showAlert(result.security_message, 'success');
                    } else {
                        showAlert('URL analysis completed successfully!', 'success');
                    }
                } else {
                    throw new Error(result.detail || 'URL analysis failed');
                }
            } catch (error) {
                showAlert(`URL analysis error: ${error.message}`, 'error');
                console.error('URL analysis error:', error);
            } finally {
                showLoading(false);
            }
        }

        // Global variable to store current file ID
        let currentFileId = null;

        // Display analysis results
        function displayResults(result) {
            const resultsContainer = document.getElementById('resultsContainer');
            let html = '';
            
            // Store file ID for export
            currentFileId = result.file_id || result.file_info?.sha256 || null;
            
            // Results Header
            html += `
                <div class="results-header">
                    <div>
                        <h2><i class="fas fa-search"></i> Analysis Results</h2>
                        <p style="color: #8b9bb4; margin-top: 5px;">Comprehensive threat assessment report</p>
                    </div>
                    <div style="display: flex; align-items: center; gap: 15px;">
                        <div style="display: flex; gap: 10px;">
                            <button class="btn btn-secondary" onclick="exportReport('pdf')" style="padding: 8px 15px; font-size: 0.9rem;">
                                <i class="fas fa-file-pdf"></i> PDF
                            </button>
                            <button class="btn btn-secondary" onclick="exportReport('json')" style="padding: 8px 15px; font-size: 0.9rem;">
                                <i class="fas fa-file-code"></i> JSON
                            </button>
                            <button class="btn btn-secondary" onclick="exportReport('stix')" style="padding: 8px 15px; font-size: 0.9rem;">
                                <i class="fas fa-file-export"></i> STIX
                            </button>
                        </div>
                        <span id="riskBadge" class="risk-badge risk-${result.risk_level.toLowerCase().replace(' ', '-')}">${result.risk_level}</span>
                    </div>
                </div>
            `;
            
            // Malicious Indicator for high risk
            if (result.risk_level === 'BIG' || result.risk_level === 'BIG RISK' || result.risk_level === 'High' || result.risk_level === 'Critical') {
                html += `
                    <div class="malicious-indicator">
                        <h3><i class="fas fa-exclamation-triangle"></i> MALICIOUS CONTENT DETECTED</h3>
                        <p>This file contains multiple suspicious patterns and should be handled with extreme caution</p>
                    </div>
                `;
            }
            
            // Behavior Visualization Charts
            html += `
                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon">
                            <i class="fas fa-chart-bar"></i>
                        </div>
                        <div>
                            <div class="section-title">Threat Analysis Visualization</div>
                            <div class="section-subtitle">Visual representation of detected threats and risk factors</div>
                        </div>
                    </div>
                    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 25px; margin-top: 20px;">
                        <div style="background: rgba(255,255,255,0.05); padding: 20px; border-radius: 12px;">
                            <h4 style="margin-bottom: 15px; color: var(--lighter);">Threat Distribution</h4>
                            <canvas id="threatChart" width="400" height="200"></canvas>
                            <div style="margin-top: 15px; padding-top: 15px; border-top: 1px solid rgba(255,255,255,0.1);">
                                <p style="font-size: 0.85rem; color: #8b9bb4; line-height: 1.6;">
                                    <strong>Chart Explanation:</strong> This pie chart shows the distribution of detected threats by severity level. 
                                    Each slice represents threats categorized as Critical (red), High (orange), Medium (yellow), or Low (green). 
                                    Hover over slices to see the exact count and percentage of threats in each category.
                                </p>
                            </div>
                        </div>
                        <div style="background: rgba(255,255,255,0.05); padding: 20px; border-radius: 12px;">
                            <h4 style="margin-bottom: 15px; color: var(--lighter);">Risk Score Breakdown</h4>
                            <canvas id="riskChart" width="400" height="200"></canvas>
                            <div style="margin-top: 15px; padding-top: 15px; border-top: 1px solid rgba(255,255,255,0.1);">
                                <p style="font-size: 0.85rem; color: #8b9bb4; line-height: 1.6;">
                                    <strong>Chart Explanation:</strong> This bar chart displays the risk scoring breakdown, comparing AI-based scoring (blue) 
                                    with Rule-based scoring (green). The final score is calculated as a weighted average (50% AI, 50% Rule-based). 
                                    Higher scores indicate greater risk. Final Risk Level thresholds: Critical (≥75), High (≥55), Medium (≥25), Low (&lt;25).
                                </p>
                            </div>
                        </div>
                    </div>
                </div>
            `;
            
            // File Behavior Visualization Chart
            html += `
                <div class="analysis-section threat-visual-section">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(255, 87, 34, 0.2); color: #ff5722;">
                            <i class="fas fa-project-diagram"></i>
                        </div>
                        <div>
                            <div class="section-title">✓ File Behavior Visualization</div>
                            <div class="section-subtitle">Comprehensive visual analysis of file behaviors and patterns</div>
                        </div>
                    </div>
                    <div style="background: rgba(255,255,255,0.05); padding: 20px; border-radius: 12px;">
                        <div class="behavior-chart-wrapper">
                            <canvas id="behaviorChart"></canvas>
                        </div>
                        <div style="margin-top: 15px; padding-top: 15px; border-top: 1px solid rgba(255,255,255,0.1);">
                            <p style="font-size: 0.85rem; color: #8b9bb4; line-height: 1.6;">
                                <strong>Chart Explanation:</strong> This radar chart visualizes different file behavior dimensions including network operations, 
                                file operations, process manipulation, obfuscation indicators, and suspicious patterns. The chart provides a comprehensive 
                                overview of the file's behavioral profile across multiple security dimensions.
                            </p>
                        </div>
                    </div>
                </div>
            `;
            
            // File Information Section
            html += `
                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon">
                            <i class="fas fa-info-circle"></i>
                        </div>
                        <div>
                            <div class="section-title">File Information</div>
                            <div class="section-subtitle">Detailed file metadata and properties</div>
                        </div>
                    </div>
                    <div class="info-grid">
                        <div class="info-card">
                            <h4><i class="fas fa-file"></i> FILENAME</h4>
                            <p>${escapeHtml(result.file_info.filename)}</p>
                        </div>
                        <div class="info-card">
                            <h4><i class="fas fa-weight"></i> FILE SIZE</h4>
                            <p>${formatFileSize(result.file_info.size)}</p>
                        </div>
                        <div class="info-card">
                            <h4><i class="fas fa-code"></i> FILE TYPE</h4>
                            <p>${escapeHtml(result.file_info.file_type)}</p>
                        </div>
                        <div class="info-card">
                            <h4><i class="fas fa-fingerprint"></i> MD5 HASH</h4>
                            <p style="font-size: 0.9rem;">${escapeHtml(result.file_info.md5)}</p>
                        </div>
                        <div class="info-card">
                            <h4><i class="fas fa-fingerprint"></i> SHA256 HASH</h4>
                            <p style="font-size: 0.9rem;">${escapeHtml(result.file_info.sha256)}</p>
                        </div>
                        <div class="info-card">
                            <h4><i class="fas fa-clock"></i> ANALYSIS TIME</h4>
                            <p>${escapeHtml(result.file_info.upload_time)}</p>
                        </div>
                    </div>
                </div>
            `;
            
            // Threats Section
            html += `
                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon">
                            <i class="fas fa-shield-alt"></i>
                        </div>
                        <div>
                            <div class="section-title">Threat Detection</div>
                            <div class="section-subtitle">Security issues and malicious patterns identified</div>
                        </div>
                    </div>
                    <ul class="threat-list">
            `;
            
            if (result.threats && result.threats.length > 0) {
                result.threats.forEach(threat => {
                    const threatLevel = getThreatLevel(threat);
                    html += `
                        <li class="threat-item ${threatLevel}">
                            <div class="threat-icon">${getThreatIcon(threatLevel)}</div>
                            <div class="threat-content">
                                <div class="threat-title">${escapeHtml(threat)}</div>
                                <div class="threat-description">${getThreatDescription(threat)}</div>
                            </div>
                        </li>
                    `;
                });
            } else {
                html += `
                    <li class="threat-item low">
                        <div class="threat-icon">OK</div>
                        <div class="threat-content">
                            <div class="threat-title">No Threats Detected</div>
                            <div class="threat-description">The file appears to be clean based on current analysis</div>
                        </div>
                    </li>
                `;
            }
            
            html += `</ul></div>`;
            
            // Static Analysis Details
            if (result.static_analysis) {
                for (const [analysisType, analysisData] of Object.entries(result.static_analysis)) {
                    if (analysisData && Object.keys(analysisData).length > 0) {
                        const analysisConfig = getAnalysisConfig(analysisType);
                        
                        html += `
                            <div class="analysis-section">
                                <div class="section-header">
                                    <div class="section-icon" style="background: ${analysisConfig.color}">
                                        <i class="${analysisConfig.icon}"></i>
                                    </div>
                                    <div>
                                        <div class="section-title">${analysisConfig.title}</div>
                                        <div class="section-subtitle">${analysisConfig.subtitle}</div>
                                    </div>
                                </div>
                        `;
                        
                        // Special handling for script analysis
                        if (analysisType === 'script_analysis' && analysisData.file_statistics) {
                            html += renderScriptAnalysis(analysisData);
                        } else {
                            html += renderGenericAnalysis(analysisData);
                        }
                        
                        html += `</div>`;
                    }
                }
            }
            
            // Warnings Section
            if (result.warnings && result.warnings.length > 0) {
                html += `
                    <div class="analysis-section">
                        <div class="section-header">
                            <div class="section-icon" style="background: rgba(255, 193, 7, 0.2); color: var(--warning);">
                                <i class="fas fa-exclamation-triangle"></i>
                            </div>
                            <div>
                                <div class="section-title">Analysis Warnings</div>
                                <div class="section-subtitle">Additional information and limitations</div>
                            </div>
                        </div>
                        <ul class="threat-list">
                `;
                
                result.warnings.forEach(warning => {
                    html += `
                        <li class="threat-item medium">
                            <div class="threat-icon">!</div>
                            <div class="threat-content">
                                <div class="threat-title">${escapeHtml(warning)}</div>
                                <div class="threat-description">This may affect the completeness of the analysis</div>
                            </div>
                        </li>
                    `;
                });
                
                html += `</ul></div>`;
            }
            
            // AI Scoring Section
            if (result.ai_scoring) {
                html += `
                    <div class="analysis-section">
                        <div class="section-header">
                            <div class="section-icon" style="background: rgba(0, 102, 204, 0.2); color: var(--primary);">
                                <i class="fas fa-brain"></i>
                            </div>
                            <div>
                                <div class="section-title">AI Scoring Analysis</div>
                                <div class="section-subtitle">Machine learning based risk assessment</div>
                            </div>
                        </div>
                        <div class="info-grid">
                            <div class="info-card">
                                <h4><i class="fas fa-chart-line"></i> AI SCORE</h4>
                                <p style="font-size: 1.5rem; font-weight: bold; color: var(--primary);">${result.ai_scoring.ai_score || 0}/100</p>
                            </div>
                            <div class="info-card">
                                <h4><i class="fas fa-shield-alt"></i> AI RISK LEVEL</h4>
                                <p style="font-size: 1.2rem; font-weight: bold;">${result.ai_scoring.ai_risk_level || 'Unknown'}</p>
                            </div>
                            <div class="info-card">
                                <h4><i class="fas fa-percentage"></i> CONFIDENCE</h4>
                                <p style="font-size: 1.2rem;">${((result.ai_scoring.confidence || 0) * 100).toFixed(1)}%</p>
                            </div>
                            ${result.final_score ? `
                            <div class="info-card">
                                <h4><i class="fas fa-trophy"></i> FINAL SCORE</h4>
                                <p style="font-size: 1.5rem; font-weight: bold; color: var(--danger);">${result.final_score}/100</p>
                            </div>
                            ` : ''}
                        </div>
                        ${result.final_risk ? `
                        <div style="margin-top: 20px; padding: 15px; background: rgba(255,255,255,0.02); border-radius: 8px;">
                            <h5 style="margin-bottom: 10px; color: var(--lighter);">Score Breakdown:</h5>
                            <div class="analysis-details">
                                <div class="detail-item">
                                    <span class="detail-label">AI Score (50% weight)</span>
                                    <span class="detail-value">${result.final_risk.ai_score || 0}</span>
                                </div>
                                <div class="detail-item">
                                    <span class="detail-label">Rule Score (50% weight)</span>
                                    <span class="detail-value">${result.final_risk.rule_score || 0}</span>
                                </div>
                                <div class="detail-item">
                                    <span class="detail-label">Final Score</span>
                                    <span class="detail-value" style="font-weight: bold;">${result.final_risk.final_score || 0}</span>
                                </div>
                            </div>
                        </div>
                        ` : ''}
                    </div>
                `;
            }
            
            // Native Engine / Advanced Behavior Analysis
            if (result.sandbox_behavior && Object.keys(result.sandbox_behavior).length > 0 && result.sandbox_behavior.executed) {
                const native = result.sandbox_behavior;
                const summary = native.summary || {};
                html += `
                    <div class="analysis-section">
                        <div class="section-header">
                            <div class="section-icon" style="background: rgba(0, 102, 204, 0.2); color: var(--primary-light);">
                                <i class="fas fa-terminal"></i>
                            </div>
                            <div>
                                <div class="section-title">Native Engine Analysis</div>
                                <div class="section-subtitle">Advanced syscall, network, and memory-based analysis</div>
                            </div>
                        </div>
                        
                        <div class="stats-grid" style="margin-bottom: 30px;">
                            <div class="stat-card ${summary.risk_score > 50 ? 'danger' : summary.risk_score > 25 ? 'warning' : 'success'}">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Risk Score</h3>
                                        <div class="stat-number">${summary.risk_score || 0}</div>
                                        <div class="stat-trend">Native analysis</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-chart-line"></i>
                                    </div>
                                </div>
                            </div>
                            <div class="stat-card warning">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Total Operations</h3>
                                        <div class="stat-number">${summary.total_operations || 0}</div>
                                        <div class="stat-trend">System behaviors</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-cogs"></i>
                                    </div>
                                </div>
                            </div>
                            <div class="stat-card ${summary.suspicious_count > 0 ? 'danger' : ''}">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Suspicious Items</h3>
                                        <div class="stat-number">${summary.suspicious_count || 0}</div>
                                        <div class="stat-trend">${summary.critical_count || 0} critical</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-exclamation-triangle"></i>
                                    </div>
                                </div>
                            </div>
                        </div>
                        
                        ${native.syscalls && native.syscalls.length > 0 ? `
                        <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px; margin-bottom: 20px;">
                            <h4 style="color: var(--lighter); margin-bottom: 15px;"><i class="fas fa-code"></i> System Calls (${native.syscalls.length})</h4>
                            <div class="analysis-grid">
                                ${native.syscalls.slice(0, 10).map(call => `
                                    <div style="background: rgba(255,255,255,0.03); padding: 12px; border-radius: 8px; border-left: 3px solid ${call.risk === 'critical' ? 'var(--danger)' : call.risk === 'high' ? 'var(--warning)' : 'var(--success)'};">
                                        <div style="font-weight: 600; color: var(--lighter); margin-bottom: 5px;">${escapeHtml(call.syscall)}</div>
                                        <div style="font-size: 0.85rem; color: #8b9bb4;">
                                            <span style="color: ${call.risk === 'critical' ? 'var(--danger)' : call.risk === 'high' ? 'var(--warning)' : 'var(--success)'}; font-weight: 600;">${call.risk.toUpperCase()}</span>
                                            <span style="margin-left: 10px;">${escapeHtml(call.category)}</span>
                                        </div>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                        ` : ''}
                        
                        ${native.api_calls && native.api_calls.length > 0 ? `
                        <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px; margin-bottom: 20px;">
                            <h4 style="color: var(--lighter); margin-bottom: 15px;"><i class="fas fa-plug"></i> Suspicious API Calls (${native.api_calls.length})</h4>
                            <div class="analysis-grid">
                                ${native.api_calls.slice(0, 10).map(api => `
                                    <div style="background: rgba(255,255,255,0.03); padding: 12px; border-radius: 8px; border-left: 3px solid var(--danger);">
                                        <div style="font-weight: 600; color: var(--lighter);">${escapeHtml(api.api)}</div>
                                        <div style="font-size: 0.85rem; color: #8b9bb4; margin-top: 3px;">HIGH RISK</div>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                        ` : ''}
                        
                        ${native.file_operations && native.file_operations.length > 0 ? `
                        <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px; margin-bottom: 20px;">
                            <h4 style="color: var(--lighter); margin-bottom: 15px;"><i class="fas fa-file"></i> File Operations (${native.file_operations.length})</h4>
                            <div class="analysis-grid">
                                ${native.file_operations.slice(0, 8).map(op => `
                                    <div style="background: rgba(255,255,255,0.03); padding: 15px; border-radius: 8px; border-left: 3px solid ${op.risk === 'high' ? 'var(--danger)' : op.risk === 'medium' ? 'var(--warning)' : 'var(--success)'};">
                                        <div style="font-weight: 600; color: var(--lighter); margin-bottom: 8px;">
                                            <i class="fas fa-${op.operation === 'access' ? 'folder-open' : op.operation === 'delete' ? 'trash' : 'copy'}"></i> ${escapeHtml(op.operation.toUpperCase())}
                                            <span style="margin-left: 8px; font-size: 0.75rem; padding: 2px 6px; background: ${op.risk === 'high' ? 'rgba(220,53,69,0.2)' : op.risk === 'medium' ? 'rgba(255,193,7,0.2)' : 'rgba(40,167,69,0.2)'}; border-radius: 4px; color: ${op.risk === 'high' ? 'var(--danger)' : op.risk === 'medium' ? 'var(--warning)' : 'var(--success)'};">
                                                ${op.risk ? op.risk.toUpperCase() : 'LOW'} RISK
                                            </span>
                                        </div>
                                        ${op.path ? `<div style="font-size: 0.85rem; color: #8b9bb4; margin-bottom: 5px; word-break: break-all;"><strong>Path:</strong> ${escapeHtml(op.path)}</div>` : ''}
                                        ${op.pattern ? `<div style="font-size: 0.85rem; color: #8b9bb4; margin-bottom: 5px;"><strong>Pattern:</strong> ${escapeHtml(op.pattern)}</div>` : ''}
                                        ${op.description ? `<div style="font-size: 0.85rem; color: var(--lighter); margin-top: 8px; padding: 8px; background: rgba(0,102,204,0.1); border-radius: 4px; border-left: 2px solid var(--primary);">
                                            <i class="fas fa-info-circle"></i> ${renderMarkdown(op.description)}
                                        </div>` : ''}
                                        ${op.evidence ? `<div style="font-size: 0.75rem; color: #8b9bb4; margin-top: 5px; font-style: italic;">Evidence: ${escapeHtml(op.evidence)}</div>` : ''}
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                        ` : ''}
                        
                        ${native.code_injection_attempts && native.code_injection_attempts.length > 0 ? `
                        <div style="background: rgba(220,53,69,0.1); border: 2px solid var(--danger); padding: 20px; border-radius: 12px; margin-bottom: 20px;">
                            <h4 style="color: var(--danger); margin-bottom: 15px;"><i class="fas fa-bug"></i> Code Injection Attempts (${native.code_injection_attempts.length})</h4>
                            <div class="analysis-grid">
                                ${native.code_injection_attempts.map(inj => `
                                    <div style="background: rgba(220,53,69,0.2); padding: 12px; border-radius: 8px;">
                                        <div style="font-weight: 600; color: var(--danger); margin-bottom: 5px;">${escapeHtml(inj.type)}</div>
                                        <div style="font-size: 0.85rem; color: var(--lighter);">${escapeHtml(inj.pattern)}</div>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                        ` : ''}
                        
                        ${native.defense_evasion && native.defense_evasion.length > 0 ? `
                        <div style="background: rgba(255,193,7,0.1); border: 2px solid var(--warning); padding: 20px; border-radius: 12px; margin-bottom: 20px;">
                            <h4 style="color: var(--warning); margin-bottom: 15px;"><i class="fas fa-user-secret"></i> Defense Evasion (${native.defense_evasion.length})</h4>
                            <div class="analysis-grid">
                                ${native.defense_evasion.slice(0, 8).map(ev => `
                                    <div style="background: rgba(255,193,7,0.2); padding: 12px; border-radius: 8px;">
                                        <div style="font-weight: 600; color: var(--warning); margin-bottom: 5px;">${escapeHtml(ev.technique)}</div>
                                        <div style="font-size: 0.85rem; color: #8b9bb4;">${escapeHtml(ev.category)}</div>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                        ` : ''}
                    </div>
                `;
            }
            
            // Strelka Analysis Results
            if (result.strelka_analysis && result.strelka_analysis.status === 'completed') {
                const strelka = result.strelka_analysis;
                html += `
                    <div class="analysis-section">
                        <div class="section-header">
                            <div class="section-icon" style="background: rgba(0, 102, 204, 0.2); color: var(--primary);">
                                <i class="fas fa-shield-virus"></i>
                            </div>
                            <div>
                                <div class="section-title">Strelka Multi-Engine Analysis</div>
                                <div class="section-subtitle">Advanced malware scanning with multiple antivirus engines</div>
                            </div>
                        </div>
                        
                        <div class="stats-grid" style="margin-bottom: 30px;">
                            <div class="stat-card ${strelka.infected_count > 0 ? 'danger' : 'success'}">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Infected Scanners</h3>
                                        <div class="stat-number">${strelka.infected_count || 0}</div>
                                        <div class="stat-trend">Out of ${strelka.total_scanners || 0} scanners</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-virus"></i>
                                    </div>
                                </div>
                            </div>
                            <div class="stat-card">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Total Scanners</h3>
                                        <div class="stat-number">${strelka.total_scanners || 0}</div>
                                        <div class="stat-trend">Active engines</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-cogs"></i>
                                    </div>
                                </div>
                            </div>
                            <div class="stat-card ${strelka.events && strelka.events.length > 0 ? 'warning' : ''}">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>YARA Events</h3>
                                        <div class="stat-number">${strelka.events ? strelka.events.length : 0}</div>
                                        <div class="stat-trend">Pattern matches</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-flag"></i>
                                    </div>
                                </div>
                            </div>
                        </div>

                        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 25px; margin-bottom: 30px;">
                            <div style="background: rgba(255,255,255,0.05); padding: 20px; border-radius: 12px;">
                                <h4 style="margin-bottom: 15px; color: var(--lighter);">Scanner Status</h4>
                                <canvas id="strelkaMainChart" width="400" height="200"></canvas>
                            </div>
                            <div style="background: rgba(255,255,255,0.05); padding: 20px; border-radius: 12px;">
                                <h4 style="margin-bottom: 15px; color: var(--lighter);">Infection Rate</h4>
                                <canvas id="strelkaInfectionMainChart" width="400" height="200"></canvas>
                            </div>
                        </div>

                        ${strelka.scanners && Object.keys(strelka.scanners).length > 0 ? `
                            <div class="analysis-details" style="margin-top: 20px;">
                                <h4 style="color: var(--lighter); margin-bottom: 15px;">Scanner Details</h4>
                                <div class="analysis-grid">
                        ` : ''}
                `;

                if (strelka.scanners && Object.keys(strelka.scanners).length > 0) {
                    for (const [scannerName, scannerResult] of Object.entries(strelka.scanners)) {
                        const isInfected = scannerResult.infected || false;
                        const threat = scannerResult.threat || 'Clean';
                        
                        html += `
                            <div class="analysis-card">
                                <h4>
                                    <i class="fas fa-${isInfected ? 'virus' : 'check-circle'}"></i> 
                                    ${escapeHtml(scannerName)}
                                    <span class="risk-tag ${isInfected ? 'critical' : 'low'}">
                                        ${isInfected ? 'INFECTED' : 'CLEAN'}
                                    </span>
                                </h4>
                        <div class="analysis-details">
                                <div class="detail-item">
                                        <span class="detail-label">Status</span>
                                        <span class="detail-value" style="color: ${isInfected ? 'var(--danger)' : 'var(--success)'};">
                                            ${isInfected ? 'Infected' : 'Clean'}
                                        </span>
                                </div>
                                    ${isInfected ? `
                                <div class="detail-item">
                                        <span class="detail-label">Threat</span>
                                        <span class="detail-value">${escapeHtml(threat)}</span>
                                </div>
                                    ` : ''}
                                    ${scannerResult.scan_result ? `
                                <div class="detail-item">
                                        <span class="detail-label">Details</span>
                                        <span class="detail-value" style="font-size: 0.85rem; word-break: break-all;">
                                            ${escapeHtml(JSON.stringify(scannerResult.scan_result).substring(0, 150))}...
                                        </span>
                                </div>
                            ` : ''}
                                </div>
                            </div>
                        `;
                    }
                }

                // Events
                if (strelka.events && strelka.events.length > 0) {
                    html += `
                            </div>
                        </div>
                        <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px; margin-top: 20px; max-height: 300px; overflow-y: auto;">
                            <h4 style="color: var(--lighter); margin-bottom: 15px;">YARA Events & Patterns (${strelka.events.length})</h4>
                            <ul style="list-style: none; padding: 0;">
                    `;

                    strelka.events.slice(0, 15).forEach((event, index) => {
                        html += `
                            <li style="padding: 10px; margin-bottom: 8px; background: rgba(255,255,255,0.02); border-radius: 8px; border-left: 3px solid var(--warning);">
                                <strong style="color: var(--warning);">Event #${index + 1}:</strong>
                                <span style="color: #8b9bb4; margin-left: 10px;">${escapeHtml(event.rule || JSON.stringify(event))}</span>
                            </li>
                        `;
                    });

                    if (strelka.events.length > 15) {
                        html += `
                            <li style="padding: 10px; text-align: center; color: #8b9bb4;">
                                ... and ${strelka.events.length - 15} more events
                            </li>
                        `;
                    }

                    html += `</ul></div>`;
                } else {
                    html += `</div></div>`;
                }

                html += `</div>`;
            } else if (result.strelka_analysis && result.strelka_analysis.status === 'error') {
                html += `
                    <div class="analysis-section">
                        <div class="section-header">
                            <div class="section-icon" style="background: rgba(255, 193, 7, 0.2); color: var(--warning);">
                                <i class="fas fa-exclamation-triangle"></i>
                            </div>
                            <div>
                                <div class="section-title">Strelka Analysis</div>
                                <div class="section-subtitle">Analysis unavailable</div>
                            </div>
                        </div>
                        <div class="alert alert-warning">
                            <strong>Strelka analysis failed:</strong> ${escapeHtml(result.strelka_analysis.error || 'Unknown error')}
                        </div>
                    </div>
                `;
            }
            
            // Litterbox Dynamic Analysis Results
            if (result.litterbox_analysis) {
                const litterbox = result.litterbox_analysis;
                console.log('Litterbox analysis data:', litterbox);
                
                if (litterbox.status === 'completed') {
                    const lb_result = litterbox.litterbox_result || {};
                    console.log('Litterbox result:', lb_result);
                    
                    html += `
                        <div class="analysis-section">
                            <div class="section-header">
                                <div class="section-icon" style="background: rgba(220, 53, 69, 0.2); color: var(--danger);">
                                    <i class="fas fa-test-tube"></i>
                                </div>
                                <div>
                                    <div class="section-title">Litterbox Dynamic Analysis</div>
                                    <div class="section-subtitle">Behavioral malware analysis and monitoring</div>
                                </div>
                            </div>
                            
                            <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px; margin-bottom: 20px;">
                                <div class="stats-grid">
                                    <div class="stat-card success">
                                        <div class="stat-content">
                                            <div class="stat-info">
                                                <h3>Analysis Status</h3>
                                                <div class="stat-number">COMPLETED</div>
                                                <div class="stat-trend">Dynamic analysis results</div>
                                            </div>
                                            <div class="stat-icon">
                                                <i class="fas fa-shield-check"></i>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            </div>
                            
                            <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px;">
                                <h4 style="color: var(--lighter); margin-bottom: 15px;">File Information</h4>
                                <div class="analysis-details">
                                    ${lb_result.file_info ? `
                                <div class="detail-item">
                                            <span class="detail-label">File Type</span>
                                            <span class="detail-value">${escapeHtml(lb_result.file_info.detected_type?.type || 'Unknown')}</span>
                                        </div>
                                        <div class="detail-item">
                                            <span class="detail-label">Family</span>
                                            <span class="detail-value">${escapeHtml(lb_result.file_info.detected_type?.family || 'Unknown')}</span>
                                        </div>
                                        <div class="detail-item">
                                            <span class="detail-label">Entropy</span>
                                            <span class="detail-value">${escapeHtml(String(lb_result.file_info.entropy || 'N/A'))}</span>
                                        </div>
                                        <div class="detail-item">
                                            <span class="detail-label">Risk Level</span>
                                            <span class="detail-value">${escapeHtml(lb_result.file_info.entropy_analysis?.detection_risk || 'Unknown')}</span>
                                        </div>
                                    ` : '<p style="color: #8b9bb4;">No detailed file information available</p>'}
                                </div>
                            </div>
                            
                            <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px; margin-top: 20px;">
                                <h4 style="color: var(--lighter); margin-bottom: 15px;">Full Analysis Details</h4>
                                <pre style="background: var(--darker); padding: 15px; border-radius: 8px; overflow-x: auto; color: #8b9bb4; font-size: 0.9rem; white-space: pre-wrap; word-wrap: break-word;">${escapeHtml(JSON.stringify(lb_result, null, 2))}</pre>
                            </div>
                        </div>
                    `;
                } else if (litterbox.status === 'error') {
                    html += `
                        <div class="analysis-section">
                            <div class="section-header">
                                <div class="section-icon" style="background: rgba(255, 193, 7, 0.2); color: var(--warning);">
                                    <i class="fas fa-test-tube"></i>
                                </div>
                                <div>
                                    <div class="section-title">Litterbox Dynamic Analysis</div>
                                    <div class="section-subtitle">Analysis unavailable</div>
                                </div>
                            </div>
                            <div class="alert alert-warning">
                                <strong>Litterbox analysis failed:</strong> ${escapeHtml(litterbox.error || 'Unknown error')}
                            </div>
                        </div>
                    `;
                } else if (litterbox.status === 'disabled') {
                    html += `
                        <div class="analysis-section">
                            <div class="section-header">
                                <div class="section-icon" style="background: rgba(108, 117, 125, 0.2); color: var(--secondary);">
                                    <i class="fas fa-test-tube"></i>
                                </div>
                                <div>
                                    <div class="section-title">Litterbox Dynamic Analysis</div>
                                    <div class="section-subtitle">Integration disabled</div>
                                </div>
                            </div>
                            <div class="alert alert-warning">
                                <strong>Litterbox is disabled:</strong> ${escapeHtml(litterbox.message || 'Integration not available')}
                            </div>
                        </div>
                    `;
                }
            }

            // CAPE Sandbox Analysis
            if (result.cape_analysis) {
                const cape = result.cape_analysis;
                if (cape.status === 'completed') {
                    const severity = cape.severity || 'Unknown';
                    const severityClass = (severity === 'Critical' || severity === 'High') ? 'danger' : (severity === 'Medium' ? 'warning' : 'success');
                    let numericScore = cape.score;
                    if (numericScore === null || numericScore === undefined) {
                        const severityScoreMap = {
                            'Critical': 9,
                            'High': 7,
                            'Medium': 5,
                            'Low': 2
                        };
                        if (severityScoreMap[severity]) {
                            numericScore = severityScoreMap[severity];
                        } else if (cape.signature_hits?.length) {
                            numericScore = Math.min(6 + cape.signature_hits.length * 0.5, 10);
                        } else if (cape.behavior_summary && Object.values(cape.behavior_summary).some(list => list?.length)) {
                            numericScore = 4;
                        }
                    }
                    const scoreText = (numericScore || numericScore === 0) ? Number(numericScore).toFixed(1) : 'N/A';
                    const submission = cape.submission || {};
                    const execution = cape.execution || {};
                    const durationSeconds = execution.duration_seconds ?? submission.duration_seconds;
                    const durationText = formatDuration(durationSeconds);
                    const startedAt = execution.started || submission.submitted_at;
                    const completedAt = execution.ended || submission.completed_at;
                    const startedText = formatDateTime(startedAt);
                    const completedText = formatDateTime(completedAt);
                    const machine = execution.machine || submission.machine || 'Auto-selected VM';
                    const networkSummary = cape.network_summary || {};
                    const networkIndicators = cape.network_indicators || {};
                    const signatureHits = cape.signature_hits || [];
                    const processes = cape.processes || [];
                    const droppedFiles = cape.dropped_files || [];
                    const families = cape.malware_families || [];
                    const httpSamples = networkIndicators.http || [];
                    const domainSamples = networkIndicators.domains || [];
                    const ipSamples = networkIndicators.ips || [];
                    const dnsSamples = networkIndicators.dns || [];
                    const behavior = cape.behavior_summary || {};
                    const payloads = cape.payloads || [];
                    const target = cape.target || {};
                    const targetFile = target.file || {};
                    const behaviorKeys = ['accessed_files','modified_files','registry_keys','registry_read_keys','registry_written_keys','executed_commands','resolved_apis','mutexes'];
                    const hasBehavior = behaviorKeys.some(key => hasCapeItems(behavior[key]));

                    html += `
                        <div class="analysis-section">
                            <div class="section-header">
                                <div class="section-icon" style="background: rgba(255, 69, 0, 0.2); color: var(--danger);">
                                    <i class="fas fa-biohazard"></i>
                                </div>
                                <div>
                                    <div class="section-title">CAPE Dynamic Sandbox</div>
                                    <div class="section-subtitle">Full-system detonation with behavioral telemetry</div>
                                </div>
                                ${cape.analysis_url ? `
                                <div style="margin-left: auto;">
                                    <a href="${escapeHtml(cape.analysis_url)}" target="_blank" style="color: var(--primary); font-weight: 600;">
                                        <i class="fas fa-external-link-alt"></i> Open CAPE report
                                    </a>
                                </div>` : ''}
                            </div>

                            <div class="stats-grid" style="margin-bottom: 30px;">
                                <div class="stat-card ${severityClass}">
                                    <div class="stat-content">
                                        <div class="stat-info">
                                            <h3>Severity</h3>
                                            <div class="stat-number">${escapeHtml(severity)}</div>
                                            <div class="stat-trend">Score: ${escapeHtml(String(scoreText))}</div>
                                        </div>
                                        <div class="stat-icon">
                                            <i class="fas fa-fire"></i>
                                        </div>
                                    </div>
                                </div>
                                <div class="stat-card">
                                    <div class="stat-content">
                                        <div class="stat-info">
                                            <h3>Execution Window</h3>
                                            <div class="stat-number">${escapeHtml(durationText)}</div>
                                            <div class="stat-trend">${escapeHtml(machine)}</div>
                                        </div>
                                        <div class="stat-icon">
                                            <i class="fas fa-stopwatch"></i>
                                        </div>
                                    </div>
                                </div>
                                <div class="stat-card">
                                    <div class="stat-content">
                                        <div class="stat-info">
                                            <h3>Network IOCs</h3>
                                            <div class="stat-number">${escapeHtml(String(networkSummary.domains || 0))}D / ${escapeHtml(String(networkSummary.http_requests || 0))}H</div>
                                            <div class="stat-trend">${escapeHtml(String(networkSummary.hosts || 0))} hosts observed</div>
                                        </div>
                                        <div class="stat-icon">
                                            <i class="fas fa-network-wired"></i>
                                        </div>
                                    </div>
                                </div>
                                <div class="stat-card">
                                    <div class="stat-content">
                                        <div class="stat-info">
                                            <h3>Target File</h3>
                                            <div class="stat-number" style="font-size: 1.25rem;">${escapeHtml(targetFile.name || 'Unknown')}</div>
                                            <div class="stat-trend">${escapeHtml(target.category || 'File task')}</div>
                                        </div>
                                        <div class="stat-icon">
                                            <i class="fas fa-file-code"></i>
                                        </div>
                                    </div>
                                </div>
                            </div>

                            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 25px; margin-bottom: 30px;">
                                <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px;">
                                    <h4 style="margin-bottom: 12px; color: var(--lighter);">Submission Timeline</h4>
                                    <div class="analysis-details">
                                        <div class="detail-item">
                                            <span class="detail-label">Submitted</span>
                                            <span class="detail-value">${escapeHtml(startedText)}</span>
                                        </div>
                                        <div class="detail-item">
                                            <span class="detail-label">Completed</span>
                                            <span class="detail-value">${escapeHtml(completedText)}</span>
                                        </div>
                                        <div class="detail-item">
                                            <span class="detail-label">Duration</span>
                                            <span class="detail-value">${escapeHtml(durationText)}</span>
                                        </div>
                                        <div class="detail-item">
                                            <span class="detail-label">Virtual Machine</span>
                                            <span class="detail-value">${escapeHtml(machine)}</span>
                                        </div>
                                    </div>
                                </div>
                                <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px;">
                                    <h4 style="margin-bottom: 12px; color: var(--lighter);">Target Details</h4>
                                    <div class="analysis-details">
                                        <div class="detail-item">
                                            <span class="detail-label">Size</span>
                                            <span class="detail-value">${targetFile.size ? escapeHtml(formatFileSize(targetFile.size)) : 'Unknown'}</span>
                                        </div>
                                        <div class="detail-item">
                                            <span class="detail-label">Type</span>
                                            <span class="detail-value">${escapeHtml(targetFile.type || 'Unknown')}</span>
                                        </div>
                                        <div class="detail-item">
                                            <span class="detail-label">SHA256</span>
                                            <span class="detail-value" style="font-size: 0.75rem; word-break: break-all;">${escapeHtml(targetFile.sha256 || 'N/A')}</span>
                                        </div>
                                    </div>
                                </div>
                            </div>

                            ${families.length ? `
                            <div style="margin-bottom: 20px;">
                                <h4 style="color: var(--lighter); margin-bottom: 10px;">Detected Families</h4>
                                <div style="display: flex; flex-wrap: wrap; gap: 10px;">
                                    ${families.map(fam => `<span style="padding: 6px 12px; border-radius: 999px; background: rgba(255,69,0,0.15); border: 1px solid rgba(255,69,0,0.3); color: var(--danger); font-size: 0.85rem;">${escapeHtml(fam)}</span>`).join('')}
                                </div>
                            </div>` : ''}

                            ${signatureHits.length ? `
                            <div style="margin-bottom: 30px;">
                                <h4 style="color: var(--lighter); margin-bottom: 15px;">Signature Hits (${signatureHits.length})</h4>
                                <div class="analysis-grid">
                                    ${signatureHits.slice(0, 4).map(hit => `
                                        <div class="analysis-card">
                                            <h5><i class="fas fa-radiation"></i> ${escapeHtml(hit.name || 'Unknown Signature')}</h5>
                                            <div class="detail-item">
                                                <span class="detail-label">Severity</span>
                                                <span class="detail-value">${escapeHtml(String(hit.severity ?? 'N/A'))}</span>
                                            </div>
                                            ${hit.description ? `
                                            <div class="detail-item">
                                                <span class="detail-label">Description</span>
                                                <span class="detail-value" style="white-space: normal;">${escapeHtml(hit.description)}</span>
                                            </div>` : ''}
                                        </div>
                                    `).join('')}
                                </div>
                            </div>` : ''}

                            ${hasBehavior ? `
                            <div style="margin-bottom: 30px;">
                                <div class="section-header" style="margin-bottom: 15px;">
                                    <div class="section-icon" style="background: rgba(255,255,255,0.1); color: var(--warning);">
                                        <i class="fas fa-list-alt"></i>
                                    </div>
                                    <div>
                                        <div class="section-title" style="font-size: 1.1rem;">Behavioral Spotlight</div>
                                        <div class="section-subtitle">Registry, filesystem, and command activity captured during execution</div>
                                    </div>
                                </div>
                                <div class="analysis-grid">
                                    ${hasCapeItems(behavior.accessed_files) ? `
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-folder-open"></i> Accessed Files (${behavior.accessed_files.length})</h5>
                                        ${renderCapeList(behavior.accessed_files, 'fa-file-alt')}
                                    </div>` : ''}
                                    ${hasCapeItems(behavior.modified_files) ? `
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-edit"></i> Modified / Dropped Files (${behavior.modified_files.length})</h5>
                                        ${renderCapeList(behavior.modified_files, 'fa-pen-square')}
                                    </div>` : ''}
                                    ${hasCapeItems(behavior.registry_keys) ? `
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-database"></i> Registry Keys (${behavior.registry_keys.length})</h5>
                                        ${renderCapeList(behavior.registry_keys, 'fa-key')}
                                    </div>` : ''}
                                    ${hasCapeItems(behavior.registry_read_keys) ? `
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-eye"></i> Registry Reads (${behavior.registry_read_keys.length})</h5>
                                        ${renderCapeList(behavior.registry_read_keys, 'fa-eye')}
                                    </div>` : ''}
                                    ${hasCapeItems(behavior.registry_written_keys) ? `
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-pen"></i> Registry Writes (${behavior.registry_written_keys.length})</h5>
                                        ${renderCapeList(behavior.registry_written_keys, 'fa-pen')}
                                    </div>` : ''}
                                    ${hasCapeItems(behavior.executed_commands) ? `
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-terminal"></i> Executed Commands (${behavior.executed_commands.length})</h5>
                                        ${renderCapeList(behavior.executed_commands, 'fa-terminal')}
                                    </div>` : ''}
                                    ${hasCapeItems(behavior.resolved_apis) ? `
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-plug"></i> Resolved APIs (${behavior.resolved_apis.length})</h5>
                                        ${renderCapeList(behavior.resolved_apis, 'fa-plug')}
                                    </div>` : ''}
                                    ${hasCapeItems(behavior.mutexes) ? `
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-link"></i> Mutexes (${behavior.mutexes.length})</h5>
                                        ${renderCapeList(behavior.mutexes, 'fa-link')}
                                    </div>` : ''}
                                </div>
                            </div>` : ''}

                            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 25px; margin-bottom: 30px;">
                                <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px;">
                                    <h4 style="color: var(--lighter); margin-bottom: 15px;">HTTP Activity</h4>
                                    ${httpSamples.length ? `
                                    <ul style="list-style: none; padding: 0; margin: 0;">
                                        ${httpSamples.slice(0,5).map(item => `
                                            <li style="padding: 10px; border-bottom: 1px solid rgba(255,255,255,0.05);">
                                                <div style="font-weight: 600; color: var(--lighter);">${escapeHtml(item.method || 'GET')} ${escapeHtml(item.status ? String(item.status) : '')}</div>
                                                <div style="font-size: 0.85rem; color: #8b9bb4;">${escapeHtml(item.host || '')}${item.uri ? escapeHtml(item.uri) : ''}</div>
                                            </li>
                                        `).join('')}
                                    </ul>` : '<p style="color: #8b9bb4;">No HTTP traffic captured</p>'}
                                </div>
                                <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px;">
                                    <h4 style="color: var(--lighter); margin-bottom: 15px;">Domains, IPs & DNS</h4>
                                    ${domainSamples.length || ipSamples.length || dnsSamples.length ? `
                                    <div>
                                        ${domainSamples.slice(0,5).map(domain => `<div style="padding: 6px 0; color: #8b9bb4;"><i class="fas fa-globe-americas"></i> ${escapeHtml(domain || '')}</div>`).join('')}
                                        ${ipSamples.slice(0,5).map(ip => `<div style="padding: 6px 0; color: #8b9bb4;"><i class="fas fa-map-marker-alt"></i> ${escapeHtml(ip || '')}</div>`).join('')}
                                        ${dnsSamples.slice(0,5).map(entry => `<div style="padding: 6px 0; color: #8b9bb4;"><i class="fas fa-sitemap"></i> ${escapeHtml(entry.request || 'DNS Request')}</div>`).join('')}
                                    </div>` : '<p style="color: #8b9bb4;">No external indicators observed</p>'}
                                </div>
                            </div>

                            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 25px; margin-bottom: 30px;">
                                <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px;">
                                    <h4 style="color: var(--lighter); margin-bottom: 15px;">Process Tree Highlights</h4>
                                    ${processes.length ? `
                                    <ul style="list-style: none; padding: 0; margin: 0;">
                                        ${processes.slice(0,5).map(proc => `
                                            <li style="padding: 10px; border-bottom: 1px solid rgba(255,255,255,0.05);">
                                                <strong style="color: var(--lighter);">${escapeHtml(proc.name || 'Unknown')}</strong>
                                                <div style="font-size: 0.85rem; color: #8b9bb4;">PID ${escapeHtml(String(proc.pid || '?'))} • Parent ${escapeHtml(String(proc.ppid || '?'))}</div>
                                            </li>
                                        `).join('')}
                                    </ul>` : '<p style="color: #8b9bb4;">No process telemetry recorded</p>'}
                                </div>
                                <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px;">
                                    <h4 style="color: var(--lighter); margin-bottom: 15px;">Dropped Artifacts</h4>
                                    ${droppedFiles.length ? `
                                    <ul style="list-style: none; padding: 0; margin: 0;">
                                        ${droppedFiles.slice(0,5).map(file => `
                                            <li style="padding: 10px; border-bottom: 1px solid rgba(255,255,255,0.05);">
                                                <div style="font-weight: 600; color: var(--lighter);">${escapeHtml(file.name || 'Unknown File')}</div>
                                                <div style="font-size: 0.85rem; color: #8b9bb4;">${escapeHtml(file.type || 'N/A')} • ${file.size ? escapeHtml(formatFileSize(file.size)) : 'Unknown size'}</div>
                                            </li>
                                        `).join('')}
                                    </ul>` : '<p style="color: #8b9bb4;">No dropped files detected</p>'}
                                </div>
                            </div>

                            ${payloads.length ? `
                            <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px; margin-bottom: 30px;">
                                <h4 style="color: var(--lighter); margin-bottom: 15px;">Payloads & Extracted Artifacts (${payloads.length})</h4>
                                <div class="analysis-grid">
                                    ${payloads.slice(0,6).map(payload => `
                                        <div class="analysis-card">
                                            <h5><i class="fas fa-box-open"></i> ${escapeHtml(payload.name || 'Payload')}</h5>
                                            ${payload.family ? `
                                            <div class="detail-item">
                                                <span class="detail-label">Family</span>
                                                <span class="detail-value">${escapeHtml(payload.family)}</span>
                                            </div>` : ''}
                                            ${payload.path ? `
                                            <div class="detail-item">
                                                <span class="detail-label">Path</span>
                                                <span class="detail-value" style="font-size: 0.8rem; word-break: break-all;">${escapeHtml(payload.path)}</span>
                                            </div>` : ''}
                                            ${payload.sha256 ? `
                                            <div class="detail-item">
                                                <span class="detail-label">SHA256</span>
                                                <span class="detail-value" style="font-size: 0.75rem; word-break: break-all;">${escapeHtml(payload.sha256)}</span>
                                            </div>` : ''}
                                            ${payload.description ? `
                                            <div class="detail-item">
                                                <span class="detail-label">Description</span>
                                                <span class="detail-value">${escapeHtml(payload.description)}</span>
                                            </div>` : ''}
                                        </div>
                                    `).join('')}
                                </div>
                            </div>` : ''}

                            ${cape.report_excerpt ? `
                            <details style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px;">
                                <summary style="cursor: pointer; color: var(--primary); font-weight: 600;">
                                    <i class="fas fa-code"></i> CAPE JSON details
                                </summary>
                                ${renderCapeJsonExcerpt(cape.report_excerpt)}
                            </details>` : ''}
                        </div>
                    `;
                } else if (cape.status === 'disabled') {
                    html += `
                        <div class="analysis-section">
                            <div class="section-header">
                                <div class="section-icon" style="background: rgba(108, 117, 125, 0.2); color: var(--secondary);">
                                    <i class="fas fa-biohazard"></i>
                                </div>
                                <div>
                                    <div class="section-title">CAPE Dynamic Sandbox</div>
                                    <div class="section-subtitle">Integration disabled</div>
                                </div>
                            </div>
                            <div class="alert alert-warning">
                                ${escapeHtml(cape.message || 'CAPE sandbox integration is disabled.')}
                            </div>
                        </div>
                    `;
                } else {
                    html += `
                        <div class="analysis-section">
                            <div class="section-header">
                                <div class="section-icon" style="background: rgba(255, 193, 7, 0.2); color: var(--warning);">
                                    <i class="fas fa-biohazard"></i>
                                </div>
                                <div>
                                    <div class="section-title">CAPE Dynamic Sandbox</div>
                                    <div class="section-subtitle">Analysis unavailable</div>
                                </div>
                            </div>
                            <div class="alert alert-warning">
                                ${cape.status === 'timeout'
                                    ? 'CAPE analysis timed out. The sandbox is still processing the sample.'
                                    : `CAPE analysis failed: ${escapeHtml(cape.error || cape.message || 'Unknown error')}`}
                            </div>
                        </div>
                    `;
                }
            }
            
            // Zorbox AI Model Analysis Results
            if (result.zorbox_ai_analysis && result.zorbox_ai_analysis.status === 'completed') {
                const zorbox = result.zorbox_ai_analysis;
                const riskColors = {
                    'LOW': 'var(--success)',
                    'MEDIUM': 'var(--warning)',
                    'BIG': 'var(--danger)',
                    // Backward compatibility
                    'CLEAN': 'var(--success)',
                    'RISK': 'var(--warning)',
                    'BIG RISK': 'var(--danger)',
                    'Critical': 'var(--danger)',
                    'High': '#ff6b35',
                    'Medium': 'var(--warning)',
                    'Low': '#4dabf7',
                    'Very Low': 'var(--success)'
                };
                const riskColor = riskColors[zorbox.risk_level] || 'var(--lighter)';
                
                // Use risk_level from backend (already calculated based on confidence thresholds)
                const malwareDetectionText = zorbox.risk_level;
                
                html += `
                    <div class="analysis-section">
                        <div class="section-header">
                            <div class="section-icon" style="background: rgba(0, 102, 204, 0.2); color: var(--primary);">
                                <i class="fas fa-brain"></i>
                            </div>
                            <div>
                                <div class="section-title">Zorbox AI Model</div>
                                <div class="section-subtitle">Advanced AI-powered malware detection and analysis</div>
                            </div>
                        </div>
                        
                        <div class="stats-grid" style="margin-bottom: 30px;">
                            <div class="stat-card ${malwareDetectionText === 'BIG' || malwareDetectionText === 'BIG RISK' ? 'danger' : malwareDetectionText === 'MEDIUM' || malwareDetectionText === 'RISK' ? 'warning' : 'success'}">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Malware Detection</h3>
                                        <div class="stat-number">${malwareDetectionText}</div>
                                        <div class="stat-trend">Confidence: ${(zorbox.confidence * 100).toFixed(1)}%</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-${malwareDetectionText === 'BIG' || malwareDetectionText === 'BIG RISK' ? 'virus' : malwareDetectionText === 'MEDIUM' || malwareDetectionText === 'RISK' ? 'exclamation-triangle' : 'shield-check'}"></i>
                                    </div>
                                </div>
                            </div>
                            <div class="stat-card" style="border-left: 4px solid ${riskColor};">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Risk Level</h3>
                                        <div class="stat-number" style="color: ${riskColor};">${zorbox.risk_level}</div>
                                        <div class="stat-trend">AI Assessment</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-exclamation-triangle"></i>
                                    </div>
                                </div>
                            </div>
                            <div class="stat-card">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Keyword Matches</h3>
                                        <div class="stat-number">${zorbox.features.keyword_count || 0}</div>
                                        <div class="stat-trend">Malware indicators</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-search"></i>
                                    </div>
                                </div>
                            </div>
                            <div class="stat-card">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Entropy Score</h3>
                                        <div class="stat-number">${(zorbox.features.entropy || 0).toFixed(2)}</div>
                                        <div class="stat-trend">${(zorbox.features.entropy || 0) > 7.5 ? 'High (encrypted/packed)' : 'Normal'}</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-chart-line"></i>
                                    </div>
                                </div>
                            </div>
                        </div>
                        
                        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 25px; margin-bottom: 30px;">
                            <div style="background: rgba(255,255,255,0.05); padding: 20px; border-radius: 12px;">
                                <h4 style="margin-bottom: 15px; color: var(--lighter);">Detection Features</h4>
                                <div class="analysis-grid">
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-code"></i> Suspicious Patterns</h5>
                                        <div class="detail-item">
                                            <span class="detail-label">Count</span>
                                            <span class="detail-value">${zorbox.features.suspicious_patterns || 0}</span>
                                        </div>
                                    </div>
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-window-maximize"></i> Windows API Calls</h5>
                                        <div class="detail-item">
                                            <span class="detail-label">Count</span>
                                            <span class="detail-value">${zorbox.features.windows_api_calls || 0}</span>
                                        </div>
                                    </div>
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-lock"></i> Obfuscation Indicators</h5>
                                        <div class="detail-item">
                                            <span class="detail-label">Count</span>
                                            <span class="detail-value">${zorbox.features.obfuscation_indicators || 0}</span>
                                        </div>
                                    </div>
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-network-wired"></i> Network Operations</h5>
                                        <div class="detail-item">
                                            <span class="detail-label">Count</span>
                                            <span class="detail-value">${zorbox.features.network_calls || 0}</span>
                                        </div>
                                    </div>
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-file"></i> File Operations</h5>
                                        <div class="detail-item">
                                            <span class="detail-label">Count</span>
                                            <span class="detail-value">${zorbox.features.file_operations || 0}</span>
                                        </div>
                                    </div>
                                    <div class="analysis-card">
                                        <h5><i class="fas fa-cogs"></i> Process Operations</h5>
                                        <div class="detail-item">
                                            <span class="detail-label">Count</span>
                                            <span class="detail-value">${zorbox.features.process_operations || 0}</span>
                                        </div>
                                    </div>
                                </div>
                            </div>
                            
                            <div style="background: rgba(255,255,255,0.05); padding: 20px; border-radius: 12px;">
                                <h4 style="margin-bottom: 15px; color: var(--lighter);">Threat Indicators</h4>
                                ${zorbox.indicators && zorbox.indicators.length > 0 ? `
                                    <ul style="list-style: none; padding: 0;">
                                ` : '<p style="color: #8b9bb4;">No specific threat indicators detected.</p>'}
                                ${zorbox.indicators ? zorbox.indicators.map((indicator, idx) => `
                                    <li style="padding: 12px; margin-bottom: 10px; background: rgba(255,255,255,0.02); border-radius: 8px; border-left: 3px solid ${riskColor};">
                                        <div style="display: flex; align-items: center; gap: 10px;">
                                            <i class="fas fa-exclamation-circle" style="color: ${riskColor};"></i>
                                            <span style="color: #8b9bb4;">${escapeHtml(indicator)}</span>
                                        </div>
                                    </li>
                                `).join('') : ''}
                                ${zorbox.indicators && zorbox.indicators.length > 0 ? '</ul>' : ''}
                            </div>
                        </div>
                        
                        ${zorbox.detailed_analysis ? `
                            <div style="background: rgba(0, 102, 204, 0.1); padding: 20px; border-radius: 12px; border-left: 4px solid var(--primary);">
                                <h4 style="color: var(--lighter); margin-bottom: 15px;">
                                    <i class="fas fa-info-circle"></i> AI Analysis Summary
                                </h4>
                                <div class="detail-item">
                                    <span class="detail-label">Risk Assessment</span>
                                    <span class="detail-value" style="color: ${riskColor}; font-weight: bold;">
                                        ${zorbox.detailed_analysis.risk_assessment.risk_level}
                                    </span>
                                </div>
                                <div class="detail-item">
                                    <span class="detail-label">Malware Probability</span>
                                    <span class="detail-value">
                                        ${(zorbox.detailed_analysis.risk_assessment.malware_probability * 100).toFixed(1)}%
                                    </span>
                                </div>
                                <div class="detail-item">
                                    <span class="detail-label">Recommendation</span>
                                    <span class="detail-value" style="font-size: 0.9rem; line-height: 1.6;">
                                        ${renderMarkdown(zorbox.detailed_analysis.risk_assessment.recommendation || '')}
                                    </span>
                                </div>
                                ${zorbox.explanation ? `
                                <div class="detail-item" style="margin-top: 15px; padding-top: 15px; border-top: 1px solid rgba(255,255,255,0.1);">
                                    <span class="detail-label" style="font-weight: 600; color: var(--lighter); margin-bottom: 10px; display: block;">
                                        <i class="fas fa-microscope"></i> Score Explanation
                                    </span>
                                    <span class="detail-value" style="font-size: 0.9rem; line-height: 1.8; color: #8b9bb4;">
                                        ${renderMarkdown(zorbox.explanation)}
                                    </span>
                                </div>
                                ` : ''}
                                </div>
                            ` : ''}
                    </div>
                `;
            } else if (result.zorbox_ai_analysis && result.zorbox_ai_analysis.status === 'error') {
                html += `
                    <div class="analysis-section">
                        <div class="section-header">
                            <div class="section-icon" style="background: rgba(255, 193, 7, 0.2); color: var(--warning);">
                                <i class="fas fa-brain"></i>
                            </div>
                            <div>
                                <div class="section-title">Zorbox AI Model</div>
                                <div class="section-subtitle">Analysis unavailable</div>
                            </div>
                        </div>
                        <div class="alert alert-warning">
                            <strong>Zorbox AI analysis failed:</strong> ${escapeHtml(result.zorbox_ai_analysis.error || 'Unknown error')}
                        </div>
                    </div>
                `;
            }
            
            // Universal Malware Analyzer Results
            if (result.universal_analysis) {
                const universal = result.universal_analysis;
                const details = universal.analysis_details || {};
                html += `
                    <div class="analysis-section">
                        <div class="section-header">
                            <div class="section-icon" style="background: rgba(0, 102, 204, 0.2); color: var(--primary-light);">
                                <i class="fas fa-globe"></i>
                            </div>
                            <div>
                                <div class="section-title">🔍 Universal Analyzer</div>
                                <div class="section-subtitle">Multi-format comprehensive malware detection</div>
                            </div>
                        </div>
                        
                        <div class="stats-grid" style="margin-bottom: 30px;">
                            <div class="stat-card ${universal.risk_score > 70 ? 'danger' : universal.risk_score > 40 ? 'warning' : 'success'}">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Risk Score</h3>
                                        <div class="stat-number">${universal.risk_score || 0}</div>
                                        <div class="stat-trend">/100</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-shield-alt"></i>
                                    </div>
                                </div>
                            </div>
                            <div class="stat-card ${universal.threats_detected && universal.threats_detected.length > 0 ? 'danger' : ''}">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Threats</h3>
                                        <div class="stat-number">${universal.threats_detected ? universal.threats_detected.length : 0}</div>
                                        <div class="stat-trend">Detected</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-bug"></i>
                                    </div>
                                </div>
                            </div>
                            <div class="stat-card">
                                <div class="stat-content">
                                    <div class="stat-info">
                                        <h3>Analysis Type</h3>
                                        <div class="stat-number" style="font-size: 1.5rem;">${escapeHtml(details.type || 'Generic')}</div>
                                    </div>
                                    <div class="stat-icon">
                                        <i class="fas fa-file-code"></i>
                                    </div>
                                </div>
                            </div>
                        </div>
                        
                        ${details.suspicious_patterns ? `
                        <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px; margin-bottom: 20px;">
                            <h4 style="color: var(--lighter); margin-bottom: 15px;"><i class="fas fa-exclamation-triangle"></i> Suspicious Patterns</h4>
                            <div class="analysis-grid">
                                ${Object.entries(details.suspicious_patterns).slice(0, 10).map(([pattern, count]) => `
                                    <div style="background: rgba(255,193,7,0.2); padding: 12px; border-radius: 8px; border-left: 3px solid var(--warning);">
                                        <div style="font-weight: 600; color: var(--warning);">${escapeHtml(pattern.replace(/_/g, ' '))}</div>
                                        <div style="font-size: 1.2rem; font-weight: bold; margin-top: 5px;">${count}</div>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                        ` : ''}
                        
                        ${details.dangerous_imports || details.suspicious_imports ? `
                        <div style="background: rgba(220,53,69,0.1); border: 2px solid var(--danger); padding: 20px; border-radius: 12px; margin-bottom: 20px;">
                            <h4 style="color: var(--danger); margin-bottom: 15px;"><i class="fas fa-code"></i> Suspicious Imports</h4>
                            <div class="analysis-grid">
                                ${(details.dangerous_imports || details.suspicious_imports || []).slice(0, 15).map(imp => `
                                    <div style="background: rgba(220,53,69,0.2); padding: 12px; border-radius: 8px;">
                                        <div style="font-weight: 600; color: var(--danger);">${escapeHtml(imp)}</div>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                        ` : ''}
                        
                        ${details.found_urls && details.found_urls.length > 0 ? `
                        <div style="background: rgba(255,255,255,0.03); padding: 20px; border-radius: 12px; margin-bottom: 20px;">
                            <h4 style="color: var(--lighter); margin-bottom: 15px;"><i class="fas fa-link"></i> URLs Found (${details.found_urls.length})</h4>
                            <div style="display: flex; flex-direction: column; gap: 8px;">
                                ${details.found_urls.slice(0, 10).map(url => `
                                    <div style="background: rgba(255,255,255,0.05); padding: 10px; border-radius: 8px; font-family: monospace; font-size: 0.9rem; color: #8b9bb4; word-break: break-all;">
                                        ${escapeHtml(url)}
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                        ` : ''}
                    </div>
                `;
            }
            
            // Open-Source Sandbox Results
            if (result.open_source_sandboxes) {
                html += `
                    <div class="analysis-section">
                        <div class="section-header">
                            <div class="section-icon" style="background: rgba(40, 167, 69, 0.2); color: var(--success);">
                                <i class="fas fa-cubes"></i>
                            </div>
                            <div>
                                <div class="section-title">Open-Source Sandbox Results</div>
                                <div class="section-subtitle">Multi-sandbox analysis integration (${result.open_source_sandboxes.active_sandboxes || 0} active)</div>
                            </div>
                        </div>
                        <div class="analysis-details">
                            ${result.open_source_sandboxes.combined_score ? `
                                <div class="detail-item">
                                    <span class="detail-label">Combined Sandbox Score</span>
                                    <span class="detail-value">${result.open_source_sandboxes.combined_score.toFixed(1)}</span>
                                </div>
                            ` : ''}
                            ${result.open_source_sandboxes.combined_threats && result.open_source_sandboxes.combined_threats.length > 0 ? `
                                <div class="detail-item">
                                    <span class="detail-label">Sandbox Detected Threats</span>
                                    <span class="detail-value">${result.open_source_sandboxes.combined_threats.length}</span>
                                </div>
                            ` : ''}
                        </div>
                    </div>
                `;
            }
            
            resultsContainer.innerHTML = html;
            resultsContainer.classList.add('show');
            resultsContainer.scrollIntoView({ behavior: 'smooth' });
            
            // Initialize charts after HTML is added
            setTimeout(() => {
                createThreatChart(result);
                createRiskChart(result);
                createBehaviorChart(result);
                if (result.strelka_analysis && result.strelka_analysis.status === 'completed') {
                    createStrelkaMainChart(result.strelka_analysis);
                    createStrelkaInfectionMainChart(result.strelka_analysis);
                }
            }, 100);
        }

        // Create Threat Distribution Pie Chart
        function createThreatChart(result) {
            const ctx = document.getElementById('threatChart');
            if (!ctx) return;
            
            const threats = result.threats || [];
            const threatCounts = {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0
            };
            
            threats.forEach(threat => {
                const level = getThreatLevel(threat);
                threatCounts[level]++;
            });
            
            const data = [];
            const labels = [];
            const colors = [];
            
            if (threatCounts.critical > 0) {
                data.push(threatCounts.critical);
                labels.push(`Critical (${threatCounts.critical})`);
                colors.push('#dc3545');
            }
            if (threatCounts.high > 0) {
                data.push(threatCounts.high);
                labels.push(`High (${threatCounts.high})`);
                colors.push('#fd7e14');
            }
            if (threatCounts.medium > 0) {
                data.push(threatCounts.medium);
                labels.push(`Medium (${threatCounts.medium})`);
                colors.push('#ffc107');
            }
            if (threatCounts.low > 0) {
                data.push(threatCounts.low);
                labels.push(`Low (${threatCounts.low})`);
                colors.push('#28a745');
            }
            
            if (data.length === 0) {
                data.push(1);
                labels.push('No Threats');
                colors.push('#6c757d');
            }
            
            new Chart(ctx, {
                type: 'pie',
                data: {
                    labels: labels,
                    datasets: [{
                        data: data,
                        backgroundColor: colors,
                        borderWidth: 2,
                        borderColor: 'rgba(255, 255, 255, 0.1)'
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: {
                                color: '#8b9bb4',
                                font: { size: 12 },
                                padding: 15
                            }
                        },
                        tooltip: {
                            callbacks: {
                                label: function(context) {
                                    const label = context.label || '';
                                    const value = context.parsed || 0;
                                    const total = context.dataset.data.reduce((a, b) => a + b, 0);
                                    const percentage = ((value / total) * 100).toFixed(1);
                                    return `${label}: ${value} threat${value !== 1 ? 's' : ''} (${percentage}%)`;
                                }
                            }
                        }
                    }
                }
            });
        }

        // Create File Behavior Visualization Radar Chart
        function createBehaviorChart(result) {
            const ctx = document.getElementById('behaviorChart');
            if (!ctx) return;
            
            // Collect behavior data from different analysis sources
            const behaviors = {
                'Network Operations': 0,
                'File Operations': 0,
                'Process Manipulation': 0,
                'Obfuscation': 0,
                'Suspicious Patterns': 0,
                'Encoding': 0,
                'Windows API': 0
            };
            
            // Extract data from Zorbox AI
            if (result.zorbox_ai_analysis && result.zorbox_ai_analysis.status === 'completed') {
                const features = result.zorbox_ai_analysis.features || {};
                behaviors['Network Operations'] = features.network_calls || 0;
                behaviors['File Operations'] = features.file_operations || 0;
                behaviors['Process Manipulation'] = features.process_operations || 0;
                behaviors['Obfuscation'] = features.obfuscation_indicators || 0;
                behaviors['Suspicious Patterns'] = features.suspicious_patterns || 0;
                behaviors['Encoding'] = features.encoded_strings || 0;
                behaviors['Windows API'] = features.windows_api_calls || 0;
            }
            
            // Normalize values for better visualization (scale 0-100)
            const maxValue = Math.max(...Object.values(behaviors), 1);
            const normalizedBehaviors = {};
            Object.keys(behaviors).forEach(key => {
                normalizedBehaviors[key] = Math.round((behaviors[key] / maxValue) * 100);
            });
            
            // Create radar chart
            if (window.Chart) {
                new Chart(ctx, {
                    type: 'radar',
                    data: {
                        labels: Object.keys(normalizedBehaviors),
                        datasets: [{
                            label: 'Behavior Score',
                            data: Object.values(normalizedBehaviors),
                            backgroundColor: 'rgba(255, 87, 34, 0.2)',
                            borderColor: 'rgba(255, 87, 34, 1)',
                            pointBackgroundColor: 'rgba(255, 87, 34, 1)',
                            pointBorderColor: '#fff',
                            pointHoverBackgroundColor: '#fff',
                            pointHoverBorderColor: 'rgba(255, 87, 34, 1)',
                            borderWidth: 2
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: {
                            r: {
                                beginAtZero: true,
                                max: 100,
                                ticks: {
                                    display: false
                                },
                                grid: {
                                    color: 'rgba(255, 255, 255, 0.1)'
                                },
                                pointLabels: {
                                    color: '#8b9bb4',
                                    font: { size: 11 }
                                }
                            }
                        },
                        plugins: {
                            legend: {
                                display: false
                            },
                            tooltip: {
                                callbacks: {
                                    label: function(context) {
                                        const label = context.label || '';
                                        const value = context.parsed.r || 0;
                                        return `${label}: ${value}%`;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }

        // Create Risk Score Breakdown Bar Chart
        function createRiskChart(result) {
            const ctx = document.getElementById('riskChart');
            if (!ctx) return;
            
            const aiScore = result.ai_scoring?.ai_score || 0;
            const finalScore = result.final_score || 0;
            
            // Calculate rule score based on 50/50 weighting
            const aiWeight = 0.5;
            const ruleWeight = 0.5;
            let ruleScore = 0;
            if (result.final_score && aiScore) {
                ruleScore = Math.round((result.final_score - aiScore * aiWeight) / ruleWeight);
            } else if (result.ai_scoring?.rule_score !== undefined) {
                ruleScore = result.ai_scoring.rule_score;
            } else {
                const threats = result.threats || [];
                const yaraMatches = result.static_analysis?.yara_scan?.total_matches || 0;
                ruleScore = Math.min(threats.length * 15 + yaraMatches * 10, 100);
            }
            
            new Chart(ctx, {
                type: 'bar',
                data: {
                    labels: ['AI Score', 'Rule Score', 'Final Score'],
                    datasets: [{
                        label: 'Risk Score',
                        data: [aiScore, ruleScore, finalScore],
                        backgroundColor: [
                            'rgba(0, 102, 204, 0.8)',
                            'rgba(40, 167, 69, 0.8)',
                            'rgba(220, 53, 69, 0.8)'
                        ],
                        borderColor: [
                            'rgba(0, 102, 204, 1)',
                            'rgba(40, 167, 69, 1)',
                            'rgba(220, 53, 69, 1)'
                        ],
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    scales: {
                        y: {
                            beginAtZero: true,
                            max: 100,
                            ticks: {
                                color: '#8b9bb4',
                                callback: function(value) {
                                    return value + '/100';
                                }
                            },
                            grid: {
                                color: 'rgba(255, 255, 255, 0.1)'
                            }
                        },
                        x: {
                            ticks: {
                                color: '#8b9bb4'
                            },
                            grid: {
                                color: 'rgba(255, 255, 255, 0.1)'
                            }
                        }
                    },
                    plugins: {
                        legend: {
                            display: false
                        },
                        tooltip: {
                            callbacks: {
                                label: function(context) {
                                    const label = context.label || '';
                                    const value = context.parsed.y || 0;
                                    let riskLevel = 'Low';
                                    if (value >= 75) riskLevel = 'Critical';
                                    else if (value >= 55) riskLevel = 'High';
                                    else if (value >= 25) riskLevel = 'Medium';
                                    return `${label}: ${value}/100 (${riskLevel} Risk)`;
                                }
                            }
                        }
                    }
                }
            });
        }

        // Create Strelka Main Scanner Chart (for integrated results)
        function createStrelkaMainChart(strelkaResult) {
            const ctx = document.getElementById('strelkaMainChart');
            if (!ctx) return;

            const scanners = strelkaResult.scanners || {};
            const scannerNames = Object.keys(scanners);
            const infected = scannerNames.filter(name => scanners[name].infected);
            const clean = scannerNames.filter(name => !scanners[name].infected);

            new Chart(ctx, {
                type: 'doughnut',
                data: {
                    labels: ['Infected', 'Clean'],
                    datasets: [{
                        data: [infected.length, clean.length],
                        backgroundColor: [
                            'rgba(220, 53, 69, 0.8)',
                            'rgba(40, 167, 69, 0.8)'
                        ],
                        borderColor: [
                            'rgba(220, 53, 69, 1)',
                            'rgba(40, 167, 69, 1)'
                        ],
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: {
                                color: '#8b9bb4',
                                font: { size: 12 },
                                padding: 15
                            }
                        },
                        tooltip: {
                            callbacks: {
                                label: function(context) {
                                    const label = context.label || '';
                                    const value = context.parsed || 0;
                                    const total = context.dataset.data.reduce((a, b) => a + b, 0);
                                    const percentage = total > 0 ? ((value / total) * 100).toFixed(1) : 0;
                                    return `${label}: ${value} scanner${value !== 1 ? 's' : ''} (${percentage}%)`;
                                }
                            }
                        }
                    }
                }
            });
        }

        // Create Strelka Infection Main Chart (for integrated results)
        function createStrelkaInfectionMainChart(strelkaResult) {
            const ctx = document.getElementById('strelkaInfectionMainChart');
            if (!ctx) return;

            const total = strelkaResult.total_scanners || 0;
            const infected = strelkaResult.infected_count || 0;
            const clean = total - infected;

            new Chart(ctx, {
                type: 'bar',
                data: {
                    labels: ['Infected', 'Clean'],
                    datasets: [{
                        label: 'Scanner Count',
                        data: [infected, clean],
                        backgroundColor: [
                            'rgba(220, 53, 69, 0.8)',
                            'rgba(40, 167, 69, 0.8)'
                        ],
                        borderColor: [
                            'rgba(220, 53, 69, 1)',
                            'rgba(40, 167, 69, 1)'
                        ],
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    scales: {
                        y: {
                            beginAtZero: true,
                            ticks: {
                                color: '#8b9bb4',
                                stepSize: 1
                            },
                            grid: {
                                color: 'rgba(255, 255, 255, 0.1)'
                            }
                        },
                        x: {
                            ticks: {
                                color: '#8b9bb4'
                            },
                            grid: {
                                color: 'rgba(255, 255, 255, 0.1)'
                            }
                        }
                    },
                    plugins: {
                        legend: {
                            display: false
                        },
                        tooltip: {
                            callbacks: {
                                label: function(context) {
                                    const value = context.parsed.y || 0;
                                    const total = infected + clean;
                                    const percentage = total > 0 ? ((value / total) * 100).toFixed(1) : 0;
                                    return `${context.label}: ${value} (${percentage}%)`;
                                }
                            }
                        }
                    }
                }
            });
        }

        // Export Report Function
        async function exportReport(format) {
            if (!currentFileId) {
                showAlert('No file ID available for export', 'error');
                return;
            }
            
            try {
                const encodedFileId = encodeURIComponent(currentFileId);
                const url = `/export/${encodedFileId}?format=${format}`;
                
                if (format === 'pdf') {
                    // PDF - open in new tab
                    const link = document.createElement('a');
                    link.href = url;
                    link.target = '_blank';
                    link.click();
                    showAlert('PDF report is being generated and will open in a new tab', 'success');
                } else {
                    // JSON or STIX - download as file
                    const response = await fetch(url);
                    if (!response.ok) {
                        const error = await response.json();
                        throw new Error(error.detail || 'Export failed');
                    }
                    
                    const blob = await response.blob();
                    const downloadUrl = window.URL.createObjectURL(blob);
                    const link = document.createElement('a');
                    link.href = downloadUrl;
                    link.download = `analysis_report_${currentFileId.substring(0, 8)}.${format}`;
                    document.body.appendChild(link);
                    link.click();
                    document.body.removeChild(link);
                    window.URL.revokeObjectURL(downloadUrl);
                    
                    showAlert(`${format.toUpperCase()} report downloaded successfully`, 'success');
                }
            } catch (error) {
                console.error('Export error:', error);
                showAlert(`Export failed: ${error.message}`, 'error');
            }
        }

        // Helper function to render script analysis
        function renderScriptAnalysis(analysisData) {
            let html = '<div class="analysis-grid">';
            
            // File Statistics
            if (analysisData.file_statistics) {
                html += `
                    <div class="analysis-card">
                        <h4><i class="fas fa-chart-bar"></i> File Statistics</h4>
                        <div class="analysis-details">
                            ${Object.entries(analysisData.file_statistics).map(([key, value]) => `
                                <div class="detail-item">
                                    <span class="detail-label">${formatKey(key)}</span>
                                    <span class="detail-value">${value}</span>
                                </div>
                            `).join('')}
                        </div>
                    </div>
                `;
            }
            
            // Risk Indicators
            if (analysisData.risk_indicators) {
                html += `
                    <div class="analysis-card">
                        <h4><i class="fas fa-exclamation-triangle"></i> Risk Assessment</h4>
                        <div class="analysis-details">
                            <div class="detail-item">
                                <span class="detail-label">Total Risk Score</span>
                                <span class="detail-value">${analysisData.risk_indicators.total_risk_score}</span>
                            </div>
                            <div class="detail-item">
                                <span class="detail-label">Risk Level</span>
                                <span class="detail-value">
                                    ${analysisData.risk_indicators.risk_level}
                                    <span class="risk-tag ${analysisData.risk_indicators.risk_level.toLowerCase()}">${analysisData.risk_indicators.risk_level}</span>
                                </span>
                            </div>
                            <div class="detail-item">
                                <span class="detail-label">Components Analyzed</span>
                                <span class="detail-value">${analysisData.risk_indicators.components_analyzed}</span>
                            </div>
                        </div>
                    </div>
                `;
            }
            
            // Encoded Payloads
            if (analysisData.encoded_payloads && analysisData.encoded_payloads.length > 0) {
                html += `
                    <div class="analysis-card">
                        <h4><i class="fas fa-code"></i> Encoded Payloads</h4>
                        <div class="analysis-details">
                            ${analysisData.encoded_payloads.slice(0, 3).map(payload => `
                                <div class="detail-item">
                                    <span class="detail-label">${payload.type}</span>
                                    <span class="detail-value">
                                        ${payload.risk_level}
                                        <span class="risk-tag ${payload.risk_level.toLowerCase()}">${payload.risk_level}</span>
                                    </span>
                                </div>
                            `).join('')}
                            ${analysisData.encoded_payloads.length > 3 ? 
                                `<div class="detail-item">
                                    <span class="detail-label">Additional</span>
                                    <span class="detail-value">+${analysisData.encoded_payloads.length - 3} more</span>
                                </div>` : ''}
                        </div>
                    </div>
                `;
            }
            
            // Obfuscation Techniques
            if (analysisData.obfuscation_techniques && analysisData.obfuscation_techniques.length > 0) {
                html += `
                    <div class="analysis-card">
                        <h4><i class="fas fa-eye-slash"></i> Obfuscation Techniques</h4>
                        <div class="analysis-details">
                            ${analysisData.obfuscation_techniques.slice(0, 3).map(tech => `
                                <div class="detail-item">
                                    <span class="detail-label">${tech.technique}</span>
                                    <span class="detail-value">
                                        ${tech.instances || tech.count} instances
                                        <span class="risk-tag ${tech.risk_level.toLowerCase()}">${tech.risk_level}</span>
                                    </span>
                                </div>
                            `).join('')}
                        </div>
                    </div>
                `;
            }
            
            // Suspicious Functions
            if (analysisData.suspicious_functions && analysisData.suspicious_functions.length > 0) {
                html += `
                    <div class="analysis-card">
                        <h4><i class="fas fa-function"></i> Suspicious Functions</h4>
                        <div class="analysis-details">
                            ${analysisData.suspicious_functions.slice(0, 5).map(func => `
                                <div class="detail-item">
                                    <span class="detail-label">${func.function}</span>
                                    <span class="detail-value">
                                        ${func.instances}x
                                        <span class="risk-tag ${func.risk_level.toLowerCase()}">${func.risk_level}</span>
                                    </span>
                                </div>
                            `).join('')}
                        </div>
                    </div>
                `;
            }
            
            html += '</div>';
            return html;
        }

        // Helper function to render generic analysis
        function renderGenericAnalysis(analysisData) {
            return `
                <div class="analysis-details">
                    <pre style="color: #8b9bb4; background: rgba(255, 255, 255, 0.02); padding: 20px; border-radius: 8px; overflow-x: auto;">${JSON.stringify(analysisData, null, 2)}</pre>
                </div>
            `;
        }

        // Utility functions
        function getThreatLevel(threat) {
            const threatLower = threat.toLowerCase();
            if (threatLower.includes('critical') || threatLower.includes('malware') || threatLower.includes('exploit') || 
                threatLower.includes('backdoor') || threatLower.includes('virus')) return 'critical';
            if (threatLower.includes('high') || threatLower.includes('suspicious') || threatLower.includes('packed') || 
                threatLower.includes('obfuscated') || threatLower.includes('encoded')) return 'high';
            if (threatLower.includes('medium') || threatLower.includes('yara') || threatLower.includes('indicator')) return 'medium';
            if (threatLower.includes('low') || threatLower.includes('clean') || threatLower.includes('safe')) return 'low';
            return 'medium';
        }

        function getThreatIcon(level) {
            switch(level) {
                case 'critical': return '🔴';
                case 'high': return '🟠';
                case 'medium': return '🟡';
                case 'low': return '🟢';
                default: return '⚪';
            }
        }

        function getThreatDescription(threat) {
            if (threat.includes('eval') || threat.includes('exec')) return 'Dynamic code execution can be used by malware to avoid detection';
            if (threat.includes('base64') || threat.includes('encoded')) return 'Encoded payloads are often used to hide malicious content';
            if (threat.includes('obfuscated')) return 'Obfuscation techniques make analysis difficult and are commonly used by malware';
            if (threat.includes('import') || threat.includes('function')) return 'Suspicious system functions can indicate malicious behavior';
            return 'This pattern matches known malware techniques and should be investigated';
        }

        function getAnalysisConfig(analysisType) {
            const configs = {
                'pe_analysis': {
                    icon: 'fas fa-cog',
                    title: 'PE File Analysis',
                    subtitle: 'Windows executable and library analysis',
                    color: 'rgba(0, 102, 204, 0.2)'
                },
                'office_analysis': {
                    icon: 'fas fa-file-word',
                    title: 'Office Document Analysis',
                    subtitle: 'Macro and document structure analysis',
                    color: 'rgba(40, 167, 69, 0.2)'
                },
                'script_analysis': {
                    icon: 'fas fa-code',
                    title: 'Script Analysis',
                    subtitle: 'Advanced script and code pattern analysis',
                    color: 'rgba(255, 193, 7, 0.2)'
                }
            };
            return configs[analysisType] || { icon: 'fas fa-search', title: analysisType, subtitle: 'Analysis results', color: 'rgba(108, 117, 125, 0.2)' };
        }

        function formatKey(key) {
            return key.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase());
        }

        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }

        // Render markdown text (especially ** for bold)
        function renderMarkdown(text) {
            if (!text) return '';
            // Convert **text** to <strong>text</strong>
            let html = escapeHtml(text);
            // Bold: **text** or __text__
            html = html.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
            html = html.replace(/__(.+?)__/g, '<strong>$1</strong>');
            // Italic: *text* or _text_
            html = html.replace(/(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)/g, '<em>$1</em>');
            // Code: `text`
            html = html.replace(/`(.+?)`/g, '<code style="background: rgba(255,255,255,0.1); padding: 2px 6px; border-radius: 4px; font-family: monospace;">$1</code>');
            // Line breaks
            html = html.replace(/\n/g, '<br>');
            return html;
        }

        function formatFileSize(bytes) {
            if (bytes === 0) return '0 Bytes';
            const k = 1024;
            const sizes = ['Bytes', 'KB', 'MB', 'GB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }

        function formatDuration(seconds) {
            if (seconds === null || seconds === undefined || isNaN(seconds)) {
                return 'N/A';
            }
            const totalSeconds = Math.max(0, Math.round(Number(seconds)));
            const minutes = Math.floor(totalSeconds / 60);
            const secs = totalSeconds % 60;
            if (minutes && secs) {
                return `${minutes}m ${secs}s`;
            }
            if (minutes) {
                return `${minutes}m`;
            }
            return `${secs}s`;
        }

        function formatDateTime(value) {
            if (!value) return 'Unknown';
            try {
                const date = new Date(value);
                if (date.toString() === 'Invalid Date') {
                    return value;
                }
                return date.toLocaleString();
            } catch (err) {
                return value;
            }
        }

        function hasCapeItems(items) {
            return Array.isArray(items) && items.length > 0;
        }

        function renderCapeList(items, icon = 'fa-chevron-right') {
            if (!Array.isArray(items) || items.length === 0) {
                return '<p style="color: #8b9bb4;">No data recorded</p>';
            }
            const slices = [];
            items.forEach(item => {
                const text = typeof item === 'string' ? item : JSON.stringify(item, null, 2);
                slices.push(`
                    <li style="padding: 8px 0; display: flex; gap: 10px; color: #8b9bb4;">
                        <i class="fas ${icon}" style="color: var(--primary); margin-top: 4px;"></i>
                        <span style="flex: 1;">${escapeHtml(text)}</span>
                    </li>
                `);
            });
            return `<ul style="list-style: none; padding: 0; margin: 0;">${slices.join('')}</ul>`;
        }

        function renderDetailList(entries = []) {
            if (!Array.isArray(entries) || entries.length === 0) {
                return '<p style="color: #8b9bb4;">No data available</p>';
            }
            return entries
                .filter(entry => entry && entry.value !== undefined && entry.value !== null && entry.value !== '')
                .map(entry => `
                    <div class="detail-item">
                        <span class="detail-label">${escapeHtml(entry.label)}</span>
                        <span class="detail-value">${escapeHtml(String(entry.value))}</span>
                    </div>
                `)
                .join('') || '<p style="color: #8b9bb4;">No data available</p>';
        }

        function renderCapeJsonExcerpt(reportText) {
            if (!reportText) {
                return '<p style="color: #8b9bb4;">No CAPE excerpt available.</p>';
            }
            let parsed;
            try {
                parsed = JSON.parse(reportText);
            } catch (err) {
                return `
                    <p style="color: #8b9bb4; margin-bottom: 10px;">Raw CAPE excerpt (unparsed):</p>
                    <pre style="background: var(--darker); padding: 15px; border-radius: 8px; color: #8b9bb4; font-size: 0.85rem; white-space: pre-wrap; word-break: break-word;">${escapeHtml(reportText)}</pre>
                `;
            }

            const info = parsed.info || {};
            const machine = info.machine || {};
            const targetFile = parsed.target?.file || {};
            const scriptSource = targetFile.data_preview || targetFile.data;

            const executionSummary = [
                { label: 'Analysis ID', value: info.id },
                { label: 'CAPE Version', value: info.version },
                { label: 'Category', value: info.category },
                { label: 'Duration', value: info.duration ? formatDuration(info.duration) : null },
                { label: 'Package', value: info.package },
                { label: 'Machine', value: machine.name || machine.label || 'Unknown' },
                { label: 'Platform', value: machine.platform || info.platform },
                { label: 'Started', value: info.started ? formatDateTime(info.started) : null },
                { label: 'Ended', value: info.ended ? formatDateTime(info.ended) : null }
            ];

            const fileSummary = [
                { label: 'Sample name', value: targetFile.name },
                { label: 'Path', value: targetFile.path },
                { label: 'Size', value: targetFile.size ? formatFileSize(targetFile.size) : null },
                { label: 'Type', value: targetFile.type },
                { label: 'MD5', value: targetFile.md5 },
                { label: 'SHA1', value: targetFile.sha1 },
                { label: 'SHA256', value: targetFile.sha256 },
                { label: 'SHA512', value: targetFile.sha512 },
                { label: 'ssdeep', value: targetFile.ssdeep }
            ];

            const excerptPreview = scriptSource
                ? `<div style="margin-top: 15px;">
                        <strong style="color: var(--lighter);">Embedded script preview</strong>
                        <pre style="background: rgba(255,255,255,0.03); padding: 12px; border-radius: 8px; color: #8b9bb4; max-height: 220px; overflow: auto;">${escapeHtml(scriptSource.substring(0, 1500))}${scriptSource.length > 1500 ? '…' : ''}</pre>
                   </div>`
                : '';

            return `
                <div class="cape-json-details">
                    <div class="cape-json-columns">
                        <div class="cape-json-column">
                            <h5 style="margin-top: 0; color: var(--lighter); font-size: 1rem;">Execution summary</h5>
                            <div class="analysis-details compact-details">
                                ${renderDetailList(executionSummary)}
                            </div>
                        </div>
                        <div class="cape-json-column">
                            <h5 style="margin-top: 0; color: var(--lighter); font-size: 1rem;">Sample details</h5>
                            <div class="analysis-details compact-details">
                                ${renderDetailList(fileSummary)}
                            </div>
                        </div>
                    </div>
                    ${excerptPreview ? `<div class="cape-json-column">${excerptPreview}</div>` : ''}
                    <details>
                        <summary style="cursor: pointer; color: var(--primary); font-weight: 600;">
                            <i class="fas fa-code"></i> Show raw JSON
                        </summary>
                        <pre style="background: var(--darker); padding: 15px; border-radius: 8px; color: #8b9bb4; font-size: 0.85rem; white-space: pre-wrap; word-break: break-word; margin-top: 15px;">${escapeHtml(JSON.stringify(parsed, null, 2))}</pre>
                    </details>
                </div>
            `;
        }

        function showLoading(show) {
            const loading = document.getElementById('loading');
            if (show) {
                loading.classList.add('show');
                startLoadingAnimation();
            } else {
                loading.classList.remove('show');
                stopLoadingAnimation();
            }
        }

        function initializeLoadingAnimation() {
            const steps = document.querySelectorAll('.loading-step');
            let currentStep = 0;
            
            window.loadingInterval = setInterval(() => {
                steps.forEach(step => step.classList.remove('active'));
                steps[currentStep].classList.add('active');
                currentStep = (currentStep + 1) % steps.length;
            }, 1000);
        }

        function startLoadingAnimation() {
            // Animation is already running from initialize
        }

        function stopLoadingAnimation() {
            // We keep the animation running for visual appeal
        }

        function showAlert(message, type) {
            let alert = document.getElementById('alert');
            
            // If alert element doesn't exist, create it
            if (!alert) {
                // Try to find the main content area
                const mainContent = document.getElementById('mainContent');
                if (mainContent) {
                    alert = document.createElement('div');
                    alert.id = 'alert';
                    alert.className = 'alert';
                    // Insert at the beginning of mainContent
                    mainContent.insertBefore(alert, mainContent.firstChild);
                } else {
                    // Fallback: create at body level
                    alert = document.createElement('div');
                    alert.id = 'alert';
                    alert.className = 'alert';
                    alert.style.position = 'fixed';
                    alert.style.top = '20px';
                    alert.style.right = '20px';
                    alert.style.zIndex = '10000';
                    alert.style.maxWidth = '400px';
                    document.body.appendChild(alert);
                }
            }
            
            if (alert) {
                alert.textContent = message;
                alert.className = `alert alert-${type}`;
                alert.style.display = 'block';
                
                setTimeout(() => {
                    if (alert) {
                        alert.style.display = 'none';
                    }
                }, 5000);
            } else {
                // Ultimate fallback: use console and browser alert
                console.log(`[${type.toUpperCase()}] ${message}`);
                if (type === 'error') {
                    console.error(message);
                }
            }
        }

        function updateStats() {
            document.getElementById('totalFiles').textContent = analysisCount;
            document.getElementById('threatsFound').textContent = threatCount;
            document.getElementById('suspiciousFiles').textContent = suspiciousCount;
            document.getElementById('cleanFiles').textContent = cleanCount;
        }

        // Section navigation handler
        // Duplicate showSection removed - using window.showSection defined at the top of script

        function generateApiSection() {
            return `
                <div class="header">
                    <div>
                        <h2><i class="fas fa-plug"></i> REST API Documentation</h2>
                        <p style="color: #8b9bb4; margin-top: 5px;">Programmatic access to malware analysis</p>
                    </div>
                </div>
                
                <div class="stats-grid" style="margin-bottom: 30px;">
                    <div class="stat-card">
                        <div class="stat-content">
                            <div class="stat-info">
                                <h3>Base URL</h3>
                                <div class="stat-number" style="font-size: 1rem; font-family: monospace; word-break: break-all;">${API_BASE}</div>
                            </div>
                        </div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-content">
                            <div class="stat-info">
                                <h3>API Version</h3>
                                <div class="stat-number">v1.0</div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(0, 102, 204, 0.2); color: var(--primary);">
                            <i class="fas fa-paper-plane"></i>
                        </div>
                        <div>
                            <div class="section-title">POST /api/analyze</div>
                            <div class="section-subtitle">Submit a file for analysis</div>
                        </div>
                    </div>
                    
                    <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px; margin-bottom: 20px;">
                        <h4 style="color: var(--lighter); margin-bottom: 15px;">Request</h4>
                        <div style="background: var(--darker); padding: 20px; border-radius: 8px; margin-bottom: 20px;">
                            <pre style="color: #8b9bb4; margin: 0; font-family: 'Courier New', monospace; overflow-x: auto;"><code>curl -X POST "${API_BASE}/upload" \\
  -F "file=@path/to/file.exe"</code></pre>
                        </div>
                        
                        <h4 style="color: var(--lighter); margin-bottom: 15px; margin-top: 30px;">Response</h4>
                        <div style="background: var(--darker); padding: 20px; border-radius: 8px; overflow-x: auto;">
                            <pre style="color: #8b9bb4; margin: 0; font-family: 'Courier New', monospace;"><code>{
  "file_id": "abc123...",
  "file_info": {
    "filename": "file.exe",
    "size": 12345,
    "md5": "...",
    "sha256": "..."
  },
  "risk_level": "Medium",
  "threats": [...],
  "final_score": 45
}</code></pre>
                        </div>
                    </div>
                </div>

                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(40, 167, 69, 0.2); color: var(--success);">
                            <i class="fas fa-file-alt"></i>
                        </div>
                        <div>
                            <div class="section-title">GET /api/results/{file_id}</div>
                            <div class="section-subtitle">Retrieve analysis results</div>
                        </div>
                    </div>
                    
                    <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px; margin-bottom: 20px;">
                        <h4 style="color: var(--lighter); margin-bottom: 15px;">Request</h4>
                        <div style="background: var(--darker); padding: 20px; border-radius: 8px; margin-bottom: 20px;">
                            <pre style="color: #8b9bb4; margin: 0; font-family: 'Courier New', monospace; overflow-x: auto;"><code>curl "${API_BASE}/results/{file_id}"</code></pre>
                        </div>
                        
                        <h4 style="color: var(--lighter); margin-bottom: 15px; margin-top: 30px;">Response</h4>
                        <div style="background: var(--darker); padding: 20px; border-radius: 8px; overflow-x: auto;">
                            <pre style="color: #8b9bb4; margin: 0; font-family: 'Courier New', monospace;"><code>{
  "file_id": "abc123...",
  "status": "completed",
  "risk_level": "Medium",
  "threats": [...],
  "analysis_details": {...}
}</code></pre>
                        </div>
                    </div>
                </div>

                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(255, 193, 7, 0.2); color: var(--warning);">
                            <i class="fas fa-code"></i>
                        </div>
                        <div>
                            <div class="section-title">Interactive API Tester</div>
                            <div class="section-subtitle">Test the API directly from browser</div>
                        </div>
                    </div>
                    
                    <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px;">
                        <h4 style="color: var(--lighter); margin-bottom: 20px;">Try it out</h4>
                        <div style="display: grid; gap: 20px;">
                            <div>
                                <label style="display: block; margin-bottom: 8px; color: #8b9bb4;">Select File</label>
                                <input type="file" id="apiFileInput" style="width: 100%; padding: 12px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white;">
                            </div>
                            <button class="btn btn-primary" onclick="testApiAnalyze()" style="width: 100%;">
                                <i class="fas fa-paper-plane"></i> Test /api/analyze
                            </button>
                            <div id="apiResponse" style="background: var(--darker); padding: 20px; border-radius: 8px; margin-top: 20px; display: none;">
                                <pre style="color: #8b9bb4; margin: 0; font-family: 'Courier New', monospace; white-space: pre-wrap; word-wrap: break-word;" id="apiResponseText"></pre>
                            </div>
                        </div>
                    </div>
                </div>
            `;
        }

        async function testApiAnalyze() {
            const fileInput = document.getElementById('apiFileInput');
            if (!fileInput.files[0]) {
                showAlert('Please select a file first', 'error');
                return;
            }

            const formData = new FormData();
            formData.append('file', fileInput.files[0]);

            try {
                const response = await fetch(`${API_BASE}/upload`, {
                    method: 'POST',
                    headers: getAuthHeaders(),
                    body: formData
                });

                const result = await response.json();
                
                document.getElementById('apiResponse').style.display = 'block';
                document.getElementById('apiResponseText').textContent = JSON.stringify(result, null, 2);
            } catch (error) {
                showAlert('API test failed: ' + error.message, 'error');
            }
        }


        function generateReviewsSection() {
            return `
                <div class="header">
                    <div>
                        <h2><i class="fas fa-star"></i> Reviews & Ratings</h2>
                        <p style="color: #8b9bb4; margin-top: 5px;">Share your experience and read what others think</p>
                    </div>
                </div>
                
                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(255, 193, 7, 0.2); color: var(--warning);">
                            <i class="fas fa-star"></i>
                        </div>
                        <div>
                            <div class="section-title">Write a Review</div>
                            <div class="section-subtitle">Rate your experience and share your thoughts</div>
                        </div>
                    </div>
                    
                    <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px; margin-bottom: 30px;">
                        <form id="reviewForm" onsubmit="submitReview(event)">
                            <div style="margin-bottom: 20px;">
                                <label style="display: block; margin-bottom: 10px; color: var(--lighter); font-weight: 600;">
                                    <i class="fas fa-star"></i> Rating
                                </label>
                                <div class="star-rating" id="starRating">
                                    <i class="far fa-star" data-rating="1" style="font-size: 2rem; color: #8b9bb4; cursor: pointer; margin-right: 10px; transition: all 0.2s;"></i>
                                    <i class="far fa-star" data-rating="2" style="font-size: 2rem; color: #8b9bb4; cursor: pointer; margin-right: 10px; transition: all 0.2s;"></i>
                                    <i class="far fa-star" data-rating="3" style="font-size: 2rem; color: #8b9bb4; cursor: pointer; margin-right: 10px; transition: all 0.2s;"></i>
                                    <i class="far fa-star" data-rating="4" style="font-size: 2rem; color: #8b9bb4; cursor: pointer; margin-right: 10px; transition: all 0.2s;"></i>
                                    <i class="far fa-star" data-rating="5" style="font-size: 2rem; color: #8b9bb4; cursor: pointer; transition: all 0.2s;"></i>
                                </div>
                                <input type="hidden" id="reviewRating" value="0" required>
                                <p id="ratingText" style="color: #8b9bb4; margin-top: 10px; font-size: 0.9rem;">Click on a star to rate</p>
                            </div>
                            
                            <div style="margin-bottom: 20px;">
                                <label style="display: block; margin-bottom: 10px; color: var(--lighter); font-weight: 600;">
                                    <i class="fas fa-comment"></i> Your Review
                                </label>
                                <textarea 
                                    id="reviewComment" 
                                    rows="5" 
                                    placeholder="Share your experience with ZORBOX..."
                                    style="width: 100%; padding: 15px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white; font-family: inherit; resize: vertical;"
                                ></textarea>
                            </div>
                            
                            <button type="submit" class="btn btn-primary" style="width: 100%;">
                                <i class="fas fa-paper-plane"></i> Submit Review
                            </button>
                        </form>
                    </div>
                </div>
                
                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(0, 102, 204, 0.2); color: var(--primary);">
                            <i class="fas fa-comments"></i>
                        </div>
                        <div>
                            <div class="section-title">All Reviews</div>
                            <div class="section-subtitle" id="reviewsSubtitle">Loading reviews...</div>
                        </div>
                    </div>
                    
                    <div id="reviewsList" style="display: grid; gap: 20px;">
                        <div style="text-align: center; padding: 40px; color: #8b9bb4;">
                            <i class="fas fa-spinner fa-spin" style="font-size: 2rem; margin-bottom: 15px;"></i>
                            <p>Loading reviews...</p>
                        </div>
                    </div>
                </div>
            `;
        }
        
        let selectedRating = 0;
        
        function initializeStarRating() {
            const stars = document.querySelectorAll('.star-rating i');
            if (stars.length === 0) return;
            
            stars.forEach(star => {
                star.addEventListener('click', function() {
                    selectedRating = parseInt(this.getAttribute('data-rating'));
                    document.getElementById('reviewRating').value = selectedRating;
                    updateStarDisplay(selectedRating);
                });
                
                star.addEventListener('mouseenter', function() {
                    const hoverRating = parseInt(this.getAttribute('data-rating'));
                    updateStarDisplay(hoverRating, true);
                });
            });
            
            const starRating = document.querySelector('.star-rating');
            if (starRating) {
                starRating.addEventListener('mouseleave', function() {
                    updateStarDisplay(selectedRating, false);
                });
            }
        }
        
        function updateStarDisplay(rating, isHover = false) {
            const stars = document.querySelectorAll('.star-rating i');
            const ratingText = document.getElementById('ratingText');
            
            if (!stars.length || !ratingText) return;
            
            stars.forEach((star, index) => {
                if (index < rating) {
                    star.style.color = '#ffc107';
                    star.classList.remove('far');
                    star.classList.add('fas');
                } else {
                    star.style.color = '#8b9bb4';
                    star.classList.remove('fas');
                    star.classList.add('far');
                }
            });
            
            if (rating > 0) {
                const texts = ['', 'Poor', 'Fair', 'Good', 'Very Good', 'Excellent'];
                ratingText.textContent = texts[rating] || `${rating} Star${rating > 1 ? 's' : ''}`;
                ratingText.style.color = '#ffc107';
            } else {
                ratingText.textContent = 'Click on a star to rate';
                ratingText.style.color = '#8b9bb4';
            }
        }
        
        async function submitReview(event) {
            event.preventDefault();
            
            const rating = parseInt(document.getElementById('reviewRating').value);
            const comment = document.getElementById('reviewComment').value.trim();
            
            if (rating === 0) {
                showAlert('Please select a rating', 'error');
                return;
            }
            
            try {
                const formData = new FormData();
                formData.append('rating', rating);
                if (comment) {
                    formData.append('comment', comment);
                }
                
                const response = await fetch(`${API_BASE}/reviews`, {
                    method: 'POST',
                    headers: getAuthHeaders(),
                    body: formData
                });
                
                const result = await response.json();
                
                if (response.ok) {
                    showAlert('Review submitted successfully!', 'success');
                    document.getElementById('reviewForm').reset();
                    selectedRating = 0;
                    updateStarDisplay(0);
                    loadReviews();
                } else {
                    throw new Error(result.detail || 'Failed to submit review');
                }
            } catch (error) {
                console.error('Submit review error:', error);
                showAlert('Failed to submit review: ' + error.message, 'error');
            }
        }
        
        async function loadReviews() {
            try {
                const response = await fetch(`${API_BASE}/reviews?limit=50`, {
                    headers: getAuthHeaders()
                });
                
                const data = await response.json();
                
                // Update subtitle
                const subtitle = document.getElementById('reviewsSubtitle');
                if (subtitle) {
                    subtitle.textContent = `${data.total} review${data.total !== 1 ? 's' : ''} • Average: ${data.average_rating.toFixed(1)} ⭐`;
                }
                
                // Display reviews
                const reviewsList = document.getElementById('reviewsList');
                if (!reviewsList) return;
                
                if (data.reviews.length === 0) {
                    reviewsList.innerHTML = `
                        <div style="text-align: center; padding: 40px; color: #8b9bb4;">
                            <i class="fas fa-comment-slash" style="font-size: 3rem; margin-bottom: 15px; opacity: 0.5;"></i>
                            <p>No reviews yet. Be the first to review!</p>
                        </div>
                    `;
                    return;
                }
                
                reviewsList.innerHTML = data.reviews.map(review => {
                    const stars = '⭐'.repeat(review.rating) + '☆'.repeat(5 - review.rating);
                    const date = new Date(review.created_at).toLocaleDateString('en-US', {
                        year: 'numeric',
                        month: 'long',
                        day: 'numeric'
                    });
                    
                    return `
                        <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px; border-left: 4px solid var(--primary);">
                            <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 15px;">
                                <div>
                                    <div style="font-weight: 600; color: var(--lighter); margin-bottom: 5px;">
                                        ${review.user_name}
                                    </div>
                                    <div style="font-size: 0.9rem; color: #8b9bb4;">
                                        ${date}
                                    </div>
                                </div>
                                <div style="font-size: 1.5rem; color: #ffc107;">
                                    ${stars}
                                </div>
                            </div>
                            ${review.comment ? `
                                <div style="color: var(--light); line-height: 1.6; margin-top: 15px;">
                                    ${review.comment}
                                </div>
                            ` : ''}
                        </div>
                    `;
                }).join('');
            } catch (error) {
                console.error('Load reviews error:', error);
                const reviewsList = document.getElementById('reviewsList');
                if (reviewsList) {
                    reviewsList.innerHTML = `
                        <div style="text-align: center; padding: 40px; color: var(--danger);">
                            <i class="fas fa-exclamation-triangle" style="font-size: 2rem; margin-bottom: 15px;"></i>
                            <p>Failed to load reviews. Please try again later.</p>
                        </div>
                    `;
                }
            }
        }
        
        // DUPLICATE REMOVED - All review functions already defined at lines 3644-3886
        // Removed duplicate: generateReviewsSection, selectedRating, initializeStarRating, 
        // updateStarDisplay, submitReview, loadReviews
        
        // DUPLICATE CODE REMOVED - Entire duplicate block removed (lines 3894-4138)
        // All review functions are already defined at lines 3644-3886
        
        // DUPLICATE CODE REMOVED - Entire duplicate review block removed (lines 3897-4143)
        // All review functions are already defined at lines 3644-3886
        
        function generateHistorySection() {
            return `
                <div class="header">
                    <div>
                        <h2><i class="fas fa-history"></i> Analysis History</h2>
                        <p style="color: #8b9bb4; margin-top: 5px;">View previous analysis results</p>
                    </div>
                </div>
                
                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(255, 193, 7, 0.2); color: var(--warning);">
                            <i class="fas fa-clock"></i>
                        </div>
                        <div>
                            <div class="section-title">Analysis History</div>
                            <div class="section-subtitle">View and download previous analysis results</div>
                        </div>
                    </div>
                    
                    <div id="historyContainer" style="margin-top: 25px;">
                        <div style="text-align: center; padding: 40px; color: #8b9bb4;">
                            <i class="fas fa-spinner fa-spin" style="font-size: 2rem; margin-bottom: 15px;"></i>
                            <p>Loading history...</p>
                        </div>
                    </div>
                </div>
            `;
        }

        async function loadHistory() {
            try {
                const response = await fetch(`${API_BASE}/history?limit=100`, {
                    headers: getAuthHeaders()
                });
                
                if (!response.ok) {
                    throw new Error('Failed to load history');
                }
                
                const history = await response.json();
                const container = document.getElementById('historyContainer');
                
                if (!container) {
                    console.error('History container not found');
                    return;
                }
                
                if (history.length === 0) {
                    container.innerHTML = `
                        <div style="text-align: center; padding: 60px; color: #8b9bb4;">
                            <i class="fas fa-inbox" style="font-size: 3rem; margin-bottom: 20px; opacity: 0.5;"></i>
                            <p style="font-size: 1.2rem;">No analysis history found</p>
                            <p style="margin-top: 10px;">Upload a file to start analyzing</p>
                        </div>
                    `;
                    return;
                }
                
                let html = '<div style="display: grid; gap: 20px;">';
                
                history.forEach(item => {
                    const riskColors = {
                        'LOW': 'var(--success)',
                        'MEDIUM': 'var(--warning)',
                        'BIG': 'var(--danger)',
                        // Backward compatibility
                        'CLEAN': 'var(--success)',
                        'RISK': 'var(--warning)',
                        'BIG RISK': 'var(--danger)',
                        'Critical': 'var(--danger)',
                        'High': '#ff6b35',
                        'Medium': 'var(--warning)',
                        'Low': '#4dabf7',
                        'Very Low': 'var(--success)'
                    };
                    const riskColor = riskColors[item.risk_level] || 'var(--lighter)';
                    const fileSize = item.file_size ? formatFileSize(item.file_size) : 'Unknown';
                    const uploadTime = item.upload_time || item.created_at || 'Unknown';
                    
                    html += `
                        <div class="info-card" style="cursor: pointer; transition: all 0.3s ease;" 
                             onclick="viewHistoryItem('${item.id}')"
                             onmouseover="this.style.transform='translateY(-3px)'; this.style.background='rgba(255,255,255,0.08)'"
                             onmouseout="this.style.transform='translateY(0)'; this.style.background='rgba(255,255,255,0.03)'">
                            <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 15px;">
                                <div style="flex: 1;">
                                    <h4 style="color: var(--lighter); margin-bottom: 8px; font-size: 1.1rem;">
                                        <i class="fas fa-file"></i> ${escapeHtml(item.filename || 'Unknown File')}
                                    </h4>
                                    <p style="color: #8b9bb4; font-size: 0.9rem; margin: 5px 0;">
                                        <i class="fas fa-calendar"></i> ${escapeHtml(uploadTime)}
                                    </p>
                                    <p style="color: #8b9bb4; font-size: 0.9rem; margin: 5px 0;">
                                        <i class="fas fa-weight"></i> ${fileSize} • <i class="fas fa-tag"></i> ${escapeHtml(item.file_type || 'Unknown')}
                                    </p>
                                </div>
                                <div style="text-align: right;">
                                    <div style="padding: 8px 16px; border-radius: 20px; background: ${riskColor}20; color: ${riskColor}; font-weight: 600; font-size: 0.9rem; margin-bottom: 8px;">
                                        ${escapeHtml(item.risk_level || 'Unknown')}
                                    </div>
                                    ${item.final_score !== null ? `
                                        <div style="color: #8b9bb4; font-size: 0.85rem;">
                                            Score: ${item.final_score}/100
                                        </div>
                                    ` : ''}
                                </div>
                            </div>
                            <div style="display: flex; gap: 10px; margin-top: 15px; padding-top: 15px; border-top: 1px solid rgba(255,255,255,0.1);">
                                <button class="btn btn-primary" style="flex: 1; padding: 10px;" 
                                        onclick="event.stopPropagation(); viewHistoryItem('${item.id}')">
                                    <i class="fas fa-eye"></i> View Details
                                </button>
                                <button class="btn btn-outline" style="flex: 1; padding: 10px;"
                                        onclick="event.stopPropagation(); downloadHistoryFile('${item.id}', 'json')">
                                    <i class="fas fa-download"></i> JSON
                                </button>
                                ${item.file_hash_sha256 ? `
                                    <button class="btn btn-outline" style="flex: 1; padding: 10px;"
                                            onclick="event.stopPropagation(); downloadHistoryFile('${item.id}', 'pdf')">
                                        <i class="fas fa-file-pdf"></i> PDF
                                    </button>
                                ` : ''}
                            </div>
                        </div>
                    `;
                });
                
                html += '</div>';
                container.innerHTML = html;
            } catch (error) {
                console.error('Load history error:', error);
                const container = document.getElementById('historyContainer');
                if (container) {
                    container.innerHTML = `
                        <div style="text-align: center; padding: 40px; color: var(--danger);">
                            <i class="fas fa-exclamation-triangle" style="font-size: 2rem; margin-bottom: 15px;"></i>
                            <p>Failed to load history: ${escapeHtml(error.message)}</p>
                        </div>
                    `;
                }
                showAlert('Failed to load history: ' + error.message, 'error');
            }
        }

        // Make history functions globally accessible
        window.viewHistoryItem = async function(fileId) {
            try {
                if (typeof showLoading === 'function') {
                    showLoading(true);
                }
                const response = await fetch(`${API_BASE}/results/${fileId}`, {
                    headers: getAuthHeaders()
                });
                
                if (!response.ok) {
                    throw new Error('Failed to load analysis result');
                }
                
                const result = await response.json();
                
                // Switch to dashboard and display results
                sessionStorage.setItem('pendingResult', JSON.stringify(result));
                window.showSection('dashboard');
                setTimeout(() => {
                    if (result && typeof displayResults === 'function') {
                        displayResults(result);
                    }
                }, 500);
            } catch (error) {
                console.error('View history item error:', error);
                if (typeof showAlert === 'function') {
                    showAlert('Failed to load analysis result: ' + error.message, 'error');
                }
            } finally {
                if (typeof showLoading === 'function') {
                    showLoading(false);
                }
            }
        };

        window.downloadHistoryFile = async function(fileId, format) {
            try {
                const url = `${API_BASE}/export/${fileId}?format=${format}`;
                const response = await fetch(url, {
                    headers: getAuthHeaders()
                });
                
                if (!response.ok) {
                    throw new Error('Failed to download file');
                }
                
                const blob = await response.blob();
                const downloadUrl = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = downloadUrl;
                a.download = `analysis_${fileId}.${format}`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                window.URL.revokeObjectURL(downloadUrl);
                
                if (typeof showAlert === 'function') {
                    showAlert(`File downloaded successfully as ${format.toUpperCase()}`, 'success');
                }
            } catch (error) {
                console.error('Download history file error:', error);
                if (typeof showAlert === 'function') {
                    showAlert('Failed to download file: ' + error.message, 'error');
                }
            }
        };

        function generateUserPanelSection() {
            return `
                <div class="header">
                    <div>
                        <h2><i class="fas fa-user-cog"></i> User Panel</h2>
                        <p style="color: #8b9bb4; margin-top: 5px;">Manage your profile and view statistics</p>
                    </div>
                </div>

                <!-- User Statistics -->
                <div class="analysis-section" style="margin-bottom: 30px;">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(0, 102, 204, 0.2); color: var(--primary);">
                            <i class="fas fa-chart-bar"></i>
                        </div>
                        <div>
                            <div class="section-title">Your Statistics</div>
                            <div class="section-subtitle" id="statsSubtitle">Loading statistics...</div>
                        </div>
                    </div>
                    
                    <div id="userStats" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-top: 25px;">
                        <div style="text-align: center; padding: 40px; color: #8b9bb4;">
                            <i class="fas fa-spinner fa-spin" style="font-size: 2rem; margin-bottom: 15px;"></i>
                            <p>Loading statistics...</p>
                        </div>
                    </div>
                </div>

                <!-- Profile Information -->
                <div class="analysis-section" style="margin-bottom: 30px;">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(40, 167, 69, 0.2); color: var(--success);">
                            <i class="fas fa-user"></i>
                        </div>
                        <div>
                            <div class="section-title">Profile Information</div>
                            <div class="section-subtitle">Update your personal information</div>
                        </div>
                    </div>
                    
                    <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px; margin-top: 25px;">
                        <form id="profileForm" onsubmit="updateProfile(event)">
                            <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; margin-bottom: 20px;">
                                <div>
                                    <label style="display: block; margin-bottom: 10px; color: var(--lighter); font-weight: 600;">
                                        <i class="fas fa-envelope"></i> Email
                                    </label>
                                    <input 
                                        type="email" 
                                        id="profileEmail" 
                                        disabled
                                        style="width: 100%; padding: 12px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: #8b9bb4; cursor: not-allowed;"
                                    >
                                    <p style="color: #8b9bb4; font-size: 0.85rem; margin-top: 5px;">Email cannot be changed</p>
                                </div>
                                
                                <div>
                                    <label style="display: block; margin-bottom: 10px; color: var(--lighter); font-weight: 600;">
                                        <i class="fas fa-user"></i> First Name
                                    </label>
                                    <input 
                                        type="text" 
                                        id="profileFirstName" 
                                        required
                                        style="width: 100%; padding: 12px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white;"
                                    >
                                </div>
                                
                                <div>
                                    <label style="display: block; margin-bottom: 10px; color: var(--lighter); font-weight: 600;">
                                        <i class="fas fa-user"></i> Last Name
                                    </label>
                                    <input 
                                        type="text" 
                                        id="profileLastName" 
                                        required
                                        style="width: 100%; padding: 12px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white;"
                                    >
                                </div>
                            </div>
                            
                            <button type="submit" class="btn btn-primary" style="width: 100%;">
                                <i class="fas fa-save"></i> Update Profile
                            </button>
                        </form>
                    </div>
                </div>

                <!-- Change Password -->
                <div class="analysis-section">
                    <div class="section-header">
                        <div class="section-icon" style="background: rgba(220, 53, 69, 0.2); color: var(--danger);">
                            <i class="fas fa-lock"></i>
                        </div>
                        <div>
                            <div class="section-title">Change Password</div>
                            <div class="section-subtitle">Update your account password</div>
                        </div>
                    </div>
                    
                    <div style="background: rgba(255,255,255,0.03); padding: 25px; border-radius: 12px; margin-top: 25px;">
                        <form id="passwordForm" onsubmit="changePassword(event)">
                            <div style="margin-bottom: 20px;">
                                <label style="display: block; margin-bottom: 10px; color: var(--lighter); font-weight: 600;">
                                    <i class="fas fa-key"></i> Current Password
                                </label>
                                <input 
                                    type="password" 
                                    id="currentPassword" 
                                    required
                                    style="width: 100%; padding: 12px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white;"
                                >
                            </div>
                            
                            <div style="margin-bottom: 20px;">
                                <label style="display: block; margin-bottom: 10px; color: var(--lighter); font-weight: 600;">
                                    <i class="fas fa-lock"></i> New Password
                                </label>
                                <input 
                                    type="password" 
                                    id="newPassword" 
                                    required
                                    minlength="8"
                                    style="width: 100%; padding: 12px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white;"
                                >
                                <p style="color: #8b9bb4; font-size: 0.85rem; margin-top: 5px;">Minimum 8 characters</p>
                            </div>
                            
                            <div style="margin-bottom: 20px;">
                                <label style="display: block; margin-bottom: 10px; color: var(--lighter); font-weight: 600;">
                                    <i class="fas fa-lock"></i> Confirm New Password
                                </label>
                                <input 
                                    type="password" 
                                    id="confirmPassword" 
                                    required
                                    minlength="8"
                                    style="width: 100%; padding: 12px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white;"
                                >
                            </div>
                            
                            <button type="submit" class="btn btn-primary" style="width: 100%;">
                                <i class="fas fa-key"></i> Change Password
                            </button>
                        </form>
                    </div>
                </div>
            `;
        }

        async function loadUserProfile() {
            try {
                const response = await fetch(`${API_BASE}/user/profile`, {
                    headers: getAuthHeaders()
                });
                
                if (!response.ok) {
                    throw new Error('Failed to load profile');
                }
                
                const profile = await response.json();
                
                document.getElementById('profileEmail').value = profile.email || '';
                document.getElementById('profileFirstName').value = profile.first_name || '';
                document.getElementById('profileLastName').value = profile.last_name || '';
            } catch (error) {
                console.error('Load profile error:', error);
                showAlert('Failed to load profile: ' + error.message, 'error');
            }
        }

        async function updateProfile(event) {
            event.preventDefault();
            
            const firstName = document.getElementById('profileFirstName').value.trim();
            const lastName = document.getElementById('profileLastName').value.trim();
            
            if (!firstName || !lastName) {
                showAlert('Please fill in all fields', 'error');
                return;
            }
            
            try {
                const formData = new FormData();
                formData.append('first_name', firstName);
                formData.append('last_name', lastName);
                
                const response = await fetch(`${API_BASE}/user/profile`, {
                    method: 'PUT',
                    headers: getAuthHeaders(),
                    body: formData
                });
                
                const result = await response.json();
                
                if (response.ok) {
                    showAlert('Profile updated successfully!', 'success');
                } else {
                    throw new Error(result.detail || 'Failed to update profile');
                }
            } catch (error) {
                console.error('Update profile error:', error);
                showAlert('Failed to update profile: ' + error.message, 'error');
            }
        }

        async function changePassword(event) {
            event.preventDefault();
            
            const currentPassword = document.getElementById('currentPassword').value;
            const newPassword = document.getElementById('newPassword').value;
            const confirmPassword = document.getElementById('confirmPassword').value;
            
            if (newPassword !== confirmPassword) {
                showAlert('New passwords do not match', 'error');
                return;
            }
            
            if (newPassword.length < 8) {
                showAlert('New password must be at least 8 characters', 'error');
                return;
            }
            
            try {
                const formData = new FormData();
                formData.append('current_password', currentPassword);
                formData.append('new_password', newPassword);
                
                const response = await fetch(`${API_BASE}/user/change-password`, {
                    method: 'POST',
                    headers: getAuthHeaders(),
                    body: formData
                });
                
                const result = await response.json();
                
                if (response.ok) {
                    showAlert('Password changed successfully!', 'success');
                    document.getElementById('passwordForm').reset();
                } else {
                    throw new Error(result.detail || 'Failed to change password');
                }
            } catch (error) {
                console.error('Change password error:', error);
                showAlert('Failed to change password: ' + error.message, 'error');
            }
        }

        async function loadUserStatistics() {
            try {
                const response = await fetch(`${API_BASE}/user/statistics`, {
                    headers: getAuthHeaders()
                });
                
                if (!response.ok) {
                    const errorData = await response.json().catch(() => ({}));
                    throw new Error(errorData.detail || `HTTP ${response.status}: ${response.statusText}`);
                }
                
                const stats = await response.json();
                const statsContainer = document.getElementById('userStats');
                const subtitle = document.getElementById('statsSubtitle');
                
                if (subtitle) {
                    subtitle.textContent = `Account age: ${stats.account_age_days || 0} days • Recent analyses: ${stats.recent_analyses || 0}`;
                }
                
                if (statsContainer) {
                    const threats = stats.threats || { critical: 0, high: 0, medium: 0, low: 0 };
                    statsContainer.innerHTML = `
                        <div style="background: rgba(0, 102, 204, 0.1); padding: 25px; border-radius: 12px; border-left: 4px solid var(--primary); text-align: center;">
                            <div style="font-size: 2.5rem; font-weight: 700; color: var(--primary); margin-bottom: 10px;">
                                ${stats.total_analyses || 0}
                            </div>
                            <div style="color: #8b9bb4; font-size: 1.1rem;">Total Analyses</div>
                        </div>
                        <div style="background: rgba(220, 53, 69, 0.1); padding: 25px; border-radius: 12px; border-left: 4px solid var(--danger); text-align: center;">
                            <div style="font-size: 2.5rem; font-weight: 700; color: var(--danger); margin-bottom: 10px;">
                                ${(threats.critical || 0) + (threats.high || 0)}
                            </div>
                            <div style="color: #8b9bb4; font-size: 1.1rem;">High/Critical Threats</div>
                        </div>
                        <div style="background: rgba(255, 193, 7, 0.1); padding: 25px; border-radius: 12px; border-left: 4px solid var(--warning); text-align: center;">
                            <div style="font-size: 2.5rem; font-weight: 700; color: var(--warning); margin-bottom: 10px;">
                                ${threats.medium || 0}
                            </div>
                            <div style="color: #8b9bb4; font-size: 1.1rem;">Medium Threats</div>
                        </div>
                        <div style="background: rgba(40, 167, 69, 0.1); padding: 25px; border-radius: 12px; border-left: 4px solid var(--success); text-align: center;">
                            <div style="font-size: 2.5rem; font-weight: 700; color: var(--success); margin-bottom: 10px;">
                                ${stats.recent_analyses || 0}
                            </div>
                            <div style="color: #8b9bb4; font-size: 1.1rem;">Recent (30 days)</div>
                        </div>
                    `;
                }
            } catch (error) {
                console.error('Load statistics error:', error);
                const statsContainer = document.getElementById('userStats');
                const subtitle = document.getElementById('statsSubtitle');
                
                if (subtitle) {
                    subtitle.textContent = 'Failed to load statistics';
                }
                
                if (statsContainer) {
                    statsContainer.innerHTML = `
                        <div style="text-align: center; padding: 40px; color: var(--danger);">
                            <i class="fas fa-exclamation-triangle" style="font-size: 2rem; margin-bottom: 15px;"></i>
                            <p>Failed to load statistics</p>
                            <p style="font-size: 0.9rem; color: #8b9bb4; margin-top: 10px;">${escapeHtml(error.message)}</p>
                        </div>
                    `;
                }
                
                if (typeof showAlert === 'function') {
                    showAlert('Failed to load statistics: ' + error.message, 'error');
                }
            }
        }


        // ============================================
        // Chat AI Functions
        // ============================================
        
        let currentChatSession = null;

        function generateChatSection() {
            return `
                <div class="header" style="margin-bottom: 20px;">
                    <div>
                        <h2><i class="fas fa-comments"></i> AI Chat Assistant</h2>
                        <p style="color: #8b9bb4; margin-top: 5px;">Chat with AI in Russian, Azerbaijani, or English</p>
                    </div>
                    <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap;">
                        <select id="chatFileSelect" style="padding: 8px 12px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white; cursor: pointer; min-width: 250px;">
                            <option value="">📁 Select analysis file (optional)</option>
                        </select>
                        <select id="chatLanguage" style="padding: 8px 12px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white; cursor: pointer;">
                            <option value="ru">🇷🇺 Русский</option>
                            <option value="az">🇦🇿 Azərbaycan</option>
                            <option value="en">🇬🇧 English</option>
                        </select>
                        <button class="btn btn-secondary" onclick="newChatSession()" style="white-space: nowrap;">
                            <i class="fas fa-plus"></i> New Chat
                        </button>
                    </div>
                </div>
                <div style="display: flex; gap: 20px; height: calc(100vh - 250px); min-height: 500px;">
                    <!-- Sidebar with chat sessions -->
                    <div style="width: 280px; background: rgba(255,255,255,0.03); border-radius: 12px; padding: 15px; overflow-y: auto; flex-shrink: 0;">
                        <h3 style="margin-bottom: 15px; color: var(--lighter); font-size: 1.1em;">
                            <i class="fas fa-history"></i> Chat History
                        </h3>
                        <div id="chatSessionsList" style="display: flex; flex-direction: column; gap: 8px;">
                            <div style="padding: 15px; text-align: center; color: #8b9bb4;">
                                <i class="fas fa-spinner fa-spin"></i> Loading...
                            </div>
                        </div>
                    </div>
                    
                    <!-- Main chat area -->
                    <div style="flex: 1; display: flex; flex-direction: column; background: rgba(255,255,255,0.03); border-radius: 12px; padding: 20px; min-width: 0;">
                        <div id="chatMessages" style="flex: 1; overflow-y: auto; margin-bottom: 20px; padding: 20px; display: flex; flex-direction: column; gap: 15px;">
                            <div style="text-align: center; color: #8b9bb4; padding: 40px;">
                                <i class="fas fa-comments" style="font-size: 3em; margin-bottom: 15px; opacity: 0.5;"></i>
                                <p>Start a new conversation or select a chat from history</p>
                            </div>
                        </div>
                        
                        <div style="display: flex; gap: 10px; align-items: flex-end;">
                            <textarea 
                                id="chatInput" 
                                placeholder="Type your message... (Press Enter to send, Shift+Enter for new line)" 
                                style="flex: 1; padding: 15px; background: var(--darker); border: 1px solid rgba(255,255,255,0.1); border-radius: 8px; color: white; min-height: 60px; max-height: 150px; resize: vertical; font-family: inherit; font-size: 14px;"
                                onkeydown="handleChatInputKeydown(event)"
                                rows="2"
                            ></textarea>
                            <button class="btn btn-primary" onclick="sendChatMessage()" id="chatSendBtn" style="height: 60px; padding: 0 25px; white-space: nowrap;">
                                <i class="fas fa-paper-plane"></i> Send
                            </button>
                        </div>
                    </div>
                </div>
            `;
        }

        function initChat() {
            loadChatSessions();
            loadAIHistoryForChat();
        }

        function handleChatInputKeydown(event) {
            if (event.key === 'Enter' && !event.shiftKey) {
                event.preventDefault();
                sendChatMessage();
            }
        }

        async function loadAIHistoryForChat() {
            try {
                const response = await fetch(`${API_BASE}/history?limit=50`, {
                    headers: getAuthHeaders()
                });
                if (!response.ok) throw new Error('Failed to load history');
                const history = await response.json();
                const select = document.getElementById('chatFileSelect');
                if (!select) return;
                select.innerHTML = '<option value="">📁 Select analysis file (optional)</option>';
                history.forEach(item => {
                    const option = document.createElement('option');
                    option.value = item.id;
                    const date = new Date(item.created_at || item.upload_time).toLocaleString();
                    option.textContent = `${escapeHtml(item.filename || 'Unknown')} - ${item.risk_level} Risk (${date})`;
                    select.appendChild(option);
                });
            } catch (error) {
                console.error('Error loading file history for chat:', error);
                const select = document.getElementById('chatFileSelect');
                if (select) {
                    select.innerHTML = '<option value="">Error loading files</option>';
                }
            }
        }

        async function loadChatSessions() {
            try {
                const response = await fetch(`${API_BASE}/chat/sessions`, {
                    headers: getAuthHeaders()
                });
                if (!response.ok) throw new Error('Failed to load sessions');
                const sessions = await response.json();
                const list = document.getElementById('chatSessionsList');
                if (!list) return;
                
                if (sessions.length === 0) {
                    list.innerHTML = '<div style="padding: 15px; text-align: center; color: #8b9bb4;">No chat history yet</div>';
                    return;
                }
                
                list.innerHTML = sessions.map(s => {
                    const isActive = currentChatSession === s.id;
                    const date = new Date(s.updated_at);
                    const langFlag = s.language === 'ru' ? '🇷🇺' : s.language === 'az' ? '🇦🇿' : '🇬🇧';
                    return `
                        <div 
                            class="chat-session-item" 
                            onclick="loadChatSession('${s.id}')" 
                            style="
                                padding: 12px; 
                                margin-bottom: 5px; 
                                background: ${isActive ? 'rgba(0,102,204,0.3)' : 'rgba(255,255,255,0.05)'}; 
                                border-radius: 8px; 
                                cursor: pointer;
                                border: ${isActive ? '1px solid rgba(0,102,204,0.5)' : '1px solid transparent'};
                                transition: all 0.2s;
                            "
                            onmouseover="this.style.background='rgba(255,255,255,0.1)'"
                            onmouseout="this.style.background='${isActive ? 'rgba(0,102,204,0.3)' : 'rgba(255,255,255,0.05)'}'"
                        >
                            <div style="font-weight: bold; color: var(--lighter); margin-bottom: 5px; display: flex; justify-content: space-between; align-items: center;">
                                <span style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1;">${langFlag} ${escapeHtml(s.title || 'New Chat')}</span>
                                <button onclick="event.stopPropagation(); deleteChatSession('${s.id}')" style="background: transparent; border: none; color: #ff4444; cursor: pointer; padding: 2px 6px; font-size: 0.9em;" title="Delete">
                                    <i class="fas fa-trash"></i>
                                </button>
                            </div>
                            <div style="font-size: 0.85em; color: #8b9bb4;">${date.toLocaleString()}</div>
                        </div>
                    `;
                }).join('');
            } catch (error) {
                console.error('Error loading sessions:', error);
                const list = document.getElementById('chatSessionsList');
                if (list) {
                    list.innerHTML = '<div style="padding: 15px; text-align: center; color: #ff4444;">Error loading chat history</div>';
                }
            }
        }

        async function loadChatSession(sessionId) {
            currentChatSession = sessionId;
            try {
                const response = await fetch(`${API_BASE}/chat/history/${sessionId}`, {
                    headers: getAuthHeaders()
                });
                if (!response.ok) throw new Error('Failed to load history');
                const history = await response.json();
                const messagesDiv = document.getElementById('chatMessages');
                if (!messagesDiv) return;
                
                messagesDiv.innerHTML = '';
                history.forEach(msg => {
                    addMessageToChat('user', msg.user_message);
                    addMessageToChat('assistant', msg.ai_response);
                });
                
                const sessionResponse = await fetch(`${API_BASE}/chat/sessions`, {
                    headers: getAuthHeaders()
                });
                if (sessionResponse.ok) {
                    const sessions = await sessionResponse.json();
                    const session = sessions.find(s => s.id === sessionId);
                    if (session) {
                        if (document.getElementById('chatLanguage')) {
                            document.getElementById('chatLanguage').value = session.language || 'ru';
                        }
                        if (session.file_id && document.getElementById('chatFileSelect')) {
                            document.getElementById('chatFileSelect').value = session.file_id;
                        }
                    }
                }
                
                loadChatSessions();
            } catch (error) {
                console.error('Error loading chat session:', error);
                showAlert('Error loading chat: ' + error.message, 'error');
            }
        }

        function addMessageToChat(role, content) {
            const messagesDiv = document.getElementById('chatMessages');
            if (!messagesDiv) return;
            
            const emptyState = messagesDiv.querySelector('div[style*="text-align: center"]');
            if (emptyState) emptyState.remove();
            
            const messageDiv = document.createElement('div');
            messageDiv.className = `chat-message ${role}`;
            messageDiv.style.cssText = `
                margin-bottom: 15px;
                padding: 15px 20px;
                border-radius: 12px;
                background: ${role === 'user' ? 'rgba(0,102,204,0.2)' : 'rgba(255,255,255,0.05)'};
                max-width: 85%;
                margin-left: ${role === 'user' ? 'auto' : '0'};
                margin-right: ${role === 'user' ? '0' : 'auto'};
                border: 1px solid ${role === 'user' ? 'rgba(0,102,204,0.3)' : 'rgba(255,255,255,0.1)'};
                word-wrap: break-word;
            `;
            
            const icon = role === 'user' ? '<i class="fas fa-user"></i>' : '<i class="fas fa-robot"></i>';
            messageDiv.innerHTML = `
                <div style="display: flex; gap: 10px; align-items: flex-start;">
                    <div style="font-size: 1.2em; color: ${role === 'user' ? 'var(--primary)' : '#8b9bb4'}; margin-top: 2px;">
                        ${icon}
                    </div>
                    <div style="flex: 1; color: var(--lighter); white-space: pre-wrap; line-height: 1.6;">${renderMarkdown(content)}</div>
                </div>
            `;
            
            messagesDiv.appendChild(messageDiv);
            messagesDiv.scrollTop = messagesDiv.scrollHeight;
        }

        async function sendChatMessage() {
            const input = document.getElementById('chatInput');
            if (!input) return;
            
            const message = input.value.trim();
            if (!message) return;
            
            const language = document.getElementById('chatLanguage')?.value || 'ru';
            const btn = document.getElementById('chatSendBtn');
            if (btn) {
                btn.disabled = true;
                btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i>';
            }
            
            addMessageToChat('user', message);
            input.value = '';
            input.style.height = 'auto';
            
            try {
                const formData = new FormData();
                formData.append('message', message);
                formData.append('language', language);
                const fileSelect = document.getElementById('chatFileSelect');
                if (fileSelect && fileSelect.value) {
                    formData.append('file_id', fileSelect.value);
                }
                if (currentChatSession) {
                    formData.append('session_id', currentChatSession);
                }
                
                const response = await fetch(`${API_BASE}/chat`, {
                    method: 'POST',
                    headers: getAuthHeaders(),
                    body: formData
                });
                
                if (!response.ok) {
                    const errorData = await response.json().catch(() => ({detail: response.statusText}));
                    throw new Error(errorData.detail || `HTTP ${response.status}`);
                }
                
                const result = await response.json();
                if (!currentChatSession) {
                    currentChatSession = result.session_id;
                    loadChatSessions();
                }
                
                addMessageToChat('assistant', result.response);
            } catch (error) {
                console.error('Chat error:', error);
                showAlert('Chat error: ' + error.message, 'error');
                const messagesDiv = document.getElementById('chatMessages');
                if (messagesDiv && messagesDiv.lastChild) {
                    messagesDiv.removeChild(messagesDiv.lastChild);
                }
            } finally {
                if (btn) {
                    btn.disabled = false;
                    btn.innerHTML = '<i class="fas fa-paper-plane"></i> Send';
                }
            }
        }

        function newChatSession() {
            currentChatSession = null;
            const messagesDiv = document.getElementById('chatMessages');
            if (messagesDiv) {
                messagesDiv.innerHTML = `
                    <div style="text-align: center; color: #8b9bb4; padding: 40px;">
                        <i class="fas fa-comments" style="font-size: 3em; margin-bottom: 15px; opacity: 0.5;"></i>
                        <p>Start a new conversation</p>
                    </div>
                `;
            }
            const input = document.getElementById('chatInput');
            if (input) input.value = '';
            loadChatSessions();
        }

        async function deleteChatSession(sessionId) {
            if (!confirm('Delete this chat session?')) return;
            
            try {
                const response = await fetch(`${API_BASE}/chat/session/${sessionId}`, {
                    method: 'DELETE',
                    headers: getAuthHeaders()
                });
                
                if (!response.ok) throw new Error('Failed to delete session');
                
                if (currentChatSession === sessionId) {
                    newChatSession();
                } else {
                    loadChatSessions();
                }
            } catch (error) {
                console.error('Error deleting session:', error);
                showAlert('Error deleting chat: ' + error.message, 'error');
            }
        }
