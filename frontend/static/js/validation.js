/**
 * Form validation utilities for ZORBOX
 */

class FormValidator {
    // Email validation
    static validateEmail(email) {
        if (!email) {
            return { valid: false, message: 'Email is required' };
        }

        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            return { valid: false, message: 'Please enter a valid email address' };
        }

        return { valid: true };
    }

    // Password validation
    static validatePassword(password, minLength = 8) {
        if (!password) {
            return { valid: false, message: 'Password is required' };
        }

        if (password.length < minLength) {
            return { valid: false, message: `Password must be at least ${minLength} characters long` };
        }

        // Check for at least one letter and one number
        const hasLetter = /[a-zA-Z]/.test(password);
        const hasNumber = /[0-9]/.test(password);

        if (!hasLetter || !hasNumber) {
            return { 
                valid: false, 
                message: 'Password must contain at least one letter and one number',
                strength: 'weak'
            };
        }

        // Check password strength
        let strength = 'medium';
        if (password.length >= 12 && /[!@#$%^&*(),.?":{}|<>]/.test(password)) {
            strength = 'strong';
        }

        return { valid: true, strength };
    }

    // Confirm password validation
    static validateConfirmPassword(password, confirmPassword) {
        if (!confirmPassword) {
            return { valid: false, message: 'Please confirm your password' };
        }

        if (password !== confirmPassword) {
            return { valid: false, message: 'Passwords do not match' };
        }

        return { valid: true };
    }

    // Name validation
    static validateName(name, fieldName = 'Name') {
        if (!name || name.trim().length === 0) {
            return { valid: false, message: `${fieldName} is required` };
        }

        if (name.trim().length < 2) {
            return { valid: false, message: `${fieldName} must be at least 2 characters long` };
        }

        if (name.length > 50) {
            return { valid: false, message: `${fieldName} must be less than 50 characters` };
        }

        return { valid: true };
    }

    // URL validation
    static validateUrl(url) {
        if (!url) {
            return { valid: false, message: 'URL is required' };
        }

        try {
            const urlObj = new URL(url);
            if (!['http:', 'https:'].includes(urlObj.protocol)) {
                return { valid: false, message: 'URL must start with http:// or https://' };
            }

            // Check for localhost (security)
            if (['localhost', '127.0.0.1', '0.0.0.0'].includes(urlObj.hostname)) {
                return { valid: false, message: 'Localhost URLs are not allowed for security reasons' };
            }

            return { valid: true };
        } catch (e) {
            return { valid: false, message: 'Please enter a valid URL' };
        }
    }

    // File validation
    static validateFile(file, maxSize = 100 * 1024 * 1024, allowedTypes = []) {
        if (!file) {
            return { valid: false, message: 'Please select a file' };
        }

        if (file.size > maxSize) {
            const maxSizeMB = (maxSize / (1024 * 1024)).toFixed(1);
            return { valid: false, message: `File size must be less than ${maxSizeMB} MB` };
        }

        if (allowedTypes.length > 0) {
            const fileExtension = '.' + file.name.split('.').pop().toLowerCase();
            if (!allowedTypes.includes(fileExtension)) {
                return { valid: false, message: `File type not allowed. Allowed types: ${allowedTypes.join(', ')}` };
            }
        }

        return { valid: true };
    }

    // Real-time validation with visual feedback
    static setupRealTimeValidation(input, validator, errorElement) {
        let timeout;
        
        input.addEventListener('input', () => {
            clearTimeout(timeout);
            timeout = setTimeout(() => {
                const result = validator(input.value);
                this.showValidationResult(input, result, errorElement);
            }, 300); // Debounce 300ms
        });

        input.addEventListener('blur', () => {
            const result = validator(input.value);
            this.showValidationResult(input, result, errorElement);
        });
    }

    // Show validation result
    static showValidationResult(input, result, errorElement) {
        if (result.valid) {
            input.classList.remove('invalid');
            input.classList.add('valid');
            if (errorElement) {
                errorElement.textContent = '';
                errorElement.style.display = 'none';
            }
        } else {
            input.classList.remove('valid');
            input.classList.add('invalid');
            if (errorElement) {
                errorElement.textContent = result.message || 'Invalid input';
                errorElement.style.display = 'block';
            }
        }
    }

    // Validate entire form
    static validateForm(formElement, validators) {
        const errors = {};
        let isValid = true;

        for (const [fieldName, validator] of Object.entries(validators)) {
            const input = formElement.querySelector(`[name="${fieldName}"]`);
            if (input) {
                const result = validator(input.value);
                if (!result.valid) {
                    errors[fieldName] = result.message;
                    isValid = false;
                    this.showValidationResult(input, result, input.nextElementSibling);
                }
            }
        }

        return { isValid, errors };
    }
}

// Export for module systems
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { FormValidator };
}

