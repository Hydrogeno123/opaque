/**
 * opaque-client.js - OPAQUE 协议 Web 客户端辅助函数
 * 主要用于处理 Base64 编码/解码和通用工具函数
 */

const OpaqueClient = {
    base64Encode: function(data) {
        if (typeof data === 'string') {
            return btoa(data);
        } else if (data instanceof Uint8Array) {
            let binary = '';
            for (let i = 0; i < data.length; i++) {
                binary += String.fromCharCode(data[i]);
            }
            return btoa(binary);
        }
        return btoa(String(data));
    },

    base64Decode: function(base64) {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
    },

    bytesToHex: function(bytes) {
        return Array.from(bytes)
            .map(b => b.toString(16).padStart(2, '0'))
            .join(' ');
    },

    showNotification: function(message, type = 'info') {
        const notification = document.createElement('div');
        notification.className = `fixed top-20 right-4 z-50 glass-card rounded-xl p-4 max-w-sm animate-slide-in`;
        
        const colors = {
            info: 'bg-blue-50 border-blue-200',
            success: 'bg-green-50 border-green-200',
            error: 'bg-red-50 border-red-200',
            warning: 'bg-yellow-50 border-yellow-200'
        };
        
        notification.innerHTML = `
            <div class="${colors[type]} rounded-lg p-4">
                <p class="text-sm">${message}</p>
            </div>
        `;
        
        document.body.appendChild(notification);
        
        setTimeout(() => {
            notification.remove();
        }, 3000);
    },

    validatePassword: function(password) {
        const minLength = 8;
        const hasUpperCase = /[A-Z]/.test(password);
        const hasLowerCase = /[a-z]/.test(password);
        const hasNumbers = /\d/.test(password);
        const hasSpecialChar = /[!@#$%^&*(),.?":{}|<>]/.test(password);
        
        const errors = [];
        
        if (password.length < minLength) {
            errors.push(`密码长度至少 ${minLength} 个字符`);
        }
        if (!hasUpperCase) {
            errors.push('包含至少一个大写字母');
        }
        if (!hasLowerCase) {
            errors.push('包含至少一个小写字母');
        }
        if (!hasNumbers) {
            errors.push('包含至少一个数字');
        }
        if (!hasSpecialChar) {
            errors.push('包含至少一个特殊字符');
        }
        
        return {
            valid: errors.length === 0,
            errors: errors
        };
    },

    generateSecurePassword: function(length = 16) {
        const charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()';
        let password = '';
        const values = new Uint32Array(length);
        crypto.getRandomValues(values);
        
        for (let i = 0; i < length; i++) {
            password += charset[values[i] % charset.length];
        }
        
        return password;
    }
};

if (typeof module !== 'undefined' && module.exports) {
    module.exports = OpaqueClient;
}
