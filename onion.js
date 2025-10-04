class SecurityManager {
    constructor() {
        this.rateLimits = new Map();
        this.maxRequestsPerMinute = 10;
        this.suspiciousPatterns = [
            /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi,
            /javascript:/gi,
            /on\w+\s*=/gi,
            /eval\(/gi,
            /union\s+select/gi,
            /drop\s+table/gi,
            /insert\s+into/gi,
            /select\s+\*\s+from/gi,
            /--/g,
            /\/\*/g
        ];
    }

    sanitizeInput(input) {
        if (typeof input !== 'string') return '';

        let sanitized = input.trim()
            .replace(/[<>]/g, '')
            .replace(/'/g, '')
            .replace(/"/g, '')
            .replace(/`/g, '')
            .replace(/\$/g, '')
            .replace(/\|/g, '')
            .replace(/&/g, '')
            .replace(/\?/g, '')
            .replace(/\*/g, '')
            .replace(/\\/g, '')
            .replace(/\//g, '');

        for (let pattern of this.suspiciousPatterns) {
            if (pattern.test(sanitized)) {
                throw new Error('Обнаружена потенциально опасная строка');
            }
        }

        return sanitized.substring(0, 100);
    }

    checkRateLimit(identifier) {
        const now = Date.now();
        const windowStart = now - 60000;

        if (!this.rateLimits.has(identifier)) {
            this.rateLimits.set(identifier, []);
        }

        const requests = this.rateLimits.get(identifier).filter(time => time > windowStart);

        if (requests.length >= this.maxRequestsPerMinute) {
            return false;
        }

        requests.push(now);
        this.rateLimits.set(identifier, requests);
        return true;
    }

    validateSearchType(type, value) {
        const validators = {
            phone: (val) => /^[\d+\-\s()]{10,20}$/.test(val.replace(/[\s\-+()]/g, '')),
            email: (val) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val) && val.length <= 100,
            inn: (val) => /^\d{10,12}$/.test(val),
            snils: (val) => /^[\d\-]{11,14}$/.test(val.replace(/\D/g, ''))
        };

        return validators[type] ? validators[type](value) : false;
    }
}

class APIService {
    constructor() {
        this.baseURL = '/api/search';
        this.security = new SecurityManager();
        this.activeRequests = new Map();
    }

    async search(type, query) {
        const identifier = `${type}_${query}`;

        if (!this.security.checkRateLimit(identifier)) {
            throw new Error('Превышен лимит запросов. Попробуйте позже.');
        }

        if (!this.security.validateSearchType(type, query)) {
            throw new Error('Неверный формат данных');
        }

        const sanitizedQuery = this.security.sanitizeInput(query);

        if (this.activeRequests.has(identifier)) {
            return this.activeRequests.get(identifier);
        }

        const promise = fetch(this.baseURL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json'
            },
            body: JSON.stringify({
                type: type,
                query: sanitizedQuery
            })
        })
            .then(async response => {
                this.activeRequests.delete(identifier);

                if (!response.ok) {
                    const errorData = await response.json().catch(() => ({}));
                    throw new Error(errorData.error || `Ошибка сервера: ${response.status}`);
                }

                const data = await response.json();
                return {
                    formatted: this.formatResponse(type, sanitizedQuery, data),
                    raw: data,
                    success: true
                };
            })
            .catch(error => {
                this.activeRequests.delete(identifier);
                throw error;
            });

        this.activeRequests.set(identifier, promise);
        return promise;
    }

    formatResponse(type, query, data) {
        if (!data.success) {
            return `❌ Ошибка: ${data.error}`;
        }

        if (!data.results || data.results.length === 0) {
            return `🔍 ${this.getSearchIcon(type)} ${query}\n└ Данные не найдены`;
        }

        let output = `🔍 ${this.getSearchIcon(type)} ${query}\n\n`;

        data.results.forEach((result, resultIndex) => {
            output += `📄 Результат ${resultIndex + 1}:\n`;

            Object.entries(result).forEach(([key, value], index, array) => {
                const isLast = index === array.length - 1;
                const prefix = isLast ? '└' : '├';
                const formattedKey = this.formatFieldName(key);

                if (Array.isArray(value)) {
                    output += `${prefix} ${formattedKey}:\n`;
                    value.forEach((item, itemIndex) => {
                        const itemPrefix = itemIndex === value.length - 1 ? '   └' : '   ├';
                        output += `${itemPrefix} ${item}\n`;
                    });
                } else if (typeof value === 'object' && value !== null) {
                    output += `${prefix} ${formattedKey}:\n`;
                    Object.entries(value).forEach(([subKey, subValue], subIndex, subArray) => {
                        const subPrefix = subIndex === subArray.length - 1 ? '   └' : '   ├';
                        output += `${subPrefix} ${this.formatFieldName(subKey)}: ${subValue}\n`;
                    });
                } else {
                    output += `${prefix} ${formattedKey}: ${value}\n`;
                }
            });

            output += '\n';
        });

        if (data.search_time_seconds) {
            output += `⏱️ Время поиска: ${data.search_time_seconds} сек.\n`;
        }

        if (data.total_results) {
            output += `📊 Всего результатов: ${data.total_results}\n`;
        }

        return output;
    }

    getSearchIcon(type) {
        const icons = {
            phone: '📱',
            email: '📧',
            inn: '🔢',
            snils: '📋'
        };
        return icons[type] || '🔍';
    }

    formatFieldName(fieldName) {
        const fieldMap = {
            'fio': 'ФИО',
            'address': 'Адрес',
            'phone': 'Телефон',
            'data': 'Источник данных',
            'email': 'Email',
            'inn': 'ИНН',
            'snils': 'СНИЛС',
            'search_time_seconds': 'Время поиска',
            'total_results': 'Всего результатов'
        };

        return fieldMap[fieldName] || fieldName;
    }
}

class ResultManager {
    constructor() {
        this.currentResults = new Map();
    }

    storeResults(type, data) {
        this.currentResults.set(type, {
            formatted: data.formatted,
            raw: data.raw,
            currentIndex: 0,
            totalResults: data.raw.results ? data.raw.results.length : 0
        });
    }

    getCurrentResult(type) {
        return this.currentResults.get(type);
    }

    navigateResults(type, direction) {
        const resultData = this.currentResults.get(type);
        if (!resultData) return null;

        if (direction === 'next') {
            resultData.currentIndex = Math.min(resultData.currentIndex + 1, resultData.totalResults - 1);
        } else if (direction === 'prev') {
            resultData.currentIndex = Math.max(resultData.currentIndex - 1, 0);
        }

        return this.formatSingleResult(type, resultData);
    }

    formatSingleResult(type, resultData) {
        if (!resultData.raw.results || resultData.raw.results.length === 0) {
            return resultData.formatted;
        }

        const currentResult = resultData.raw.results[resultData.currentIndex];
        let output = `🔍 ${this.getSearchIcon(type)} ${resultData.raw.query || 'Запрос'}\n\n`;
        output += `📄 Результат ${resultData.currentIndex + 1} из ${resultData.totalResults}:\n`;

        Object.entries(currentResult).forEach(([key, value], index, array) => {
            const isLast = index === array.length - 1;
            const prefix = isLast ? '└' : '├';
            const formattedKey = this.formatFieldName(key);

            if (Array.isArray(value)) {
                output += `${prefix} ${formattedKey}:\n`;
                value.forEach((item, itemIndex) => {
                    const itemPrefix = itemIndex === value.length - 1 ? '   └' : '   ├';
                    output += `${itemPrefix} ${item}\n`;
                });
            } else if (typeof value === 'object' && value !== null) {
                output += `${prefix} ${formattedKey}:\n`;
                Object.entries(value).forEach(([subKey, subValue], subIndex, subArray) => {
                    const subPrefix = subIndex === subArray.length - 1 ? '   └' : '   ├';
                    output += `${subPrefix} ${this.formatFieldName(subKey)}: ${subValue}\n`;
                });
            } else {
                output += `${prefix} ${formattedKey}: ${value}\n`;
            }
        });

        if (resultData.raw.search_time_seconds) {
            output += `\n⏱️ Время поиска: ${resultData.raw.search_time_seconds} сек.\n`;
        }

        return output;
    }

    getSearchIcon(type) {
        const icons = {
            phone: '📱',
            email: '📧',
            inn: '🔢',
            snils: '📋'
        };
        return icons[type] || '🔍';
    }

    formatFieldName(fieldName) {
        const fieldMap = {
            'fio': 'ФИО',
            'address': 'Адрес',
            'phone': 'Телефон',
            'data': 'Источник данных',
            'email': 'Email',
            'inn': 'ИНН',
            'snils': 'СНИЛС'
        };
        return fieldMap[fieldName] || fieldName;
    }
}

class UIManager {
    constructor() {
        this.apiService = new APIService();
        this.resultManager = new ResultManager();
        this.notification = document.getElementById('notification');
        this.initEventListeners();
    }

    initEventListeners() {
        document.querySelectorAll('.search-btn').forEach(button => {
            button.addEventListener('click', (e) => this.handleSearch(e));
        });

        document.querySelectorAll('.search-input').forEach(input => {
            input.addEventListener('keypress', (e) => {
                if (e.key === 'Enter') {
                    this.handleSearch(e);
                }
            });
        });

        document.querySelectorAll('.result-nav-btn').forEach(button => {
            button.addEventListener('click', (e) => this.handleNavigation(e));
        });

        document.querySelectorAll('.raw-data-toggle').forEach(toggle => {
            toggle.addEventListener('click', (e) => this.toggleRawData(e));
        });
    }

    async handleSearch(event) {
        event.preventDefault();

        const button = event.target.closest('.search-btn');
        const type = button.dataset.type;
        const input = document.querySelector(`.search-input[data-type="${type}"]`);
        const query = input.value.trim();
        const resultContainer = button.closest('.content-block').querySelector('.result-container');
        const resultElement = document.getElementById(`${type}-result`);
        const rawElement = document.getElementById(`${type}-raw`);
        const prevBtn = resultContainer.querySelector('.prev-btn');
        const nextBtn = resultContainer.querySelector('.next-btn');
        const counter = resultContainer.querySelector('.result-counter');

        if (!query) {
            this.showInputError(input);
            return;
        }

        try {
            button.disabled = true;
            this.showNotification();
            this.hideResult(resultContainer);

            const result = await this.apiService.search(type, query);

            this.hideNotification();
            this.resultManager.storeResults(type, result);

            this.showResult(resultContainer, resultElement, result.formatted);
            this.showRawData(rawElement, result.raw);
            this.updateNavigation(type, prevBtn, nextBtn, counter);

        } catch (error) {
            this.hideNotification();
            this.showError(resultContainer, resultElement, error.message);
        } finally {
            button.disabled = false;
        }
    }

    handleNavigation(event) {
        const button = event.target.closest('.result-nav-btn');
        const resultContainer = button.closest('.result-container');
        const type = resultContainer.querySelector('.search-input').dataset.type;
        const resultElement = document.getElementById(`${type}-result`);
        const prevBtn = resultContainer.querySelector('.prev-btn');
        const nextBtn = resultContainer.querySelector('.next-btn');
        const counter = resultContainer.querySelector('.result-counter');

        const direction = button.classList.contains('prev-btn') ? 'prev' : 'next';
        const formattedResult = this.resultManager.navigateResults(type, direction);

        if (formattedResult) {
            resultElement.textContent = formattedResult;
            this.updateNavigation(type, prevBtn, nextBtn, counter);
        }
    }

    updateNavigation(type, prevBtn, nextBtn, counter) {
        const resultData = this.resultManager.getCurrentResult(type);
        if (!resultData) return;

        const currentIndex = resultData.currentIndex + 1;
        const totalResults = resultData.totalResults;

        prevBtn.disabled = currentIndex === 1;
        nextBtn.disabled = currentIndex === totalResults;
        counter.textContent = `${currentIndex}/${totalResults}`;
    }

    toggleRawData(event) {
        const toggle = event.currentTarget;
        const container = toggle.closest('.raw-data-container');

        container.classList.toggle('expanded');
        toggle.classList.toggle('active');

        const icon = toggle.querySelector('.fa-chevron-down');
        const text = toggle.querySelector('span');

        if (container.classList.contains('expanded')) {
            text.textContent = 'Скрыть сырые данные API';
        } else {
            text.textContent = 'Показать сырые данные API';
        }
    }

    showNotification() {
        this.notification.classList.remove('hidden');
    }

    hideNotification() {
        this.notification.classList.add('hidden');
    }

    showInputError(input) {
        input.style.animation = 'shake 0.5s';
        setTimeout(() => {
            input.style.animation = '';
        }, 500);
    }

    showResult(container, element, result) {
        element.textContent = result;
        container.classList.remove('hidden');

        const block = container.closest('.content-block');
        block.style.height = 'auto';
    }

    showRawData(element, rawData) {
        element.textContent = JSON.stringify(rawData, null, 2);
    }

    hideResult(container) {
        container.classList.add('hidden');
    }

    showError(container, element, error) {
        element.textContent = `❌ Ошибка: ${error}`;
        container.classList.remove('hidden');

        const block = container.closest('.content-block');
        block.style.height = 'auto';
    }
}

particlesJS('particles-js', {
    particles: {
        number: { value: 80, density: { enable: true, value_area: 800 } },
        color: { value: ["#ff0080", "#00ffff", "#ffffff"] },
        shape: { type: "circle" },
        opacity: { value: 0.5, random: true },
        size: { value: 3, random: true },
        line_linked: { enable: true, distance: 150, color: "#ff0080", opacity: 0.2, width: 1 },
        move: { enable: true, speed: 2, direction: "none", random: true, straight: false, out_mode: "out", bounce: false }
    },
    interactivity: {
        detect_on: "canvas",
        events: {
            onhover: { enable: true, mode: "repulse" },
            onclick: { enable: true, mode: "push" }
        }
    },
    retina_detect: true
});

const loginModal = document.getElementById('loginModal');
const loginForm = document.getElementById('loginForm');
const usernameInput = document.getElementById('username');
const mainContent = document.getElementById('mainContent');
const userDisplayName = document.getElementById('userDisplayName');
const logoutBtn = document.getElementById('logoutBtn');
let uiManager;

document.addEventListener('DOMContentLoaded', function () {
    const savedUsername = localStorage.getItem('username');

    const logoImage = document.querySelector('.logo-image');
    logoImage.onerror = function () {
        this.style.display = 'none';
        const emojiFallback = document.createElement('div');
        emojiFallback.innerHTML = '🌰';
        emojiFallback.style.cssText = 'width: 40px; height: 40px; border-radius: 50%; background: linear-gradient(45deg, #ff0080, #00ffff); display: flex; align-items: center; justify-content: center; font-size: 1.5rem;';
        this.parentNode.insertBefore(emojiFallback, this);
    };

    if (savedUsername) {
        showMainContent(savedUsername);
    } else {
        setTimeout(() => {
            loginModal.style.opacity = '1';
        }, 500);
    }
});

loginForm.addEventListener('submit', function (e) {
    e.preventDefault();

    const username = usernameInput.value.trim();

    if (username) {
        const sanitizedUsername = username.replace(/[<>]/g, '').substring(0, 50);
        localStorage.setItem('username', sanitizedUsername);

        loginModal.classList.add('fade-out');

        setTimeout(() => {
            loginModal.style.display = 'none';
            showMainContent(sanitizedUsername);
        }, 500);
    }
});

function showMainContent(username) {
    userDisplayName.textContent = username;
    mainContent.classList.remove('hidden');

    setTimeout(() => {
        mainContent.style.opacity = '1';
        uiManager = new UIManager();
    }, 100);
}

logoutBtn.addEventListener('click', function () {
    mainContent.style.opacity = '0';

    setTimeout(() => {
        localStorage.removeItem('username');
        mainContent.classList.add('hidden');
        loginModal.style.display = 'flex';
        loginModal.classList.remove('fade-out');
        loginModal.style.opacity = '1';
        usernameInput.value = '';
    }, 500);
});

document.querySelector('.logo-link').addEventListener('click', function (e) {
    e.preventDefault();
    window.open(this.href, '_blank');
});

const style = document.createElement('style');
style.textContent = `
    @keyframes shake {
        0%, 100% { transform: translateX(0); }
        25% { transform: translateX(-5px); }
        75% { transform: translateX(5px); }
    }
`;
document.head.appendChild(style);