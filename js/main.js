/**
 * KEBAZZ TECHNOLOGIES (PVT) LTD — MAIN SCRIPT
 */
document.addEventListener('DOMContentLoaded', () => {
    initHeaderScroll();
    initMobileNav();
    initLocalClock();
    initScrollReveal();
    initContactForm();
});

function initHeaderScroll() {
    const header = document.getElementById('site-header');
    if (!header) return;

    const onScroll = () => {
        header.classList.toggle('scrolled', window.scrollY > 24);
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
}

function initMobileNav() {
    const trigger = document.getElementById('mobile-menu-trigger');
    const nav = document.getElementById('primary-navigation');
    if (!trigger || !nav) return;

    const closeMenu = () => {
        trigger.setAttribute('aria-expanded', 'false');
        nav.classList.remove('mobile-open');
        document.body.style.overflow = '';
    };

    trigger.addEventListener('click', () => {
        const isOpen = trigger.getAttribute('aria-expanded') === 'true';
        trigger.setAttribute('aria-expanded', String(!isOpen));
        nav.classList.toggle('mobile-open', !isOpen);
        document.body.style.overflow = !isOpen ? 'hidden' : '';
    });

    nav.querySelectorAll('a').forEach((link) => {
        link.addEventListener('click', closeMenu);
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && nav.classList.contains('mobile-open')) {
            closeMenu();
            trigger.focus();
        }
    });
}

function initLocalClock() {
    const clockEl = document.getElementById('galle-time');
    if (!clockEl) return;

    const updateClock = () => {
        const now = new Date();
        const formatted = new Intl.DateTimeFormat('en-US', {
            timeZone: 'Asia/Colombo',
            hour: '2-digit',
            minute: '2-digit',
            hour12: true
        }).format(now);
        clockEl.textContent = `${formatted} (Galle, LK)`;
    };

    updateClock();
    setInterval(updateClock, 30000);
}

function initScrollReveal() {
    const items = document.querySelectorAll('.reveal');
    if (!items.length) return;

    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced || !('IntersectionObserver' in window)) {
        items.forEach((el) => el.classList.add('visible'));
        return;
    }

    const observer = new IntersectionObserver(
        (entries) => {
            entries.forEach((entry) => {
                if (entry.isIntersecting) {
                    entry.target.classList.add('visible');
                    observer.unobserve(entry.target);
                }
            });
        },
        { threshold: 0.1, rootMargin: '0px 0px -40px 0px' }
    );

    items.forEach((el) => observer.observe(el));
}

function initContactForm() {
    const form = document.getElementById('kebazz-contact-form');
    const statusEl = document.getElementById('form-status');
    const submitBtn = document.getElementById('submit-btn');
    if (!form || !statusEl || !submitBtn) return;

    const controls = form.querySelectorAll('input:not([name="website"]), select, textarea');
    const supportsUserInvalid = typeof CSS !== 'undefined' && CSS.supports && CSS.supports('selector(:user-invalid)');

    const linkError = (el, shown) => {
        const errorId = el.dataset.error;
        if (!errorId) return;
        const ids = (el.getAttribute('aria-describedby') || '')
            .split(/\s+/)
            .filter((id) => id && id !== errorId);
        if (shown) ids.push(errorId);
        if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
        else el.removeAttribute('aria-describedby');
    };

    const syncControlState = (el, showFallback) => {
        const invalid = supportsUserInvalid
            ? el.matches(':user-invalid')
            : showFallback && !el.validity.valid;

        if (!supportsUserInvalid && showFallback) {
            el.classList.toggle('user-invalid-fallback', !el.validity.valid);
        }

        el.setAttribute('aria-invalid', invalid ? 'true' : 'false');
        linkError(el, invalid);
    };

    controls.forEach((el) => {
        el.setAttribute('aria-invalid', 'false');
        el.addEventListener('blur', () => syncControlState(el, true));
        el.addEventListener('input', () => {
            if (el.getAttribute('aria-invalid') === 'true' || el.classList.contains('user-invalid-fallback')) {
                syncControlState(el, true);
            }
        });
        el.addEventListener('change', () => syncControlState(el, true));
    });

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        statusEl.textContent = '';
        statusEl.className = 'form-status';

        if (!form.checkValidity()) {
            let firstInvalid = null;
            controls.forEach((el) => {
                if (!el.validity.valid) {
                    el.classList.add('user-invalid-fallback');
                    el.setAttribute('aria-invalid', 'true');
                    linkError(el, true);
                    if (!firstInvalid) firstInvalid = el;
                }
            });
            if (firstInvalid) firstInvalid.focus();
            statusEl.textContent = 'Please complete the highlighted required fields.';
            statusEl.classList.add('is-error');
            return;
        }

        const originalBtnHtml = submitBtn.innerHTML;
        submitBtn.disabled = true;
        submitBtn.textContent = 'Sending...';

        try {
            const response = await fetch(form.action, {
                method: 'POST',
                body: new FormData(form)
            });

            const result = await response.json().catch(() => null);
            if (!response.ok || !result || result.status !== 'success') {
                throw new Error(result?.message || 'Unable to send inquiry right now.');
            }

            form.reset();
            controls.forEach((el) => {
                el.classList.remove('user-invalid-fallback');
                el.setAttribute('aria-invalid', 'false');
                linkError(el, false);
            });

            statusEl.textContent = 'Inquiry received. Our team in Galle Fort will respond within 12 hours.';
            statusEl.classList.add('is-success');
        } catch (err) {
            const msg = err && err.message && err.message !== 'Failed to fetch'
                ? err.message
                : 'Unable to reach the mail server right now.';
            statusEl.textContent = `${msg} Please call or WhatsApp 077 506 0097 or email info@kebazz.com.`;
            statusEl.classList.add('is-error');
        } finally {
            submitBtn.disabled = false;
            submitBtn.innerHTML = originalBtnHtml;
        }
    });
}
