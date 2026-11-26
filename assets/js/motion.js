/**
 * FraudGuard - Unified Motion & Native High-FPS Scroll Engine
 *
 * Key Guarantees:
 * - 100% native OS/browser vertical, wheel, trackpad, touch, modal, and nested-container scrolling (zero wheel hijacking)
 * - Uses passive rAF scroll throttling + IntersectionObserver off-thread reveals for crisp 60-120fps scrolling
 * - Cinematic Opening tracks measurable load milestones, supports Skip, plays once per session, and never traps users
 */

(function () {
    'use strict';

    const prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const isFinePointer = window.matchMedia && window.matchMedia('(hover: hover) and (pointer: fine)').matches;

    function finishPageLoader() {
        const loader = document.getElementById('fg-page-loader');
        if (loader) {
            setTimeout(() => loader.classList.add('done'), 180);
        }
    }

    /**
     * Extraordinary Cinematic Website Opening (Real Resource Progress + GPU Canvas + Skip + Failsafe)
     */
    function initCinematicIntro(onComplete) {
        const overlay = document.getElementById('fg-cinematic-intro');
        if (!overlay) {
            onComplete();
            return;
        }

        let alreadySeen = false;
        try {
            alreadySeen = sessionStorage.getItem('fg_intro_seen') === '1';
        } catch (e) {}

        if (prefersReduced || alreadySeen || document.documentElement.classList.contains('fg-intro-skip')) {
            overlay.remove();
            onComplete();
            return;
        }

        const fillEl = document.getElementById('fg-intro-progress-fill');
        const pctEl = document.getElementById('fg-intro-pct');
        const statusEl = document.getElementById('fg-intro-status');
        const skipBtn = document.getElementById('fg-intro-skip');
        const canvas = document.getElementById('fg-intro-canvas');

        let dismissed = false;
        let rafId = null;

        if (canvas && canvas.getContext) {
            const ctx = canvas.getContext('2d');
            const isMobile = window.innerWidth < 768;
            const count = isMobile ? 20 : 36;
            let w = (canvas.width = window.innerWidth);
            let h = (canvas.height = window.innerHeight);

            const nodes = Array.from({ length: count }, () => ({
                x: Math.random() * w,
                y: Math.random() * h,
                vx: (Math.random() - 0.5) * 0.45,
                vy: (Math.random() - 0.5) * 0.45,
                r: 1.4 + Math.random() * 1.5,
            }));

            const onResize = () => {
                w = canvas.width = window.innerWidth;
                h = canvas.height = window.innerHeight;
            };
            window.addEventListener('resize', onResize, { passive: true });

            const draw = () => {
                if (dismissed) {
                    window.removeEventListener('resize', onResize);
                    return;
                }
                ctx.clearRect(0, 0, w, h);
                for (let i = 0; i < nodes.length; i++) {
                    const a = nodes[i];
                    a.x += a.vx;
                    a.y += a.vy;
                    if (a.x < 0 || a.x > w) a.vx *= -1;
                    if (a.y < 0 || a.y > h) a.vy *= -1;

                    ctx.beginPath();
                    ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
                    ctx.fillStyle = 'rgba(52, 211, 153, 0.72)';
                    ctx.fill();

                    for (let j = i + 1; j < nodes.length; j++) {
                        const b = nodes[j];
                        const dist = Math.hypot(a.x - b.x, a.y - b.y);
                        if (dist < 125) {
                            ctx.beginPath();
                            ctx.moveTo(a.x, a.y);
                            ctx.lineTo(b.x, b.y);
                            ctx.strokeStyle = `rgba(56, 189, 248, ${(1 - dist / 125) * 0.2})`;
                            ctx.lineWidth = 1;
                            ctx.stroke();
                        }
                    }
                }
                rafId = requestAnimationFrame(draw);
            };
            rafId = requestAnimationFrame(draw);
        }

        const dismiss = (immediate = false) => {
            if (dismissed) return;
            dismissed = true;
            if (rafId) cancelAnimationFrame(rafId);
            try {
                sessionStorage.setItem('fg_intro_seen', '1');
            } catch (e) {}

            if (immediate) {
                overlay.remove();
                onComplete();
                return;
            }
            overlay.classList.add('is-exiting');
            onComplete();
            setTimeout(() => {
                overlay.remove();
            }, 520);
        };

        let currentPct = 0;
        const setProgress = (targetPct, label) => {
            if (dismissed) return;
            currentPct = Math.max(currentPct, Math.min(100, Math.round(targetPct)));
            if (fillEl) fillEl.style.width = `${currentPct}%`;
            if (pctEl) pctEl.textContent = `${currentPct}%`;
            if (statusEl && label) statusEl.textContent = label;
        };

        const computeMeasuredProgress = () => {
            const expectedAssets = document.querySelectorAll('link[rel="stylesheet"], script[src], img').length || 1;
            const loadedEntries = window.performance && performance.getEntriesByType
                ? performance.getEntriesByType('resource').length
                : 0;
            const resourceRatio = Math.min(1, loadedEntries / Math.max(1, expectedAssets));
            const base = document.readyState === 'complete' ? 85 : (document.readyState === 'interactive' ? 45 : 20);
            return Math.min(92, base + resourceRatio * 40);
        };

        setProgress(computeMeasuredProgress(), 'Loading cybersecurity stylesheet...');

        const fontsReady = (document.fonts && document.fonts.ready)
            ? document.fonts.ready.then(() => setProgress(Math.max(currentPct, 82), 'Activating typography & HUD...')).catch(() => {})
            : Promise.resolve();

        const windowLoaded = new Promise((resolve) => {
            if (document.readyState === 'complete') {
                resolve();
            } else {
                window.addEventListener('load', resolve, { once: true });
            }
        });

        Promise.all([fontsReady, windowLoaded]).then(() => {
            setProgress(100, 'System verified. Entering FraudGuard...');
            setTimeout(() => dismiss(false), 450);
        });

        skipBtn?.addEventListener('click', () => dismiss(false));
        const onKey = (e) => {
            if (e.key === 'Escape') {
                document.removeEventListener('keydown', onKey);
                dismiss(false);
            }
        };
        document.addEventListener('keydown', onKey);

        setTimeout(() => {
            setProgress(100, 'Ready');
            dismiss(false);
        }, 2800);
    }

    /**
     * Passive rAF-throttled scroll chrome (never blocks native compositor scrolling)
     */
    function initScrollChrome() {
        const nav = document.getElementById('main-nav');
        const bar = document.getElementById('fg-scroll-progress');
        if (!nav && !bar) return;

        let ticking = false;
        const updateChrome = () => {
            ticking = false;
            const scrollY = window.scrollY || window.pageYOffset || 0;
            if (nav) {
                nav.classList.toggle('scrolled', scrollY > 18);
            }
            if (bar) {
                const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
                const progress = Math.min(1, Math.max(0, scrollY / max));
                bar.style.transform = `scaleX(${progress})`;
            }
        };

        window.addEventListener('scroll', () => {
            if (!ticking) {
                ticking = true;
                requestAnimationFrame(updateChrome);
            }
        }, { passive: true });

        updateChrome();
    }

    function splitHeadlineWords(el) {
        if (!el || el.dataset.fgSplit === '1') return [];
        el.dataset.fgSplit = '1';

        const wordInners = [];
        const walk = (node) => {
            const children = Array.from(node.childNodes);
            children.forEach((child) => {
                if (child.nodeType === Node.TEXT_NODE) {
                    const text = child.textContent || '';
                    const tokens = text.split(/(\s+)/);
                    const frag = document.createDocumentFragment();
                    tokens.forEach((tok) => {
                        if (/^\s+$/.test(tok) || tok === '') {
                            frag.appendChild(document.createTextNode(tok));
                        } else {
                            const mask = document.createElement('span');
                            mask.className = 'fg-word-mask';
                            const inner = document.createElement('span');
                            inner.className = 'fg-word-inner';
                            inner.textContent = tok;
                            mask.appendChild(inner);
                            frag.appendChild(mask);
                            wordInners.push(inner);
                        }
                    });
                    node.replaceChild(frag, child);
                } else if (child.nodeType === Node.ELEMENT_NODE) {
                    walk(child);
                }
            });
        };
        walk(el);
        return wordInners;
    }

    function initHeroChoreography() {
        if (typeof gsap === 'undefined') return;

        const hero = document.querySelector('.fg-hero');
        if (!hero) return;

        const headline = hero.querySelector('.fg-split-headline');
        const wordInners = headline ? splitHeadlineWords(headline) : [];
        const staggers = hero.querySelectorAll('.fg-hero-stagger');
        const media = hero.querySelector('.fg-hero-media');
        const chips = hero.querySelectorAll('.fg-hero-float-chip');

        const tl = gsap.timeline({ defaults: { ease: 'power4.out' } });

        if (wordInners.length > 0) {
            tl.from(wordInners, {
                yPercent: 110,
                opacity: 0,
                duration: 0.7,
                stagger: 0.035,
                clearProps: 'transform,opacity'
            }, 0.03);
        }

        if (staggers.length > 0) {
            tl.from(staggers, {
                y: 16,
                opacity: 0,
                duration: 0.6,
                stagger: 0.06,
                clearProps: 'transform,opacity'
            }, 0.12);
        }

        if (media) {
            tl.from(media, {
                y: 20,
                scale: 0.97,
                opacity: 0,
                duration: 0.75,
                clearProps: 'transform,opacity'
            }, 0.16);
        }

        if (chips.length > 0) {
            tl.from(chips, {
                y: 12,
                scale: 0.94,
                opacity: 0,
                duration: 0.55,
                stagger: 0.08,
                clearProps: 'transform,opacity'
            }, 0.36);
        }
    }

    /**
     * Off-thread IntersectionObserver reveals + counter animations (zero scroll-event jank)
     */
    function initScrollReveals() {
        const targets = Array.from(document.querySelectorAll('.fg-reveal, .scam-guide-card'))
            .filter((el) => !el.closest('.fg-hero') && !el.closest('.tab-pane') && !el.closest('.modal'));

        if ('IntersectionObserver' in window) {
            const revealObs = new IntersectionObserver((entries, observer) => {
                entries.forEach((entry) => {
                    if (entry.isIntersecting) {
                        entry.target.classList.add('fg-revealed');
                        observer.unobserve(entry.target);
                    }
                });
            }, { threshold: 0.06, rootMargin: '0px 0px -30px 0px' });

            targets.forEach((el) => {
                const rect = el.getBoundingClientRect();
                if (rect.top > window.innerHeight * 0.96) {
                    el.classList.add('fg-reveal-item');
                    revealObs.observe(el);
                }
            });

            const counters = document.querySelectorAll('.fg-counter[data-target]');
            if (counters.length > 0 && typeof gsap !== 'undefined') {
                const counterObs = new IntersectionObserver((entries, observer) => {
                    entries.forEach((entry) => {
                        if (!entry.isIntersecting) return;
                        const el = entry.target;
                        observer.unobserve(el);
                        const target = parseFloat(el.dataset.target || '0');
                        const suffix = el.dataset.suffix || '';
                        const decimals = parseInt(el.dataset.decimals || '0', 10);
                        const obj = { val: 0 };
                        gsap.to(obj, {
                            val: target,
                            duration: 1.1,
                            ease: 'power2.out',
                            onUpdate: () => {
                                const formatted = decimals > 0
                                    ? obj.val.toFixed(decimals)
                                    : Math.round(obj.val).toLocaleString('en-IN');
                                el.textContent = formatted + suffix;
                            }
                        });
                    });
                }, { threshold: 0.15 });
                counters.forEach((el) => counterObs.observe(el));
            }
        }
    }

    /**
     * Lightweight pointer-only cursor spotlight (no heavy per-pixel GSAP allocations or forced layouts)
     */
    function initLightweightSpotlight() {
        if (!isFinePointer) return;

        document.querySelectorAll('.fg-tilt-card, .scam-guide-card').forEach((card) => {
            let rafPending = false;
            let lastX = 0;
            let lastY = 0;

            card.addEventListener('mousemove', (e) => {
                lastX = e.clientX;
                lastY = e.clientY;
                if (rafPending) return;
                rafPending = true;
                requestAnimationFrame(() => {
                    rafPending = false;
                    const r = card.getBoundingClientRect();
                    const px = ((lastX - r.left) / Math.max(1, r.width)) * 100;
                    const py = ((lastY - r.top) / Math.max(1, r.height)) * 100;
                    card.style.setProperty('--mx', `${px.toFixed(1)}%`);
                    card.style.setProperty('--my', `${py.toFixed(1)}%`);
                });
            }, { passive: true });
        });
    }

    function ensureCleanScrollState() {
        document.body.classList.remove('fg-leaving');
        if (!document.querySelector('.modal.show')) {
            document.body.classList.remove('modal-open');
            document.body.style.overflow = '';
            document.body.style.paddingRight = '';
            document.documentElement.style.overflow = '';
        }
    }

    function initPageTransitions() {
        window.addEventListener('pageshow', ensureCleanScrollState);

        document.querySelectorAll('a[href]').forEach((link) => {
            const href = link.getAttribute('href') || '';
            if (
                !href ||
                href.startsWith('#') ||
                href.startsWith('tel:') ||
                href.startsWith('mailto:') ||
                href.startsWith('javascript:') ||
                link.target === '_blank' ||
                link.hasAttribute('download') ||
                link.hasAttribute('data-bs-toggle')
            ) {
                return;
            }
            link.addEventListener('click', (e) => {
                if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
                document.body.classList.add('fg-leaving');
                setTimeout(() => document.body.classList.remove('fg-leaving'), 1500);
            });
        });
    }

    function loadHero3DIfPresent() {
        if (prefersReduced || !document.getElementById('fg-hero-3d-container')) return;
        const s = document.createElement('script');
        s.src = 'https://cdn.jsdelivr.net/npm/three@0.160.0/build/three.min.js';
        s.async = true;
        s.onload = () => {
            const h = document.createElement('script');
            h.src = 'assets/js/hero3d.js';
            h.async = true;
            document.body.appendChild(h);
        };
        document.body.appendChild(s);
    }

    function initPageBannerEntrance() {
        if (typeof gsap === 'undefined') return;
        const banner = document.querySelector('.fg-page-banner');
        if (!banner) return;
        gsap.from(banner, {
            y: 12,
            opacity: 0,
            duration: 0.45,
            ease: 'power3.out',
            clearProps: 'transform,opacity'
        });
    }

    document.addEventListener('DOMContentLoaded', () => {
        ensureCleanScrollState();
        finishPageLoader();
        initPageTransitions();
        initScrollChrome();

        // Smooth native anchor navigation with sticky navbar offset
        document.querySelectorAll('a[href^="#"]').forEach((anchor) => {
            anchor.addEventListener('click', (e) => {
                const hash = anchor.getAttribute('href');
                if (hash && hash.length > 1) {
                    const target = document.querySelector(hash);
                    if (target) {
                        e.preventDefault();
                        const top = target.getBoundingClientRect().top + window.scrollY - 78;
                        window.scrollTo({ top, behavior: prefersReduced ? 'auto' : 'smooth' });
                    }
                }
            });
        });

        document.addEventListener('hidden.bs.modal', ensureCleanScrollState);

        window.FGScroll = {
            refresh: () => {},
            stop: () => {},
            start: () => {},
            scrollTo: (target) => {
                const el = typeof target === 'string' ? document.querySelector(target) : target;
                if (el) {
                    const top = el.getBoundingClientRect().top + window.scrollY - 78;
                    window.scrollTo({ top, behavior: prefersReduced ? 'auto' : 'smooth' });
                }
            }
        };

        loadHero3DIfPresent();

        initCinematicIntro(() => {
            ensureCleanScrollState();
            if (!prefersReduced) {
                initHeroChoreography();
                initPageBannerEntrance();
                initScrollReveals();
                initLightweightSpotlight();
            }
        });
    });
})();
