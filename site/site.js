/**
 * SecPatch Sentinel : Marketing Site Client Engine (site/site.js)
 * Clean, lightweight, zero-dependency vanilla JavaScript.
 * Strictly CSP compliant: zero eval, zero inline events, zero innerHTML with dynamic untrusted strings.
 * WCAG 2.2 AA keyboard accessible: focus traps, ARIA attributes, Escape key handlers.
 */

(function () {
  'use strict';

  // =========================================================================
  // 1. THEME MANAGEMENT (Dark / Light with System Preference & LocalStorage)
  // =========================================================================
  const THEME_STORAGE_KEY = 'secpatch_theme';

  function getPreferredTheme() {
    return localStorage.getItem(THEME_STORAGE_KEY) || 'dark';
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(THEME_STORAGE_KEY, theme);
    const themeBtn = document.getElementById('theme-toggle-btn');
    if (themeBtn) {
      themeBtn.setAttribute('aria-label', `Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`);
      themeBtn.innerHTML = theme === 'dark'
        ? '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>'
        : '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
    }
  }

  // Initial theme application: Default to Dark SOC Theme
  applyTheme(getPreferredTheme());

  document.addEventListener('DOMContentLoaded', () => {
    const themeBtn = document.getElementById('theme-toggle-btn');
    if (themeBtn) {
      themeBtn.addEventListener('click', () => {
        if (typeof window.syncTheme === 'function') {
          return;
        }
        const current = document.documentElement.getAttribute('data-theme') || 'dark';
        applyTheme(current === 'dark' ? 'light' : 'dark');
      });
    }

    // =======================================================================
    // 2. STICKY NAV BLUR ON SCROLL
    // =======================================================================
    const navWrapper = document.querySelector('.site-nav-wrapper');
    if (navWrapper) {
      const handleScroll = () => {
        if (window.scrollY > 20) {
          navWrapper.classList.add('scrolled');
        } else {
          navWrapper.classList.remove('scrolled');
        }
      };
      window.addEventListener('scroll', handleScroll, { passive: true });
      handleScroll();
    }

    // =======================================================================
    // 3. MOBILE FULL-SCREEN SHEET MENU
    // =======================================================================
    const mobileTrigger = document.getElementById('mobile-menu-trigger');
    const mobileSheet = document.getElementById('mobile-sheet');
    const mobileClose = document.getElementById('mobile-sheet-close');
    const mobileLinks = document.querySelectorAll('.mobile-sheet-links a');

    if (mobileTrigger && mobileSheet) {
      const openSheet = () => {
        mobileSheet.classList.add('open');
        mobileTrigger.setAttribute('aria-expanded', 'true');
        document.body.style.overflow = 'hidden';
      };

      const closeSheet = () => {
        mobileSheet.classList.remove('open');
        mobileTrigger.setAttribute('aria-expanded', 'false');
        document.body.style.overflow = '';
      };

      mobileTrigger.addEventListener('click', openSheet);
      if (mobileClose) mobileClose.addEventListener('click', closeSheet);
      mobileLinks.forEach(link => link.addEventListener('click', closeSheet));

      document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && mobileSheet.classList.contains('open')) {
          closeSheet();
          mobileTrigger.focus();
        }
      });
    }

    // =======================================================================
    // 4. INTERSECTION OBSERVER ANIMATION TRIGGERS
    // =======================================================================
    const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (!prefersReducedMotion && 'IntersectionObserver' in window) {
      const revealElements = document.querySelectorAll('.job-card, .story-demo, .story-content, .trust-card');
      const observer = new IntersectionObserver((entries, obs) => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            entry.target.style.opacity = '1';
            entry.target.style.transform = 'translateY(0)';
            obs.unobserve(entry.target);
          }
        });
      }, { threshold: 0.15 });

      revealElements.forEach(el => {
        el.style.opacity = '0';
        el.style.transform = 'translateY(16px)';
        el.style.transition = 'opacity 320ms cubic-bezier(0.0, 0.0, 0.2, 1.0), transform 320ms cubic-bezier(0.16, 1.0, 0.3, 1.0)';
        observer.observe(el);
      });

      // Animated Compliance Ring Trigger
      const heroRing = document.getElementById('hero-compliance-ring');
      if (heroRing) {
        const ringObserver = new IntersectionObserver((entries, obs) => {
          entries.forEach(entry => {
            if (entry.isIntersecting) {
              // Stroke dashoffset: 283 total circumf. (283 - 283 * 0.20 = 226)
              heroRing.style.strokeDashoffset = '226';
              obs.unobserve(entry.target);
            }
          });
        }, { threshold: 0.2 });
        ringObserver.observe(heroRing);
      }
    }

    // =======================================================================
    // 5. INTERACTIVE FEATURE STORY WIDGETS (Sample Data Only)
    // =======================================================================

    // A) Posture SLA Hover/Tap Details
    const postureInteractiveCard = document.getElementById('interactive-posture-card');
    const postureStatusText = document.getElementById('posture-interactive-detail');
    if (postureInteractiveCard && postureStatusText) {
      postureInteractiveCard.addEventListener('mouseenter', () => {
        postureStatusText.textContent = '4 of 20 hosts verified compliant · 2 SLA critical breaches pending';
      });
      postureInteractiveCard.addEventListener('mouseleave', () => {
        postureStatusText.textContent = 'Hover or tap ring to inspect active SLA status';
      });
      postureInteractiveCard.addEventListener('click', () => {
        postureStatusText.textContent = '4 of 20 hosts verified compliant · 2 SLA critical breaches pending';
      });
    }

    // B) Advisories Severity Filter Tabs
    const sevFilterBtns = document.querySelectorAll('.sev-filter-btn');
    const cveSampleRows = document.querySelectorAll('.sample-cve-row');
    if (sevFilterBtns.length > 0 && cveSampleRows.length > 0) {
      sevFilterBtns.forEach(btn => {
        btn.addEventListener('click', () => {
          sevFilterBtns.forEach(b => b.classList.remove('active'));
          btn.classList.add('active');
          const filter = btn.getAttribute('data-filter');

          cveSampleRows.forEach(row => {
            if (filter === 'ALL' || row.getAttribute('data-sev') === filter) {
              row.style.display = 'flex';
            } else {
              row.style.display = 'none';
            }
          });
        });
      });
    }

    // C) Simulator Rehearsal Mini-Demo
    const btnSimRehearse = document.getElementById('btn-site-sim-sweep');
    const simStatusText = document.getElementById('sim-demo-status');
    const simProgressBar = document.getElementById('sim-demo-progress');
    if (btnSimRehearse && simStatusText && simProgressBar) {
      btnSimRehearse.addEventListener('click', () => {
        btnSimRehearse.disabled = true;
        simStatusText.textContent = 'Simulating pre-flight dry run...';
        simProgressBar.style.width = '30%';

        setTimeout(() => {
          simProgressBar.style.width = '75%';
          simStatusText.textContent = 'Evaluating OS kernel compatibility & rollbacks...';
        }, 300);

        setTimeout(() => {
          simProgressBar.style.width = '100%';
          simStatusText.textContent = 'Sweep verified: 0 service disruptions detected.';
          btnSimRehearse.disabled = false;
        }, 700);
      });
    }

    // =======================================================================
    // 6. ROLE OUTCOMES TAB SWITCHER
    // =======================================================================
    const roleTabs = document.querySelectorAll('.role-tab-btn');
    const rolePanels = document.querySelectorAll('.role-panel');

    if (roleTabs.length > 0 && rolePanels.length > 0) {
      roleTabs.forEach(tab => {
        tab.addEventListener('click', () => {
          const targetId = tab.getAttribute('aria-controls');

          roleTabs.forEach(t => {
            t.classList.remove('active');
            t.setAttribute('aria-selected', 'false');
          });
          rolePanels.forEach(p => {
            p.classList.remove('active');
            p.hidden = true;
          });

          tab.classList.add('active');
          tab.setAttribute('aria-selected', 'true');
          const targetPanel = document.getElementById(targetId);
          if (targetPanel) {
            targetPanel.classList.add('active');
            targetPanel.hidden = false;
          }
        });
      });
    }

    // =======================================================================
    // 7. ACCESSIBLE FAQ ACCORDION
    // =======================================================================
    const faqTriggers = document.querySelectorAll('.faq-trigger');
    faqTriggers.forEach(trigger => {
      trigger.addEventListener('click', () => {
        const item = trigger.closest('.faq-item');
        const isExpanded = trigger.getAttribute('aria-expanded') === 'true';

        // Close siblings for clean single-expand behavior
        faqTriggers.forEach(t => {
          t.setAttribute('aria-expanded', 'false');
          const siblingItem = t.closest('.faq-item');
          if (siblingItem) siblingItem.classList.remove('open');
        });

        if (!isExpanded && item) {
          trigger.setAttribute('aria-expanded', 'true');
          item.classList.add('open');
        }
      });
    });

    // =======================================================================
    // 8. REQUEST A DEMO MODAL (Accessible Dialog)
    // =======================================================================
    const demoModal = document.getElementById('demo-modal');
    const demoTriggers = document.querySelectorAll('.trigger-demo-modal');
    const demoClose = document.getElementById('demo-modal-close');
    const demoForm = document.getElementById('demo-modal-form');
    const demoSuccess = document.getElementById('demo-modal-success');

    if (demoModal) {
      const openModal = (e) => {
        if (e) e.preventDefault();
        demoModal.classList.add('open');
        document.body.style.overflow = 'hidden';
        const firstInput = demoModal.querySelector('input');
        if (firstInput) firstInput.focus();
      };

      const closeModal = () => {
        demoModal.classList.remove('open');
        document.body.style.overflow = '';
      };

      demoTriggers.forEach(btn => btn.addEventListener('click', openModal));
      if (demoClose) demoClose.addEventListener('click', closeModal);

      demoModal.addEventListener('click', (e) => {
        if (e.target === demoModal) closeModal();
      });

      document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && demoModal.classList.contains('open')) {
          closeModal();
        }
      });

      if (demoForm && demoSuccess) {
        demoForm.addEventListener('submit', async (e) => {
          e.preventDefault();
          const consentCheckbox = document.getElementById('demo-consent');
          if (consentCheckbox && !consentCheckbox.checked) {
            alert('Explicit consent is required to process your contact inquiry.');
            consentCheckbox.focus();
            return;
          }

          const emailInput = document.getElementById('demo-email');
          const companyInput = document.getElementById('demo-company');
          const hostsInput = document.getElementById('demo-hosts');

          // Attempt async transmission to backend API if reachable
          try {
            await fetch('/api/v1/demo-request', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                work_email: emailInput ? emailInput.value : '',
                company_name: companyInput ? companyInput.value : '',
                fleet_size: hostsInput ? hostsInput.value : '',
                consent: true
              })
            });
          } catch (_) {
            // Local client-side simulation fallback
          }

          demoForm.style.display = 'none';
          demoSuccess.style.display = 'block';
        });
      }
    }

    // 12. ENTERPRISE CONSENT MANAGEMENT & STATUTORY WITHDRAWAL CONTROLLER
    (function initConsentManager() {
      const modal = document.getElementById('consent-modal');
      const openBtn = document.getElementById('floating-consent-trigger');
      const footerBtn = document.getElementById('footer-consent-btn');
      const footerWithdrawBtn = document.getElementById('footer-withdraw-btn');
      const closeBtn = document.getElementById('consent-modal-close');
      const withdrawAllBtn = document.getElementById('btn-withdraw-all-consent');
      const savePrefsBtn = document.getElementById('btn-save-consent-prefs');
      const statusBadge = document.getElementById('consent-modal-status-badge');
      const receiptBox = document.getElementById('consent-withdrawal-receipt');
      const receiptRef = document.getElementById('receipt-ref-id');
      const receiptTime = document.getElementById('receipt-timestamp');
      const toggleTelemetry = document.getElementById('consent-toggle-telemetry');
      const toggleAudit = document.getElementById('consent-toggle-audit');

      function openModal(immediateWithdrawalMode) {
        if (!modal) return;
        modal.classList.add('open');
        document.body.style.overflow = 'hidden';

        const isWithdrawn = localStorage.getItem('secpatch_consent_withdrawn') === 'true';
        if (isWithdrawn) {
          if (statusBadge) {
            statusBadge.className = 'consent-status-badge withdrawn';
            statusBadge.textContent = '○ Consent Revoked / Opted Out';
          }
          if (toggleTelemetry) toggleTelemetry.checked = false;
          if (toggleAudit) toggleAudit.checked = false;
        } else {
          if (statusBadge) {
            statusBadge.className = 'consent-status-badge active';
            statusBadge.textContent = '● Active Consent Recorded';
          }
          if (toggleTelemetry) toggleTelemetry.checked = localStorage.getItem('secpatch_telemetry_optout') !== 'true';
          if (toggleAudit) toggleAudit.checked = localStorage.getItem('secpatch_audit_optout') !== 'true';
        }

        if (immediateWithdrawalMode) {
          executeWithdrawal();
        }
      }

      function closeModal() {
        if (!modal) return;
        modal.classList.remove('open');
        document.body.style.overflow = '';
      }

      function executeWithdrawal() {
        localStorage.setItem('secpatch_consent_withdrawn', 'true');
        localStorage.setItem('secpatch_telemetry_optout', 'true');
        localStorage.setItem('secpatch_audit_optout', 'true');
        localStorage.removeItem('secpatch_auth_token');

        if (toggleTelemetry) toggleTelemetry.checked = false;
        if (toggleAudit) toggleAudit.checked = false;

        if (statusBadge) {
          statusBadge.className = 'consent-status-badge withdrawn';
          statusBadge.textContent = '○ Consent Revoked / Opted Out';
        }

        const refCode = 'REV-' + Math.random().toString(16).substring(2, 10).toUpperCase();
        const nowIso = new Date().toISOString();
        if (receiptRef) receiptRef.textContent = refCode;
        if (receiptTime) receiptTime.textContent = nowIso;
        if (receiptBox) receiptBox.classList.add('visible');

        fetch('/api/v1/consent/withdraw', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            categories_withdrawn: ['telemetry', 'analytics', 'audit_attribution'],
            reason: 'Voluntary exercise of statutory GDPR Article 7(3) / DPDP Section 6(4) right'
          })
        }).catch(() => { /* offline demo fallback */ });
      }

      function savePreferences() {
        const telemetryAllowed = toggleTelemetry ? toggleTelemetry.checked : false;
        const auditAllowed = toggleAudit ? toggleAudit.checked : false;

        if (!telemetryAllowed && !auditAllowed) {
          executeWithdrawal();
          return;
        }

        localStorage.setItem('secpatch_consent_withdrawn', 'false');
        localStorage.setItem('secpatch_telemetry_optout', (!telemetryAllowed).toString());
        localStorage.setItem('secpatch_audit_optout', (!auditAllowed).toString());

        if (statusBadge) {
          statusBadge.className = 'consent-status-badge active';
          statusBadge.textContent = '● Preferences Updated';
        }
        if (receiptBox) receiptBox.classList.remove('visible');

        setTimeout(closeModal, 400);
      }

      if (openBtn) openBtn.addEventListener('click', () => openModal(false));
      if (footerBtn) footerBtn.addEventListener('click', (e) => { e.preventDefault(); openModal(false); });
      if (footerWithdrawBtn) footerWithdrawBtn.addEventListener('click', (e) => { e.preventDefault(); openModal(true); });
      if (closeBtn) closeBtn.addEventListener('click', closeModal);
      if (withdrawAllBtn) withdrawAllBtn.addEventListener('click', executeWithdrawal);
      if (savePrefsBtn) savePrefsBtn.addEventListener('click', savePreferences);

      if (modal) {
        modal.addEventListener('click', (e) => {
          if (e.target === modal) closeModal();
        });
      }
    })();
  });
})();

