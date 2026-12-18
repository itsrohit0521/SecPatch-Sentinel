/**
 * SecPatch Sentinel : Presentation Controller (ui-v2)
 * Vanilla JavaScript (Zero Build Step, Air-Gapped, Strict CSP Compliant)
 * Engineering Standard: Google / Meta / Apple Scale
 */

(function () {
  'use strict';

  // ─── 1. BASELINE DATA & STATE INITIALIZATION ───
  const rawData = window.SECPATCH_INITIAL_DATA || {
    assets: [],
    patches: [],
    regions: [],
    audits: [],
    metrics: {}
  };

  function getDefaultCampaigns() {
    return [
      {
        id: 'JOB-2026-004',
        name: 'Emergency Kernel Hotfix (KB5039821)',
        cve_id: 'CVE-2026-21345',
        target_group: 'Windows Core Domain Controllers',
        wave_description: 'Wave 1 of 2 · Windows Server 2025 / 2022',
        total_hosts: 8,
        completed_hosts: 6,
        progress_pct: 75,
        status: 'IN_PROGRESS',
        started_at: '2026-09-19T06:15:00Z',
        targets: [
          { asset_id: 'AST-1001', hostname: 'dc-srv-01.corp', os: 'Windows Server 2025', group: 'Production Core', stage: 'STAGE_2_RUNNING', progress: 85, diag: 'Applying staged hotfix binary (SHA-256 verified)' },
          { asset_id: 'AST-1015', hostname: 'jumpbox-admin.corp', os: 'Windows Server 2025', group: 'Production Core', stage: 'STAGE_2_RUNNING', progress: 70, diag: 'Pre-flight kernel memory inspection passed' },
          { asset_id: 'AST-1002', hostname: 'sql-prod-db.corp', os: 'Windows Server 2022', group: 'Production Core', stage: 'COMPLETED', progress: 100, diag: 'Package verified & applied' },
          { asset_id: 'AST-1010', hostname: 'fin-exec-pc01', os: 'Windows 11', group: 'Executive Desktops', stage: 'COMPLETED', progress: 100, diag: 'Package verified & applied' },
          { asset_id: 'AST-1020', hostname: 'qa-test-bench', os: 'Windows Server 2019', group: 'Development', stage: 'COMPLETED', progress: 100, diag: 'Package verified & applied' },
          { asset_id: 'AST-1009', hostname: 'dev-build-agent', os: 'Windows Server 2022', group: 'Development', stage: 'COMPLETED', progress: 100, diag: 'Package verified & applied' },
          { asset_id: 'AST-1013', hostname: 'hr-workstation-02', os: 'Windows 11', group: 'Workstations', stage: 'COMPLETED', progress: 100, diag: 'Package verified & applied' },
          { asset_id: 'AST-1019', hostname: 'eng-laptop-beta', os: 'Windows 11', group: 'R&D Labs', stage: 'COMPLETED', progress: 100, diag: 'Package verified & applied' }
        ]
      },
      {
        id: 'JOB-2026-003',
        name: 'Linux OpenSSH RegreSSHion Mitigation',
        cve_id: 'CVE-2026-15430',
        target_group: 'Production DMZ Web Gateways',
        wave_description: 'Broad Deployment · Ubuntu 22.04 / 24.04 & RHEL 9.4',
        total_hosts: 6,
        completed_hosts: 6,
        progress_pct: 100,
        status: 'COMPLETED',
        started_at: '2026-09-18T14:20:00Z',
        targets: [
          { asset_id: 'AST-1005', hostname: 'k8s-master-01', os: 'RHEL 9.4', group: 'Kubernetes Cluster', stage: 'COMPLETED', progress: 100, diag: 'Package verified & OpenSSH restarted' },
          { asset_id: 'AST-1017', hostname: 'mail-gateway-01', os: 'Ubuntu 22.04', group: 'Production DMZ', stage: 'COMPLETED', progress: 100, diag: 'Package verified & OpenSSH restarted' },
          { asset_id: 'AST-1003', hostname: 'web-app-node1', os: 'Ubuntu 24.04', group: 'Production DMZ', stage: 'COMPLETED', progress: 100, diag: 'Package verified & OpenSSH restarted' },
          { asset_id: 'AST-1004', hostname: 'web-app-node2', os: 'Ubuntu 24.04', group: 'Production DMZ', stage: 'COMPLETED', progress: 100, diag: 'Package verified & OpenSSH restarted' },
          { asset_id: 'AST-1007', hostname: 'k8s-worker-02', os: 'RHEL 9.4', group: 'Kubernetes Cluster', stage: 'COMPLETED', progress: 100, diag: 'Package verified & OpenSSH restarted' },
          { asset_id: 'AST-1006', hostname: 'k8s-worker-01', os: 'RHEL 9.4', group: 'Kubernetes Cluster', stage: 'COMPLETED', progress: 100, diag: 'Package verified & OpenSSH restarted' }
        ]
      }
    ];
  }

  function createCampaignForPatch(patch, isCompleted = false) {
    if (!patch) return null;
    const jobIndex = (state.patchesList || []).findIndex(p => p.cve_id === patch.cve_id);
    const jobId = `JOB-2026-${String(jobIndex >= 0 ? jobIndex + 1 : 99).padStart(3, '0')}`;

    // Find all assets with this CVE in findings
    const targetFindings = (state.findings || []).filter(f => f.cve_id === patch.cve_id);
    let targetAssetIds = targetFindings.map(f => f.asset_id);

    // If no explicit findings in default table, match OS
    if (targetAssetIds.length === 0) {
      targetAssetIds = (state.assetsList || []).filter(a => {
        if (patch.affected_os && patch.affected_os.includes('Windows') && a.os_type.includes('Windows')) return true;
        if (patch.affected_os && patch.affected_os.includes('Ubuntu') && a.os_type.includes('Ubuntu')) return true;
        if (patch.affected_os && patch.affected_os.includes('RHEL') && a.os_type.includes('RHEL')) return true;
        if (patch.affected_os && patch.affected_os.includes('All OS')) return true;
        return false;
      }).slice(0, 4).map(a => a.id);
    }

    const targets = targetAssetIds.map(assetId => {
      const asset = (state.assetsList || []).find(a => a.id === assetId) || {
        id: assetId,
        hostname: `${assetId.toLowerCase()}.corp`,
        os_type: 'Linux',
        os_version: 'Server',
        group_name: 'Production Core'
      };
      const f = targetFindings.find(finding => finding.asset_id === assetId);
      const isInstalled = isCompleted || (f && f.status === 'INSTALLED');

      return {
        asset_id: asset.id,
        hostname: asset.hostname,
        os: `${asset.os_type} ${asset.os_version}`,
        group: asset.group_name,
        stage: isInstalled ? 'COMPLETED' : 'STAGE_2_RUNNING',
        progress: isInstalled ? 100 : 75,
        diag: isInstalled
          ? `Package verified & ${patch.reboot_required ? 'kernel reboot verified' : 'service reloaded'}`
          : 'Staging binary & verifying cryptographic hash'
      };
    });

    const completedHosts = targets.filter(t => t.stage === 'COMPLETED').length;
    const totalHosts = targets.length > 0 ? targets.length : 1;
    const progressPct = Math.round((completedHosts / totalHosts) * 100);
    const status = completedHosts >= totalHosts ? 'COMPLETED' : 'IN_PROGRESS';

    return {
      id: jobId,
      name: `${patch.title} (${patch.kb_id})`,
      cve_id: patch.cve_id,
      target_group: targets[0]?.group ? `${targets[0].group} (+${targets.length} Nodes)` : 'Targeted Fleet Nodes',
      wave_description: `Staged Ring Rollout · ${patch.affected_os || 'Fleet'} · CVSS ${patch.cvss_score || '9.0'}`,
      total_hosts: totalHosts,
      completed_hosts: completedHosts,
      progress_pct: progressPct,
      status: status,
      started_at: new Date().toISOString(),
      targets: targets
    };
  }

  const CRITICALITY_MULTIPLIERS = {
    'TIER_1_MISSION_CRITICAL': 1.0,
    'TIER_2_BUSINESS_OPS': 0.8,
    'TIER_3_SUPPORT': 0.6
  };

  const DEFAULT_FINDINGS = [
    { asset_id: 'AST-1001', cve_id: 'CVE-2026-21345', status: 'MISSING', offset_h: 72, sla_h: 48, is_overdue: true, is_exempt: false },
    { asset_id: 'AST-1002', cve_id: 'CVE-2026-21345', status: 'MISSING', offset_h: 36, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1015', cve_id: 'CVE-2026-21345', status: 'MISSING', offset_h: 24, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1001', cve_id: 'CVE-2026-27711', status: 'MISSING', offset_h: 12, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1015', cve_id: 'CVE-2026-27711', status: 'MISSING', offset_h: 18, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1002', cve_id: 'CVE-2026-22441', status: 'MISSING', offset_h: 48, sla_h: 120, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1009', cve_id: 'CVE-2026-29004', status: 'MISSING', offset_h: 60, sla_h: 120, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1003', cve_id: 'CVE-2026-18902', status: 'MISSING', offset_h: 20, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1004', cve_id: 'CVE-2026-18902', status: 'MISSING', offset_h: 20, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1005', cve_id: 'CVE-2026-18902', status: 'INSTALLED', offset_h: 96, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1007', cve_id: 'CVE-2026-18902', status: 'MISSING', offset_h: 80, sla_h: 48, is_overdue: true, is_exempt: false },
    { asset_id: 'AST-1003', cve_id: 'CVE-2026-15430', status: 'MISSING', offset_h: 10, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1005', cve_id: 'CVE-2026-15430', status: 'MISSING', offset_h: 15, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1008', cve_id: 'CVE-2026-15430', status: 'INSTALLED', offset_h: 100, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1017', cve_id: 'CVE-2026-15430', status: 'MISSING', offset_h: 25, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1006', cve_id: 'CVE-2026-33901', status: 'MISSING', offset_h: 50, sla_h: 120, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1016', cve_id: 'CVE-2026-33901', status: 'MISSING', offset_h: 40, sla_h: 120, is_overdue: false, is_exempt: true },
    { asset_id: 'AST-1003', cve_id: 'CVE-2026-30114', status: 'MISSING', offset_h: 60, sla_h: 120, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1011', cve_id: 'CVE-2026-30114', status: 'MISSING', offset_h: 80, sla_h: 120, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1018', cve_id: 'CVE-2026-30114', status: 'MISSING', offset_h: 90, sla_h: 120, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1010', cve_id: 'CVE-2026-19222', status: 'MISSING', offset_h: 40, sla_h: 360, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1012', cve_id: 'CVE-2026-19222', status: 'INSTALLED', offset_h: 120, sla_h: 360, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1013', cve_id: 'CVE-2026-11200', status: 'MISSING', offset_h: 30, sla_h: 360, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1019', cve_id: 'CVE-2026-21345', status: 'MISSING', offset_h: 24, sla_h: 48, is_overdue: false, is_exempt: false },
    { asset_id: 'AST-1020', cve_id: 'CVE-2026-22441', status: 'MISSING', offset_h: 90, sla_h: 120, is_overdue: false, is_exempt: false }
  ];

  const state = {
    data: JSON.parse(JSON.stringify(rawData)),
    assetsList: JSON.parse(JSON.stringify(rawData.assets || [])),
    patchesList: JSON.parse(JSON.stringify(rawData.patches || [])),
    regionsList: JSON.parse(JSON.stringify(rawData.regions || [])),
    auditsList: JSON.parse(JSON.stringify(rawData.audits || [])),
    metrics: JSON.parse(JSON.stringify(rawData.metrics || {})),
    findings: JSON.parse(JSON.stringify(DEFAULT_FINDINGS)),
    campaigns: getDefaultCampaigns(),
    selectedCampaignId: 'JOB-2026-004',

    // Navigation & View
    activeTab: 'overview',
    endpointViewMode: 'globe', // 'list' | 'globe'
    tableDensity: 'comfortable', // 'compact' | 'comfortable'

    // Filters
    searchQuery: '',
    groupFilter: 'All',
    regionFilter: null,

    // Selection & Drawer
    selectedAssetIds: new Set(),
    activeDrawer: null, // { type: 'asset' | 'cve', item: Object, activeTab: 'overview' }

    // Command Palette
    commandPaletteOpen: false,
    commandQuery: '',

    // Theme State
    theme: document.body.classList.contains('theme-light') ? 'light' : 'dark',

    // Simulation Logs
    simLogs: [
      '[07:38:00] Kernel initialized: Local security sandbox active.',
      '[07:38:02] Ingested 20 endpoints across 6 distributed geographical regions.',
      '[07:38:04] Found 12 critical unmitigated vulnerabilities (CVSS 9.8+).'
    ]
  };

  function addSimLog(msg) {
    const timestamp = new Date().toLocaleTimeString();
    state.simLogs.unshift(`[${timestamp}] ${msg}`);
    if (state.simLogs.length > 20) state.simLogs.pop();
    renderTerminalLogs();
  }

  // ─── 2. DOM CONTRACT SELECTOR HOOKS ───
  const DOM = {
    root: document.getElementById('app-root') || document.body,
    themeToggle: document.getElementById('theme-toggle'),
    btnReset: document.getElementById('btn-reset-data'),
    navOverview: document.getElementById('nav-overview'),
    navEndpoints: document.getElementById('nav-endpoints'),
    navAdvisories: document.getElementById('nav-advisories'),
    navDeployments: document.getElementById('nav-deployments'),
    navSimulator: document.getElementById('nav-simulator'),
    navAudit: document.getElementById('nav-audit'),
    mainView: document.getElementById('main-view-container'),
    bulkBar: document.getElementById('floating-bulk-bar'),
    selectedCountText: document.getElementById('selected-count-text'),
    drawerBackdrop: document.getElementById('drawer-backdrop'),
    drawer: document.getElementById('detail-drawer'),
    paletteBackdrop: document.getElementById('palette-backdrop'),
    paletteInput: document.getElementById('palette-input'),
    paletteResults: document.getElementById('palette-results')
  };

  // ─── 3. CORE RENDERING ROUTER ───
  function renderApp() {
    // Update breadcrumbs
    const currentTabEl = document.getElementById('breadcrumbs-current-tab');
    if (currentTabEl) currentTabEl.textContent = state.activeTab;

    // Update active nav button
    document.querySelectorAll('.v2-nav-item').forEach(btn => {
      const tab = btn.getAttribute('data-tab');
      if (tab === state.activeTab) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });

    // Render active tab view
    if (state.activeTab === 'overview') {
      renderOverviewTab();
    } else if (state.activeTab === 'endpoints') {
      renderEndpointsTab();
    } else if (state.activeTab === 'advisories') {
      renderAdvisoriesTab();
    } else if (state.activeTab === 'deployments') {
      renderDeploymentsTab();
    } else if (state.activeTab === 'simulator') {
      renderSimulatorTab();
    } else if (state.activeTab === 'audit') {
      renderAuditTab();
    }

    updateBulkActionBar();
  }

  // ─── 4. SCREEN 1: OVERVIEW TAB ───
  function renderOverviewTab() {
    const metrics = state.metrics;
    const clampedPct = Math.max(0, Math.min(100, metrics.compliance_percentage ?? 20));
    const grade = clampedPct >= 100 ? 'A+' : clampedPct >= 85 ? 'A' : clampedPct >= 65 ? 'C' : 'F';
    const gradeClass = clampedPct >= 85 ? 'v2-hero-grade-a' : clampedPct >= 65 ? 'v2-hero-grade-c' : 'v2-hero-grade-f';

    const radius = 48;
    const circumference = 2 * Math.PI * radius; // ~301.59
    const strokeOffset = circumference - (clampedPct / 100) * circumference;

    const criticalUnpatched = metrics.critical_unpatched ?? 0;
    const highUnpatched = metrics.high_unpatched ?? 0;
    const overdueCount = metrics.overdue_critical_count ?? 0;
    const compliantCount = metrics.compliant_assets ?? 4;
    const nonCompliantCount = metrics.non_compliant_assets ?? (20 - compliantCount);

    const html = `
      <!-- Security Posture Hero Card (Focused visual boldness in ONE place) -->
      <section class="v2-hero-card" id="security-posture-hero">
        <div class="v2-hero-content">
          <div class="v2-hero-eyebrow">
            <span>Derived fleet compliance SLA</span>
            <span class="v2-status-pill">
              <span class="v2-pulse-dot"></span> Real-time telemetry
            </span>
          </div>
          <div class="v2-hero-score-row">
            <span class="v2-hero-score" id="compliance-score">${clampedPct.toFixed(1)}%</span>
            <span class="v2-hero-grade-badge ${gradeClass}">${grade}</span>
            <div class="v2-hero-summary">
              <strong>${compliantCount}</strong> compliant · <strong>${nonCompliantCount}</strong> non-compliant out of 20 hosts
            </div>
          </div>
          <div class="v2-hero-chips">
            <span class="v2-sev-chip ${criticalUnpatched === 0 ? 'compliant' : 'critical'}">
              <span class="v2-status-dot ${criticalUnpatched === 0 ? 'compliant' : 'critical'}"></span> ${criticalUnpatched} Critical Findings ${criticalUnpatched === 0 ? '(All Patched)' : '(CVSS 9.8+)'}
            </span>
            <span class="v2-sev-chip ${highUnpatched === 0 ? 'compliant' : 'high'}">
              <span class="v2-status-dot ${highUnpatched === 0 ? 'compliant' : 'high'}"></span> ${highUnpatched} High Severity Attack Paths
            </span>
            <span class="v2-sev-chip ${overdueCount === 0 ? 'compliant' : 'high'}" id="kpi-overdue-sla">
              <span class="v2-status-dot ${overdueCount === 0 ? 'compliant' : 'high'}"></span> ${overdueCount} Overdue SLAs ${overdueCount === 0 ? '(Zero Breaches)' : '(> 14 Days)'}
            </span>
          </div>
        </div>

        <div class="v2-donut-wrapper" id="overview-compliance-gauge">
          <svg width="140" height="140" viewBox="0 0 140 140" class="v2-donut-svg" style="overflow: visible; display: block;">
            <g transform="rotate(-90 70 70)">
              <!-- Background Track -->
              <circle cx="70" cy="70" r="${radius}" stroke="var(--border-subtle)" stroke-width="9" fill="none" />
              <!-- Semantic Progress Arc -->
              <circle cx="70" cy="70" r="${radius}"
                stroke="${clampedPct >= 85 ? 'var(--sev-compliant)' : clampedPct >= 65 ? 'var(--sev-medium)' : 'var(--sev-critical)'}"
                stroke-width="9"
                stroke-linecap="round"
                fill="none"
                stroke-dasharray="${circumference.toFixed(2)}"
                stroke-dashoffset="${strokeOffset.toFixed(2)}"
                style="transition: stroke-dashoffset 0.8s cubic-bezier(0.16, 1, 0.3, 1);"
              />
            </g>
          </svg>
          <div class="v2-donut-center">
            <span class="v2-donut-pct">${Math.round(clampedPct)}%</span>
            <span class="v2-donut-label">${clampedPct >= 85 ? 'Compliant' : 'Breach'}</span>
          </div>
        </div>
      </section>

      <!-- KPI Metrics Strip -->
      <section class="v2-kpi-grid">
        <div class="v2-kpi-card" id="kpi-critical-findings">
          <div class="v2-kpi-header">
            <span class="v2-kpi-title">Critical Findings</span>
            <span class="v2-sev-chip ${criticalUnpatched === 0 ? 'compliant' : 'critical'}">
              ${criticalUnpatched === 0 ? 'Remediated' : 'CVSS 9.8+'}
            </span>
          </div>
          <div class="v2-kpi-value-row">
            <span class="v2-kpi-value" style="color: ${criticalUnpatched === 0 ? 'var(--sev-compliant)' : 'var(--sev-critical)'};">
              ${criticalUnpatched}
            </span>
            <span class="v2-kpi-sub">${criticalUnpatched === 0 ? 'Zero exposure' : 'Immediate triage'}</span>
          </div>
        </div>

        <div class="v2-kpi-card" id="kpi-high-findings">
          <div class="v2-kpi-header">
            <span class="v2-kpi-title">High Severity</span>
            <span class="v2-sev-chip ${highUnpatched === 0 ? 'compliant' : 'high'}">
              ${highUnpatched === 0 ? 'Remediated' : 'CVSS 7.0+'}
            </span>
          </div>
          <div class="v2-kpi-value-row">
            <span class="v2-kpi-value" style="color: ${highUnpatched === 0 ? 'var(--sev-compliant)' : 'var(--sev-high)'};">
              ${highUnpatched}
            </span>
            <span class="v2-kpi-sub">${highUnpatched === 0 ? 'All vectors patched' : 'Exploit available'}</span>
          </div>
        </div>

        <div class="v2-kpi-card">
          <div class="v2-kpi-header">
            <span class="v2-kpi-title">Active Exceptions</span>
            <span class="v2-sev-chip medium">Compensating</span>
          </div>
          <div class="v2-kpi-value-row">
            <span class="v2-kpi-value" style="color: var(--sev-medium);">${metrics.active_exceptions_count ?? 1}</span>
            <span class="v2-kpi-sub">Authorized waivers</span>
          </div>
        </div>

        <div class="v2-kpi-card">
          <div class="v2-kpi-header">
            <span class="v2-kpi-title">Deployments (24h)</span>
            <span class="v2-sev-chip compliant">Verified</span>
          </div>
          <div class="v2-kpi-value-row">
            <span class="v2-kpi-value" style="color: var(--sev-compliant);">${(state.campaigns || []).length}</span>
            <span class="v2-kpi-sub">Pipeline healthy</span>
          </div>
        </div>
      </section>

      <!-- Telemetry Visualizations Row: Breakdown, Oscilloscope & Pipeline Flow -->
      <section class="v2-telemetry-grid">
        <!-- Severity Breakdown -->
        <div class="v2-col-4 v2-panel" id="vulnerability-severity-chart">
          <div class="v2-panel-header">
            <span class="v2-panel-title">Vulnerability breakdown</span>
            <span class="v2-panel-meta">${criticalUnpatched + highUnpatched} Active</span>
          </div>
          <div>
            <div class="v2-sev-bar-item">
              <div class="v2-sev-bar-label">
                <span style="color: ${criticalUnpatched === 0 ? 'var(--sev-compliant)' : 'var(--sev-critical)'}; font-weight: 600;">
                  ${criticalUnpatched === 0 ? 'Critical (resolved)' : 'Critical'}
                </span>
                <span>${criticalUnpatched}</span>
              </div>
              <div class="v2-progress-track">
                <div class="v2-progress-fill" style="width: ${criticalUnpatched === 0 ? '0%' : `${Math.min(100, (criticalUnpatched / 12) * 100)}%`}; background-color: var(--sev-critical);"></div>
              </div>
            </div>

            <div class="v2-sev-bar-item">
              <div class="v2-sev-bar-label">
                <span style="color: ${highUnpatched === 0 ? 'var(--sev-compliant)' : 'var(--sev-high)'}; font-weight: 600;">
                  ${highUnpatched === 0 ? 'High (resolved)' : 'High'}
                </span>
                <span>${highUnpatched}</span>
              </div>
              <div class="v2-progress-track">
                <div class="v2-progress-fill" style="width: ${highUnpatched === 0 ? '0%' : `${Math.min(100, (highUnpatched / 8) * 100)}%`}; background-color: var(--sev-high);"></div>
              </div>
            </div>

            <div class="v2-sev-bar-item">
              <div class="v2-sev-bar-label">
                <span style="color: ${(metrics.medium_unpatched ?? 0) === 0 ? 'var(--sev-compliant)' : 'var(--sev-medium)'}; font-weight: 600;">
                  ${(metrics.medium_unpatched ?? 0) === 0 ? 'Medium (resolved)' : 'Medium'}
                </span>
                <span>${metrics.medium_unpatched ?? 0}</span>
              </div>
              <div class="v2-progress-track">
                <div class="v2-progress-fill" style="width: ${(metrics.medium_unpatched ?? 0) === 0 ? '0%' : '15%'}; background-color: var(--sev-medium);"></div>
              </div>
            </div>

            <div class="v2-sev-bar-item">
              <div class="v2-sev-bar-label">
                <span style="color: var(--text-muted); font-weight: 600;">Low</span>
                <span>0</span>
              </div>
              <div class="v2-progress-track">
                <div class="v2-progress-fill" style="width: 0%; background-color: var(--text-muted);"></div>
              </div>
            </div>
          </div>
          <div style="margin-top: var(--space-3); font-size: var(--text-2xs); color: var(--text-muted); border-top: 1px solid var(--border-subtle); padding-top: var(--space-2);">
            ${clampedPct >= 100 ? 'All vulnerabilities prioritized for mitigation are 100% verified.' : 'CVSS 9.8+ vulnerabilities prioritized for immediate patch deployment.'}
          </div>
        </div>

        <!-- Oscilloscope Waveform -->
        <div class="v2-col-4 v2-panel">
          <div class="v2-panel-header">
            <span class="v2-panel-title">Telemetry burst oscilloscope</span>
            <span class="v2-panel-meta" style="color: var(--brand-accent);">[ 0.0 MB/s ]</span>
          </div>
          <div style="flex: 1; display: flex; align-items: center; justify-content: center; min-height: 120px;">
            <canvas id="telemetry-stream-canvas" width="340" height="110" style="width: 100%; height: 110px; display: block;"></canvas>
          </div>
          <div style="display: flex; justify-content: space-between; font-size: var(--text-2xs); color: var(--text-muted); font-family: var(--font-mono); border-top: 1px solid var(--border-subtle); padding-top: var(--space-2);">
            <span>Telemetry stream (1.5s burst)</span>
            <span style="color: var(--sev-compliant);">Synced</span>
          </div>
        </div>

        <!-- Patch Pipeline Stage-Flow -->
        <div class="v2-col-4 v2-panel">
          <div class="v2-panel-header">
            <span class="v2-panel-title">Patch rollout pipeline</span>
            <span class="v2-panel-meta">Stage flow</span>
          </div>
          <div class="v2-pipeline-flow">
            <div class="v2-pipeline-stage">
              <span class="v2-pipeline-stage-name">Planned</span>
              <span class="v2-pipeline-stage-count">${state.patchesList.filter(p => p.status === 'PENDING_APPROVAL').length}</span>
            </div>
            <div class="v2-pipeline-stage">
              <span class="v2-pipeline-stage-name">Scheduled</span>
              <span class="v2-pipeline-stage-count">${state.patchesList.filter(p => p.status === 'APPROVED').length}</span>
            </div>
            <div class="v2-pipeline-stage active">
              <span class="v2-pipeline-stage-name">Running</span>
              <span class="v2-pipeline-stage-count" style="color: var(--brand-accent);">${(state.campaigns || []).filter(c => c.status === 'IN_PROGRESS').length}</span>
            </div>
            <div class="v2-pipeline-stage">
              <span class="v2-pipeline-stage-name">Verified</span>
              <span class="v2-pipeline-stage-count" style="color: var(--sev-compliant);">${(state.campaigns || []).filter(c => c.status === 'COMPLETED').length}</span>
            </div>
          </div>
          <div style="font-size: var(--text-2xs); color: var(--text-muted); border-top: 1px solid var(--border-subtle); padding-top: var(--space-2);">
            ${(state.campaigns || []).filter(c => c.status === 'IN_PROGRESS').length > 0
              ? `${(state.campaigns || []).filter(c => c.status === 'IN_PROGRESS').length} active endpoint packages currently executing live staged verification.`
              : 'All active deployment waves verified & compliant.'}
          </div>
        </div>
      </section>

      <!-- Priority Action Queue -->
      <section class="v2-panel" id="priority-action-queue">
        <div class="v2-panel-header">
          <span class="v2-panel-title">Top Attack Surface Exploits Requiring Immediate Patching</span>
          <span class="v2-panel-meta">${clampedPct >= 100 ? 'All 10 Mitigated' : `${state.patchesList.filter(p => state.findings.some(f => f.cve_id === p.cve_id && f.status !== 'INSTALLED' && !f.is_exempt)).length} Active Exploits`}</span>
        </div>
        <div style="display: flex; flex-direction: column; gap: var(--space-2); max-height: 460px; overflow-y: auto; padding-right: 4px;">
          ${clampedPct >= 100 ? `
            <div style="padding: var(--space-4); background-color: var(--brand-accent-subtle); border: 1px solid var(--brand-accent); border-radius: var(--radius-sm); display: flex; align-items: center; gap: var(--space-3);">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--brand-accent)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
              <div>
                <div style="font-weight: 600; color: var(--brand-accent);">All Critical Threat Vectors Fully Remediated</div>
                <div style="font-size: var(--text-xs); color: var(--text-muted);">Zero active exploits across all 20 fleet endpoints. Fleet compliance at 100.0% Grade A+.</div>
              </div>
            </div>
          ` : (() => {
            const sortedPatches = [...state.patchesList].sort((a, b) => {
              const aPending = state.findings.some(f => f.cve_id === a.cve_id && f.status !== 'INSTALLED' && !f.is_exempt);
              const bPending = state.findings.some(f => f.cve_id === b.cve_id && f.status !== 'INSTALLED' && !f.is_exempt);
              if (aPending !== bPending) return aPending ? -1 : 1;
              return b.cvss_score - a.cvss_score;
            });

            return sortedPatches.map(p => {
              const targetFindings = state.findings.filter(f => f.cve_id === p.cve_id && f.status !== 'INSTALLED' && !f.is_exempt);
              const isDeployed = targetFindings.length === 0;
              const targetHostnames = targetFindings.map(f => {
                const a = state.assetsList.find(x => x.id === f.asset_id);
                return a ? a.hostname : f.asset_id;
              });

              return `
                <div style="display: flex; align-items: center; justify-content: space-between; padding: var(--space-3); background-color: var(--bg-sunken); border-radius: var(--radius-sm); border: 1px solid var(--border-subtle); gap: var(--space-3);">
                  <div style="display: flex; flex-direction: column; gap: 3px; flex: 1; min-width: 0;">
                    <div style="display: flex; align-items: center; gap: var(--space-2); flex-wrap: wrap;">
                      <span style="font-family: var(--font-mono); font-weight: 600; color: var(--text-primary);">${p.cve_id}</span>
                      <span style="font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-muted);">(${p.kb_id})</span>
                      <span class="v2-sev-chip ${isDeployed ? 'compliant' : p.severity.toLowerCase()}">
                        ${isDeployed ? 'MITIGATED' : p.severity}
                      </span>
                      <span style="font-size: var(--text-xs); color: ${isDeployed ? 'var(--sev-compliant)' : 'var(--text-muted)'}; font-family: var(--font-mono);">
                        ${isDeployed ? 'CVSS 0.0 (Patched)' : `CVSS ${p.cvss_score}`}
                      </span>
                    </div>
                    <div style="font-size: var(--text-xs); color: var(--text-secondary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">${p.title}</div>
                    <div style="font-size: 11px; font-family: var(--font-mono); color: ${isDeployed ? 'var(--sev-compliant)' : 'var(--text-muted)'};">
                      ${isDeployed ? 'Verified on all target nodes' : `Targets (${targetHostnames.length}): ${targetHostnames.slice(0, 3).join(', ')}${targetHostnames.length > 3 ? ` +${targetHostnames.length - 3} more` : ''}`}
                    </div>
                  </div>
                  <button class="v2-btn ${isDeployed ? 'v2-btn' : 'v2-btn-primary'} btn-deploy-action" data-cve="${p.cve_id}" ${isDeployed ? 'disabled' : ''} style="flex-shrink: 0;">
                    ${isDeployed ? 'Remediated' : 'Deploy Patch'}
                  </button>
                </div>
              `;
            }).join('');
          })()}
        </div>
      </section>
    `;

    DOM.mainView.innerHTML = html;
    initOscilloscope();
    bindOverviewEvents();
  }

  function bindOverviewEvents() {
    DOM.mainView.querySelectorAll('.btn-deploy-action').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const cveId = e.currentTarget.getAttribute('data-cve');
        handleDeployPatch(cveId);
      });
    });
  }

  // ─── 5. SCREEN 2: ENDPOINTS TAB (TABLE + 3D GLOBE + HEATMAP) ───
  function renderEndpointsTab() {
    const filteredAssets = getFilteredAssets();

    const html = `
      <!-- Controls Toolbar -->
      <div class="v2-table-toolbar">
        <div class="v2-toolbar-group">
          <!-- Live Search -->
          <div class="v2-search-box">
            <input type="text" id="endpoint-search-input" class="v2-input" placeholder="Search hostnames, IPs, IDs..." value="${state.searchQuery}">
          </div>

          <!-- Group Filter -->
          <select id="endpoint-group-filter" class="v2-select">
            <option value="All" ${state.groupFilter === 'All' ? 'selected' : ''}>All Asset Groups</option>
            <option value="Production Core" ${state.groupFilter === 'Production Core' ? 'selected' : ''}>Production Core</option>
            <option value="Production DMZ" ${state.groupFilter === 'Production DMZ' ? 'selected' : ''}>Production DMZ</option>
            <option value="Kubernetes Cluster" ${state.groupFilter === 'Kubernetes Cluster' ? 'selected' : ''}>Kubernetes Cluster</option>
            <option value="Executive Desktops" ${state.groupFilter === 'Executive Desktops' ? 'selected' : ''}>Executive Desktops</option>
            <option value="Workstations" ${state.groupFilter === 'Workstations' ? 'selected' : ''}>Workstations</option>
            <option value="Development" ${state.groupFilter === 'Development' ? 'selected' : ''}>Development</option>
            <option value="R&D Labs" ${state.groupFilter === 'R&D Labs' ? 'selected' : ''}>R&D Labs</option>
          </select>

          <!-- Active Region Filter Chip -->
          ${state.regionFilter ? `
            <div class="v2-sev-chip low" style="gap: var(--space-2); padding: var(--space-1) var(--space-2);">
              <span>Region: ${state.regionFilter}</span>
              <button id="btn-clear-region-filter" style="background: none; border: none; cursor: pointer; color: inherit; font-weight: bold;">✕</button>
            </div>
          ` : ''}
        </div>

        <div class="v2-toolbar-group">
          <!-- Density Toggle -->
          <div style="display: flex; border: 1px solid var(--border-hairline); border-radius: var(--radius-sm); overflow: hidden;">
            <button id="btn-density-compact" class="v2-btn" style="border: none; border-radius: 0; padding: var(--space-1) var(--space-2); ${state.tableDensity === 'compact' ? 'background-color: var(--brand-accent-subtle); color: var(--brand-accent);' : ''}">Compact</button>
            <button id="btn-density-comfortable" class="v2-btn" style="border: none; border-radius: 0; padding: var(--space-1) var(--space-2); ${state.tableDensity === 'comfortable' ? 'background-color: var(--brand-accent-subtle); color: var(--brand-accent);' : ''}">Spacious</button>
          </div>

          <!-- View Mode Switcher -->
          <div style="display: flex; border: 1px solid var(--border-hairline); border-radius: var(--radius-sm); overflow: hidden;">
            <button id="btn-view-list" class="v2-btn" style="border: none; border-radius: 0; ${state.endpointViewMode === 'list' ? 'background-color: var(--brand-accent-subtle); color: var(--brand-accent);' : ''}"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="margin-right: 5px;"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>List</button>
            <button id="btn-view-globe" class="v2-btn" style="border: none; border-radius: 0; ${state.endpointViewMode === 'globe' ? 'background-color: var(--brand-accent-subtle); color: var(--brand-accent);' : ''}"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="margin-right: 5px;"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>Globe</button>
          </div>
        </div>
      </div>

      <!-- 3D Globe & Regions View (When view mode is globe) -->
      ${state.endpointViewMode === 'globe' ? `
        <div style="display: grid; grid-template-columns: repeat(12, 1fr); background-color: var(--bg-surface); border: 1px solid var(--border-hairline); border-radius: var(--radius-md);">
          <!-- Globe Canvas (8 cols) -->
          <div style="grid-column: span 8; position: relative; border-right: 1px solid var(--border-hairline); display: flex; flex-direction: column; justify-content: center; min-height: 380px;">
            <canvas id="globe-canvas" style="width: 100%; height: 380px; display: block; cursor: grab;"></canvas>
            <div style="position: absolute; bottom: var(--space-3); left: var(--space-4); font-size: var(--text-2xs); color: var(--text-muted); font-family: var(--font-mono); pointer-events: none;">
              Drag to rotate globe · Click region pin to filter fleet
            </div>
          </div>

          <!-- Regions Breakdown Cards (4 cols) -->
          <div style="grid-column: span 4; padding: var(--space-4); display: flex; flex-direction: column; justify-content: space-between;" id="regions-list-container">
            <div>
              <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: var(--space-2); border-bottom: 1px solid var(--border-subtle); margin-bottom: var(--space-3);">
                <span class="v2-panel-title">Geographic regions</span>
                <span class="v2-panel-meta">${state.regionsList.length} Active</span>
              </div>
              <div style="display: flex; flex-direction: column; gap: var(--space-2);">
                ${state.regionsList.map(r => {
                  const isSelected = state.regionFilter === r.name;
                  return `
                    <div class="region-card-item" data-region="${r.name}" style="padding: var(--space-2) var(--space-3); border-radius: var(--radius-sm); border: 1px solid ${isSelected ? 'var(--brand-accent)' : 'var(--border-subtle)'}; background-color: ${isSelected ? 'var(--brand-accent-subtle)' : 'var(--bg-sunken)'}; display: flex; align-items: center; justify-content: space-between; cursor: pointer;">
                      <div>
                        <div style="font-size: var(--text-xs); font-weight: 600; color: var(--text-primary);">${r.name}</div>
                        <div style="font-size: var(--text-2xs); color: var(--text-muted);">${r.country} · ${r.count} hosts</div>
                      </div>
                      <span class="v2-sev-chip ${r.worst_severity === 'COMPLIANT' ? 'compliant' : r.worst_severity.toLowerCase()}">
                        ${r.worst_severity === 'COMPLIANT' ? 'Secure' : r.worst_severity === 'CRITICAL' ? 'Critical' : 'High'}
                      </span>
                    </div>
                  `;
                }).join('')}
              </div>
            </div>
            <div style="font-size: var(--text-2xs); color: var(--text-muted); border-top: 1px solid var(--border-subtle); padding-top: var(--space-2); margin-top: var(--space-3);">
              Select any region card to focus rotation &amp; filter endpoints.
            </div>
          </div>
        </div>
      ` : ''}

      <!-- Endpoints Data Table -->
      <div class="v2-table-wrapper">
        <table class="v2-table ${state.tableDensity}" id="endpoints-table">
          <thead>
            <tr>
              <th style="width: 32px;">
                <input type="checkbox" id="select-all-endpoints" ${state.selectedAssetIds.size === filteredAssets.length && filteredAssets.length > 0 ? 'checked' : ''}>
              </th>
              <th>Asset ID</th>
              <th>Hostname</th>
              <th>IP Address</th>
              <th>OS Platform</th>
              <th>Region</th>
              <th>Group</th>
              <th>Risk Score</th>
              <th>Compliance</th>
              <th>Status</th>
              <th style="text-align: right;">Action</th>
            </tr>
          </thead>
          <tbody id="endpoints-table-body">
            ${filteredAssets.length === 0 ? `
              <tr>
                <td colspan="11" style="text-align: center; padding: var(--space-8); color: var(--text-muted);">
                  No matching endpoints found for query "${state.searchQuery}".
                </td>
              </tr>
            ` : filteredAssets.map(a => {
              const isChecked = state.selectedAssetIds.has(a.id);
              return `
                <tr class="endpoint-row ${isChecked ? 'selected' : ''}" data-id="${a.id}" style="cursor: pointer;">
                  <td onclick="event.stopPropagation();">
                    <input type="checkbox" class="endpoint-checkbox" data-id="${a.id}" ${isChecked ? 'checked' : ''}>
                  </td>
                  <td style="font-family: var(--font-mono); font-weight: 600; color: var(--text-primary);">${a.id}</td>
                  <td style="font-weight: 500; color: var(--text-primary);">${a.hostname}</td>
                  <td style="font-family: var(--font-mono); color: var(--text-muted);">${a.ip_address}</td>
                  <td style="color: var(--text-secondary);">${a.os_type} ${a.os_version}</td>
                  <td style="color: var(--text-secondary);">${a.region}</td>
                  <td style="color: var(--text-secondary); font-size: var(--text-xs);">${a.group_name}</td>
                  <td style="font-family: var(--font-mono); font-weight: 700; color: ${a.risk_score <= 2.0 ? 'var(--sev-compliant)' : a.risk_score <= 6.9 ? 'var(--sev-medium)' : a.risk_score <= 8.9 ? 'var(--sev-high)' : 'var(--sev-critical)'};">
                    ${a.risk_score.toFixed(1)} <span style="font-size: 10px; font-weight: 600; opacity: 0.9;">${a.risk_score <= 2.0 ? 'LOW' : a.risk_score <= 6.9 ? 'MED' : a.risk_score <= 8.9 ? 'HIGH' : 'CRIT'}</span>
                  </td>
                  <td>
                    <span class="v2-sev-chip ${a.compliance_status === 'COMPLIANT' ? 'compliant' : 'critical'}">
                      ${a.compliance_status === 'COMPLIANT' ? 'COMPLIANT' : 'NON-COMPLIANT'}
                    </span>
                  </td>
                  <td>
                    ${a.is_isolated ? `
                      <span class="v2-sev-chip critical">ISOLATED</span>
                    ` : `
                      <span class="v2-sev-chip compliant">CONNECTED</span>
                    `}
                  </td>
                  <td style="text-align: right;" onclick="event.stopPropagation();">
                    <button class="v2-btn btn-isolate-host ${a.is_isolated ? 'v2-btn' : 'v2-btn-danger'}" data-id="${a.id}" data-isolated="${a.is_isolated}" style="padding: 3px var(--space-2); font-size: 11px;">
                      ${a.is_isolated ? 'Reintegrate' : 'Isolate'}
                    </button>
                  </td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
    `;

    DOM.mainView.innerHTML = html;
    if (state.endpointViewMode === 'globe') {
      init3DGlobe();
    }
    bindEndpointsEvents();
  }

  function getFilteredAssets() {
    return state.assetsList.filter(a => {
      const matchSearch =
        a.hostname.toLowerCase().includes(state.searchQuery.toLowerCase()) ||
        a.ip_address.includes(state.searchQuery) ||
        a.id.toLowerCase().includes(state.searchQuery.toLowerCase());
      const matchGroup = state.groupFilter === 'All' || a.group_name === state.groupFilter;
      const matchRegion = !state.regionFilter || a.region === state.regionFilter;
      return matchSearch && matchGroup && matchRegion;
    });
  }

  function bindEndpointsEvents() {
    // Search input
    const searchInput = document.getElementById('endpoint-search-input');
    if (searchInput) {
      searchInput.addEventListener('input', (e) => {
        state.searchQuery = e.target.value;
        renderEndpointsTab();
      });
    }

    // Group filter
    const groupSelect = document.getElementById('endpoint-group-filter');
    if (groupSelect) {
      groupSelect.addEventListener('change', (e) => {
        state.groupFilter = e.target.value;
        renderEndpointsTab();
      });
    }

    // Clear region filter
    const clearRegionBtn = document.getElementById('btn-clear-region-filter');
    if (clearRegionBtn) {
      clearRegionBtn.addEventListener('click', () => {
        state.regionFilter = null;
        renderEndpointsTab();
      });
    }

    // Density toggle
    const compactBtn = document.getElementById('btn-density-compact');
    const comfortableBtn = document.getElementById('btn-density-comfortable');
    if (compactBtn) {
      compactBtn.addEventListener('click', () => {
        state.tableDensity = 'compact';
        renderEndpointsTab();
      });
    }
    if (comfortableBtn) {
      comfortableBtn.addEventListener('click', () => {
        state.tableDensity = 'comfortable';
        renderEndpointsTab();
      });
    }

    // View mode toggle
    const listBtn = document.getElementById('btn-view-list');
    const globeBtn = document.getElementById('btn-view-globe');
    if (listBtn) {
      listBtn.addEventListener('click', () => {
        state.endpointViewMode = 'list';
        renderEndpointsTab();
      });
    }
    if (globeBtn) {
      globeBtn.addEventListener('click', () => {
        state.endpointViewMode = 'globe';
        renderEndpointsTab();
      });
    }

    // Region cards click
    DOM.mainView.querySelectorAll('.region-card-item').forEach(card => {
      card.addEventListener('click', () => {
        const reg = card.getAttribute('data-region');
        const isSelected = state.regionFilter === reg;
        state.regionFilter = isSelected ? null : reg;

        if (window.__globeRotateToRegion) {
          window.__globeRotateToRegion(state.regionFilter);
        }
        renderEndpointsTab();
      });
    });

    // Select all checkbox
    const selectAllCheckbox = document.getElementById('select-all-endpoints');
    if (selectAllCheckbox) {
      selectAllCheckbox.addEventListener('change', (e) => {
        const filtered = getFilteredAssets();
        if (e.target.checked) {
          filtered.forEach(a => state.selectedAssetIds.add(a.id));
        } else {
          state.selectedAssetIds.clear();
        }
        renderEndpointsTab();
      });
    }

    // Row selection checkbox
    DOM.mainView.querySelectorAll('.endpoint-checkbox').forEach(cb => {
      cb.addEventListener('change', (e) => {
        const id = cb.getAttribute('data-id');
        if (e.target.checked) {
          state.selectedAssetIds.add(id);
        } else {
          state.selectedAssetIds.delete(id);
        }
        updateBulkActionBar();
      });
    });

    // Row click opens Side Drawer
    DOM.mainView.querySelectorAll('.endpoint-row').forEach(row => {
      row.addEventListener('click', () => {
        const id = row.getAttribute('data-id');
        const asset = state.assetsList.find(a => a.id === id);
        if (asset) openDrawer('asset', asset);
      });
    });

    // Isolate button
    DOM.mainView.querySelectorAll('.btn-isolate-host').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const id = btn.getAttribute('data-id');
        const currentlyIsolated = btn.getAttribute('data-isolated') === 'true';
        handleIsolateHost(id, currentlyIsolated);
      });
    });
  }

  // ─── 6. SCREEN 3: ADVISORIES / CVE CATALOG TAB ───
  function renderAdvisoriesTab() {
    const html = `
      <div class="v2-table-wrapper">
        <table class="v2-table comfortable" id="advisories-table">
          <thead>
            <tr>
              <th>CVE / Advisory ID</th>
              <th>Title</th>
              <th>Severity</th>
              <th>CVSS</th>
              <th>Exploit Status</th>
              <th>Vendor</th>
              <th>Affected OS</th>
              <th>Status</th>
              <th style="text-align: right;">Action</th>
            </tr>
          </thead>
          <tbody id="advisories-table-body">
            ${state.patchesList.map(p => `
              <tr class="advisory-row" data-cve="${p.cve_id}" style="cursor: pointer;">
                <td>
                  <div style="font-family: var(--font-mono); font-weight: 600; color: var(--text-primary);">${p.cve_id}</div>
                  <div style="font-family: var(--font-mono); font-size: var(--text-2xs); color: var(--text-muted);">${p.kb_id}</div>
                </td>
                <td style="font-weight: 500; color: var(--text-primary); max-width: 280px;">${p.title}</td>
                <td>
                  <span class="v2-sev-chip ${p.status === 'DEPLOYED' ? 'compliant' : p.severity.toLowerCase()}">
                    ${p.status === 'DEPLOYED' ? 'MITIGATED' : p.severity}
                  </span>
                </td>
                <td style="font-family: var(--font-mono); font-weight: 700; color: ${p.status === 'DEPLOYED' ? 'var(--sev-compliant)' : 'var(--text-primary)'};">
                  ${p.status === 'DEPLOYED' ? '0.0 (Patched)' : p.cvss_score}
                </td>
                <td>
                  <span style="font-family: var(--font-mono); font-size: var(--text-2xs); color: ${p.status === 'DEPLOYED' ? 'var(--sev-compliant)' : 'var(--text-muted)'};">
                    ${p.status === 'DEPLOYED' ? 'REMEDIATED' : p.exploit_status}
                  </span>
                </td>
                <td style="color: var(--text-secondary);">${p.vendor}</td>
                <td style="color: var(--text-muted); font-size: var(--text-xs);">${p.affected_os}</td>
                <td>
                  <span style="color: ${p.status === 'DEPLOYED' ? 'var(--sev-compliant)' : 'var(--brand-accent)'}; font-weight: 600; font-size: var(--text-xs);">
                    ${p.status === 'DEPLOYED' ? 'DEPLOYED' : p.status}
                  </span>
                </td>
                <td style="text-align: right;" onclick="event.stopPropagation();">
                  <button class="v2-btn ${p.status === 'DEPLOYED' ? 'v2-btn' : 'v2-btn-primary'} btn-deploy-patch" data-cve="${p.cve_id}" ${p.status === 'DEPLOYED' ? 'disabled' : ''}>
                    ${p.status === 'DEPLOYED' ? 'Deployed' : 'Deploy Patch'}
                  </button>
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `;

    DOM.mainView.innerHTML = html;
    bindAdvisoriesEvents();
  }

  function bindAdvisoriesEvents() {
    DOM.mainView.querySelectorAll('.advisory-row').forEach(row => {
      row.addEventListener('click', () => {
        const cveId = row.getAttribute('data-cve');
        const patch = state.patchesList.find(p => p.cve_id === cveId);
        if (patch) openDrawer('cve', patch);
      });
    });

    DOM.mainView.querySelectorAll('.btn-deploy-patch').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const cveId = btn.getAttribute('data-cve');
        handleDeployPatch(cveId);
      });
    });
  }

  // ─── 7. SCREEN 4: DEPLOYMENTS & SCHEDULING TAB ───
  function syncCampaignsWithFleet() {
    if (!state.campaigns) return;

    // 1. Ensure any patch that was marked DEPLOYED has an active or completed campaign in state.campaigns
    state.patchesList.forEach(patch => {
      if (patch.status === 'DEPLOYED') {
        let existing = state.campaigns.find(c => c.cve_id === patch.cve_id);
        if (!existing) {
          const newCamp = createCampaignForPatch(patch, true);
          if (newCamp) state.campaigns.push(newCamp);
        }
      }
    });

    // 2. Synchronize each campaign's targets with current findings in fleet
    state.campaigns.forEach(job => {
      // Preserve explicit manual re-test staging state if operator is actively interacting
      if (job._userInteracting) return;

      if (job.cve_id) {
        const patch = state.patchesList.find(p => p.cve_id === job.cve_id);
        const patchDeployed = patch?.status === 'DEPLOYED';
        const allCompliant = (state.metrics.compliance_percentage ?? 0) >= 100;

        if (patchDeployed || allCompliant) {
          job.status = 'COMPLETED';
          job.completed_hosts = job.total_hosts;
          job.progress_pct = 100;
          job.targets.forEach(t => {
            t.stage = 'COMPLETED';
            t.progress = 100;
            t.diag = 'Package verified & hotfix applied';
          });
        } else {
          let compCount = 0;
          job.targets.forEach(t => {
            const finding = state.findings.find(f => f.asset_id === t.asset_id && f.cve_id === job.cve_id);
            if (finding && finding.status === 'INSTALLED') {
              t.stage = 'COMPLETED';
              t.progress = 100;
              t.diag = 'Package verified & hotfix applied';
              compCount++;
            } else if (t.stage === 'COMPLETED' && (!finding || finding.status !== 'MISSING')) {
              compCount++;
            }
          });
          job.completed_hosts = compCount;
          job.progress_pct = job.total_hosts > 0 ? Math.round((compCount / job.total_hosts) * 100) : 100;
          if (compCount >= job.total_hosts) {
            job.status = 'COMPLETED';
          }
        }
      }
    });
  }

  function handleAdvanceCampaign(jobId) {
    const job = state.campaigns.find(c => c.id === jobId);
    if (!job) return;
    job._userInteracting = false;

    addSimLog(`[DEPLOY] Advancing rollout wave for ${job.id} (${job.name})...`);
    showToast(`Advancing Wave rollout for ${job.id}...`);

    job.targets.forEach(t => {
      t.stage = 'COMPLETED';
      t.progress = 100;
      t.diag = 'Package verified & hotfix applied';
    });
    job.completed_hosts = job.total_hosts;
    job.progress_pct = 100;
    job.status = 'COMPLETED';

    // Mark findings for this job's CVE as INSTALLED across target hosts
    if (job.cve_id) {
      state.findings.forEach(f => {
        if (f.cve_id === job.cve_id) {
          f.status = 'INSTALLED';
          f.is_overdue = false;
        }
      });
      const patch = state.patchesList.find(p => p.cve_id === job.cve_id);
      if (patch) patch.status = 'DEPLOYED';
    }

    recalculateMetrics();

    state.auditsList.unshift({
      id: `AUD-${Date.now().toString().slice(-4)}`,
      timestamp: new Date().toISOString(),
      action: 'CAMPAIGN_WAVE_PROMOTED',
      actor: 'SecOps Automated Kernel',
      affected_entity: `${job.id} (Promoted to 100%)`,
      details: `Rollout wave promoted to 100%. All ${job.total_hosts} target hosts verified compliant.`
    });

    addSimLog(`[VERIFIED] Campaign ${job.id} reached 100% completion. All ${job.total_hosts} hosts verified & safe.`);
    showToast(`🎉 ${job.id} rollout complete! 100% hosts verified.`);
    renderApp();
  }

  function handleTogglePauseCampaign(jobId) {
    const job = state.campaigns.find(c => c.id === jobId);
    if (!job) return;
    if (job.status === 'IN_PROGRESS') {
      job.status = 'PAUSED';
      addSimLog(`[PAUSE] Campaign ${job.id} pipeline execution paused by operator.`);
      showToast(`Campaign ${job.id} execution paused.`);
    } else if (job.status === 'PAUSED') {
      job.status = 'IN_PROGRESS';
      addSimLog(`[RESUME] Campaign ${job.id} pipeline execution resumed.`);
      showToast(`Campaign ${job.id} execution resumed.`);
    }
    renderApp();
  }

  function handleResetCampaign(jobId) {
    const job = state.campaigns.find(c => c.id === jobId);
    if (!job) return;
    job._userInteracting = true;
    job.status = 'IN_PROGRESS';
    job.completed_hosts = Math.max(1, job.total_hosts - 2);
    job.progress_pct = Math.round((job.completed_hosts / job.total_hosts) * 100);

    if (job.targets.length > 0) {
      job.targets[0].stage = 'STAGE_2_RUNNING';
      job.targets[0].progress = 85;
      job.targets[0].diag = 'Applying staged hotfix binary (SHA-256 verified)';
    }
    if (job.targets.length > 1) {
      job.targets[1].stage = 'STAGE_2_RUNNING';
      job.targets[1].progress = 70;
      job.targets[1].diag = 'Pre-flight kernel memory inspection passed';
    }

    if (job.cve_id) {
      const f1 = state.findings.find(f => f.asset_id === job.targets[0]?.asset_id && f.cve_id === job.cve_id);
      if (f1) f1.status = 'MISSING';
      const f2 = state.findings.find(f => f.asset_id === job.targets[1]?.asset_id && f.cve_id === job.cve_id);
      if (f2) f2.status = 'MISSING';
      const patch = state.patchesList.find(p => p.cve_id === job.cve_id);
      if (patch) patch.status = 'APPROVED';
      recalculateMetrics();
    }

    addSimLog(`[CAMPAIGN] Reset ${job.id} (${job.name}) to active Wave staging (${job.progress_pct}%).`);
    showToast(`Campaign ${job.id} reset to active Wave staging.`);
    renderApp();
  }

  function renderDeploymentsTab() {
    syncCampaignsWithFleet();
    const activeCampaigns = state.campaigns || [];
    const selectedJob = activeCampaigns.find(c => c.id === state.selectedCampaignId) || activeCampaigns[0] || {};
    const inProgressJob = activeCampaigns.find(c => c.status === 'IN_PROGRESS');

    const html = `
      <div style="display: flex; flex-direction: column; gap: var(--space-6);" id="deployments-list">
        <!-- Panel 1: Campaign Cards & Wave Controls -->
        <div class="v2-panel">
          <div class="v2-panel-header">
            <div style="display: flex; align-items: center; gap: var(--space-3);">
              <span class="v2-panel-title">Active Deployment Campaigns & Waves</span>
              <span class="v2-status-pill"><span class="v2-pulse-dot"></span> Live orchestrator</span>
            </div>
            <div style="display: flex; align-items: center; gap: var(--space-2); flex-wrap: wrap;">
              ${inProgressJob ? `
                <button id="btn-deployments-advance-all" class="v2-btn v2-btn-primary" data-job="${inProgressJob.id}" style="padding: 4px var(--space-3); font-size: 11px;">
                  Advance wave (${inProgressJob.id})
                </button>
              ` : `
                <button id="btn-deployments-reset" class="v2-btn" style="padding: 4px var(--space-3); font-size: 11px; color: var(--text-muted);">
                  Re-run simulation wave
                </button>
              `}
              <button id="btn-deploy-new-wave" class="v2-btn v2-btn-primary" style="padding: 4px var(--space-3); font-size: 11px;">
                Launch next wave
              </button>
              <span class="v2-panel-meta">${activeCampaigns.length} Production Pipelines</span>
            </div>
          </div>

          <div style="display: flex; flex-direction: column; gap: var(--space-3);" id="active-campaigns-container">
            ${activeCampaigns.map(job => {
              const isComplete = job.status === 'COMPLETED';
              const isPaused = job.status === 'PAUSED';
              const isSelected = job.id === state.selectedCampaignId;

              return `
                <div class="campaign-card-interactive" data-job-id="${job.id}" style="padding: var(--space-4); border: 1px solid ${isSelected ? 'var(--brand-accent)' : 'var(--border-hairline)'}; border-radius: var(--radius-sm); background-color: ${isSelected ? 'var(--brand-accent-subtle)' : 'var(--bg-sunken)'}; display: flex; flex-direction: column; gap: var(--space-3); cursor: pointer; transition: all 0.2s ease;">
                  <div style="display: flex; justify-content: space-between; align-items: flex-start; gap: var(--space-3);">
                    <div>
                      <div style="display: flex; align-items: center; gap: var(--space-2); flex-wrap: wrap;">
                        <span style="font-family: var(--font-mono); font-weight: 700; color: var(--text-primary);">${job.id}</span>
                        <span style="font-size: var(--text-xs); font-weight: 600; color: var(--text-primary);">${job.name}</span>
                        ${isSelected ? `<span style="font-size: 10px; font-family: var(--font-mono); color: var(--brand-accent); background: var(--brand-accent-subtle); padding: 1px 6px; border-radius: var(--radius-xs);">Inspecting targets</span>` : ''}
                      </div>
                      <div style="font-size: var(--text-xs); color: var(--text-muted); margin-top: 3px;">
                        Targeting ${job.total_hosts} ${job.target_group} · ${job.wave_description}
                      </div>
                    </div>
                    <div style="display: flex; align-items: center; gap: var(--space-2);">
                      ${!isComplete ? `
                        <button class="v2-btn ${isPaused ? 'v2-btn-primary' : ''} btn-pause-wave" data-job="${job.id}" onclick="event.stopPropagation();" style="padding: 3px 8px; font-size: 11px;">
                          ${isPaused ? 'Resume' : 'Pause'}
                        </button>
                        <button class="v2-btn v2-btn-primary btn-advance-wave" data-job="${job.id}" onclick="event.stopPropagation();" style="padding: 3px 10px; font-size: 11px;">
                          Promote Wave
                        </button>
                      ` : `
                        <button class="v2-btn btn-reset-wave" data-job="${job.id}" onclick="event.stopPropagation();" style="padding: 3px 8px; font-size: 11px; color: var(--text-muted);">
                          Re-test Wave
                        </button>
                      `}
                      <span class="v2-sev-chip ${isComplete ? 'compliant' : isPaused ? 'high' : 'low'}" style="${!isComplete && !isPaused ? 'color: var(--brand-accent); border-color: var(--brand-accent-border);' : ''}">
                        ${isComplete ? 'Completed (100%)' : isPaused ? 'Paused' : `In progress (${job.progress_pct}%)`}
                      </span>
                    </div>
                  </div>

                  <div>
                    <div style="display: flex; justify-content: space-between; font-size: var(--text-2xs); font-family: var(--font-mono); margin-bottom: 4px; color: var(--text-muted);">
                      <span>${job.completed_hosts} / ${job.total_hosts} Hosts Remediated</span>
                      <span style="font-weight: 700; color: ${isComplete ? 'var(--sev-compliant)' : 'var(--brand-accent)'};">${job.progress_pct}%</span>
                    </div>
                    <div class="v2-progress-track" style="height: 7px; border-radius: var(--radius-xs); overflow: hidden;">
                      <div class="v2-progress-fill" style="width: ${job.progress_pct}%; height: 100%; background-color: ${isComplete ? 'var(--sev-compliant)' : 'var(--brand-accent)'}; transition: width 0.6s cubic-bezier(0.16, 1, 0.3, 1);"></div>
                    </div>
                  </div>
                </div>
              `;
            }).join('')}
          </div>
        </div>

        <!-- Panel 2: Multi-Stage Rollout Wave Flow Stepper -->
        <div class="v2-panel">
          <div class="v2-panel-header">
            <span class="v2-panel-title">Multi-Stage Rollout Topology : ${selectedJob.name || 'Active Campaign'}</span>
            <span class="v2-panel-meta">Zero-Downtime Ring Canary</span>
          </div>

          <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: var(--space-3);">
            <div style="padding: var(--space-3); background: var(--bg-sunken); border-radius: var(--radius-sm); border: 1px solid var(--border-subtle);">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                <span style="font-size: 10px; font-family: var(--font-mono); color: var(--text-muted);">RING 0</span>
                <span class="v2-sev-chip compliant" style="font-size: 10px; padding: 1px 6px;">100% PASS</span>
              </div>
              <div style="font-size: var(--text-xs); font-weight: 600; color: var(--text-primary);">Pre-Flight Sandbox</div>
              <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">Dry-run hash & payload validation</div>
            </div>

            <div style="padding: var(--space-3); background: var(--bg-sunken); border-radius: var(--radius-sm); border: 1px solid var(--border-subtle);">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                <span style="font-size: 10px; font-family: var(--font-mono); color: var(--text-muted);">RING 1</span>
                <span class="v2-sev-chip ${selectedJob.progress_pct >= 50 ? 'compliant' : 'low'}" style="font-size: 10px; padding: 1px 6px;">
                  ${selectedJob.progress_pct >= 50 ? '100% PASS' : 'ACTIVE (50%)'}
                </span>
              </div>
              <div style="font-size: var(--text-xs); font-weight: 600; color: var(--text-primary);">Canary Pilot Group</div>
              <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">Tier-3 test nodes verified</div>
            </div>

            <div style="padding: var(--space-3); background: var(--bg-sunken); border-radius: var(--radius-sm); border: 1px solid var(--border-subtle);">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                <span style="font-size: 10px; font-family: var(--font-mono); color: var(--text-muted);">RING 2</span>
                <span class="v2-sev-chip ${selectedJob.status === 'COMPLETED' ? 'compliant' : selectedJob.status === 'PAUSED' ? 'high' : 'low'}" style="font-size: 10px; padding: 1px 6px;">
                  ${selectedJob.status === 'COMPLETED' ? '100% PASS' : selectedJob.status === 'PAUSED' ? 'PAUSED' : `ACTIVE (${selectedJob.progress_pct || 75}%)`}
                </span>
              </div>
              <div style="font-size: var(--text-xs); font-weight: 600; color: var(--text-primary);">Production Core Wave</div>
              <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">Targeted fleet nodes & services</div>
            </div>

            <div style="padding: var(--space-3); background: var(--bg-sunken); border-radius: var(--radius-sm); border: 1px solid var(--border-subtle);">
              <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                <span style="font-size: 10px; font-family: var(--font-mono); color: var(--text-muted);">VERIFY</span>
                <span class="v2-sev-chip ${selectedJob.status === 'COMPLETED' ? 'compliant' : 'medium'}" style="font-size: 10px; padding: 1px 6px;">
                  ${selectedJob.status === 'COMPLETED' ? 'SYNCED' : 'STAGING'}
                </span>
              </div>
              <div style="font-size: var(--text-xs); font-weight: 600; color: var(--text-primary);">Post-Patch SLA Audit</div>
              <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">Telemetry health check & compliance</div>
            </div>
          </div>
        </div>

        <!-- Panel 3: Individual Device Target Progress & Verification Status -->
        <div class="v2-panel">
          <div class="v2-panel-header">
            <div>
              <span class="v2-panel-title">Individual Device Target Progress & Verification Status</span>
              <div style="font-size: var(--text-xs); color: var(--text-muted); margin-top: 2px;">
                Inspect targets for <strong style="color: var(--text-primary);">${selectedJob.name || ''} (${selectedJob.id || ''})</strong>
              </div>
            </div>
            <div style="display: flex; gap: var(--space-2); flex-wrap: wrap;">
              ${activeCampaigns.map(c => `
                <button class="v2-btn btn-select-campaign ${c.id === selectedJob.id ? 'v2-btn-primary' : ''}" data-job="${c.id}" style="padding: 3px var(--space-3); font-size: 11px;">
                  ${c.id} (${c.completed_hosts}/${c.total_hosts})
                </button>
              `).join('')}
            </div>
          </div>

          <div class="v2-table-wrapper" style="margin-top: 0;">
            <table class="v2-table comfortable">
              <thead>
                <tr>
                  <th>Endpoint ID</th>
                  <th>Hostname</th>
                  <th>OS Platform</th>
                  <th>Group</th>
                  <th>Execution Stage</th>
                  <th>Stage Progress</th>
                  <th>Verification Diagnostics</th>
                </tr>
              </thead>
              <tbody>
                ${(selectedJob.targets || []).map(t => {
                  const isDone = t.stage === 'COMPLETED';
                  return `
                    <tr>
                      <td style="font-family: var(--font-mono); font-weight: 600; color: var(--text-primary);">${t.asset_id}</td>
                      <td style="font-weight: 500; color: var(--text-primary);">${t.hostname}</td>
                      <td style="color: var(--text-secondary);">${t.os}</td>
                      <td style="color: var(--text-muted); font-size: var(--text-xs);">${t.group}</td>
                      <td>
                        <span class="v2-sev-chip ${isDone ? 'compliant' : 'low'}">
                          ${isDone ? 'COMPLETED' : 'STAGING BINARY'}
                        </span>
                      </td>
                      <td style="min-width: 140px;">
                        <div style="display: flex; align-items: center; gap: var(--space-2);">
                          <div class="v2-progress-track" style="flex: 1; height: 6px; border-radius: var(--radius-xs); overflow: hidden;">
                            <div class="v2-progress-fill" style="width: ${t.progress}%; height: 100%; background-color: ${isDone ? 'var(--sev-compliant)' : 'var(--brand-accent)'};"></div>
                          </div>
                          <span style="font-family: var(--font-mono); font-size: 10px; color: ${isDone ? 'var(--sev-compliant)' : 'var(--text-muted)'}; min-width: 32px; text-align: right;">${t.progress}%</span>
                        </div>
                      </td>
                      <td style="color: ${isDone ? 'var(--sev-compliant)' : 'var(--text-muted)'}; font-size: var(--text-xs); font-family: var(--font-mono);">
                        ${t.diag}
                      </td>
                    </tr>
                  `;
                }).join('')}
              </tbody>
            </table>
          </div>
        </div>

        <!-- Panel 4: Scheduled Maintenance Windows & Auto-Rollout Calendar -->
        <div class="v2-panel">
          <div class="v2-panel-header">
            <span class="v2-panel-title">Automated Maintenance Windows & Patch Scheduling</span>
            <span class="v2-panel-meta">Next Window: Tuesday 02:00 UTC</span>
          </div>

          <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: var(--space-4);">
            <div style="padding: var(--space-3); background: var(--bg-sunken); border-radius: var(--radius-sm); border: 1px solid var(--border-subtle); display: flex; flex-direction: column; gap: var(--space-2);">
              <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-family: var(--font-mono); font-size: 10px; color: var(--brand-accent);">WEEKLY RECURRING</span>
                <span class="v2-sev-chip compliant" style="font-size: 10px; padding: 1px 6px;">APPROVED</span>
              </div>
              <div style="font-weight: 600; font-size: var(--text-xs); color: var(--text-primary);">Windows Core DC Hotfix Cycle</div>
              <div style="font-size: 11px; color: var(--text-muted);">Tuesdays 02:00 UTC · Rolling node reboot policy</div>
            </div>

            <div style="padding: var(--space-3); background: var(--bg-sunken); border-radius: var(--radius-sm); border: 1px solid var(--border-subtle); display: flex; flex-direction: column; gap: var(--space-2);">
              <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-family: var(--font-mono); font-size: 10px; color: var(--brand-accent);">BI-WEEKLY</span>
                <span class="v2-sev-chip compliant" style="font-size: 10px; padding: 1px 6px;">APPROVED</span>
              </div>
              <div style="font-weight: 600; font-size: var(--text-xs); color: var(--text-primary);">DMZ Linux Gateway OpenSSH & TLS</div>
              <div style="font-size: 11px; color: var(--text-muted);">Thursdays 04:00 UTC · Zero-downtime VIP drain</div>
            </div>

            <div style="padding: var(--space-3); background: var(--bg-sunken); border-radius: var(--radius-sm); border: 1px solid var(--border-subtle); display: flex; flex-direction: column; gap: var(--space-2);">
              <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-family: var(--font-mono); font-size: 10px; color: var(--sev-critical);">EMERGENCY ON-CALL</span>
                <span class="v2-sev-chip critical" style="font-size: 10px; padding: 1px 6px;">STANDBY</span>
              </div>
              <div style="font-weight: 600; font-size: var(--text-xs); color: var(--text-primary);">Adversary Zero-Day Outbreak Hotfix</div>
              <div style="font-size: 11px; color: var(--text-muted);">Immediate triage triggered on CVSS >= 9.8 finding</div>
            </div>
          </div>
        </div>
      </div>
    `;

    DOM.mainView.innerHTML = html;
    bindDeploymentsEvents();
  }

  function bindDeploymentsEvents() {
    const advanceAllBtn = document.getElementById('btn-deployments-advance-all');
    if (advanceAllBtn) {
      advanceAllBtn.addEventListener('click', () => {
        const jobId = advanceAllBtn.getAttribute('data-job') || 'JOB-2026-004';
        handleAdvanceCampaign(jobId);
      });
    }

    const resetBtn = document.getElementById('btn-deployments-reset');
    if (resetBtn) {
      resetBtn.addEventListener('click', () => {
        handleResetCampaign(state.selectedCampaignId || 'JOB-2026-004');
      });
    }

    const newWaveBtn = document.getElementById('btn-deploy-new-wave');
    if (newWaveBtn) {
      newWaveBtn.addEventListener('click', () => {
        const unDeployed = state.patchesList.find(p => p.status !== 'DEPLOYED');
        if (unDeployed) {
          handleDeployPatch(unDeployed.cve_id);
          showToast(`Launched deployment pipeline for ${unDeployed.cve_id} (${unDeployed.kb_id}).`);
        } else {
          showToast('All 10 fleet advisory pipelines are currently deployed & active.');
        }
      });
    }

    DOM.mainView.querySelectorAll('.btn-advance-wave').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const jobId = e.currentTarget.getAttribute('data-job');
        handleAdvanceCampaign(jobId);
      });
    });

    DOM.mainView.querySelectorAll('.btn-pause-wave').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const jobId = e.currentTarget.getAttribute('data-job');
        handleTogglePauseCampaign(jobId);
      });
    });

    DOM.mainView.querySelectorAll('.btn-reset-wave').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const jobId = e.currentTarget.getAttribute('data-job');
        handleResetCampaign(jobId);
      });
    });

    DOM.mainView.querySelectorAll('.btn-select-campaign').forEach(btn => {
      btn.addEventListener('click', (e) => {
        state.selectedCampaignId = e.currentTarget.getAttribute('data-job');
        renderDeploymentsTab();
      });
    });

    DOM.mainView.querySelectorAll('.campaign-card-interactive').forEach(card => {
      card.addEventListener('click', (e) => {
        const jobId = card.getAttribute('data-job-id');
        if (jobId && state.selectedCampaignId !== jobId) {
          state.selectedCampaignId = jobId;
          renderDeploymentsTab();
        }
      });
    });
  }

  // ─── 8. SCREEN 5: SIMULATOR TAB ───
  function renderSimulatorTab() {
    const html = `
      <div style="display: grid; grid-template-columns: repeat(12, 1fr); gap: var(--space-6);">
        <!-- Simulator Controls (6 cols) -->
        <div class="v2-col-6 v2-panel" style="grid-column: span 6;">
          <div class="v2-panel-header">
            <span class="v2-panel-title">Incident & Fleet Outbreak Simulator</span>
            <span class="v2-status-pill"><span class="v2-pulse-dot"></span> Simulator ready</span>
          </div>
          <p style="font-size: var(--text-xs); color: var(--text-secondary); line-height: var(--leading-relaxed);">
            Execute simulated adversary outbreak containment drills, test multi-stage patch deployment pipelines,
            and evaluate automated compliance derivations in an isolated local sandbox.
          </p>

          <div style="display: flex; flex-direction: column; gap: var(--space-3); margin-top: var(--space-2);">
            <button id="btn-sim-sweep" class="v2-btn v2-btn-primary" style="justify-content: space-between; padding: var(--space-3) var(--space-4);">
              <span>1. Run Fleet-Wide Vulnerability Sweep</span>
              <span style="font-size: 11px; font-family: var(--font-mono); opacity: 0.85;">Execute</span>
            </button>

            <button id="btn-sim-isolate" class="v2-btn v2-btn-danger" style="justify-content: space-between; padding: var(--space-3) var(--space-4);">
              <span>2. Simulate Host Quarantine (Containment)</span>
              <span style="font-size: 11px; font-family: var(--font-mono); opacity: 0.85;">Quarantine</span>
            </button>

            <button id="btn-sim-remediate" class="v2-btn" style="justify-content: space-between; padding: var(--space-3) var(--space-4);">
              <span>3. Simulate Rapid Advisory Remediation</span>
              <span style="font-size: 11px; font-family: var(--font-mono); opacity: 0.85;">Deploy</span>
            </button>

            <button id="btn-sim-reset" class="v2-btn" style="justify-content: space-between; padding: var(--space-3) var(--space-4); color: var(--text-muted);">
              <span>Reset Simulation Sandbox to Baseline</span>
              <span style="font-size: 11px; font-family: var(--font-mono); opacity: 0.85;">Reset</span>
            </button>
          </div>
        </div>

        <!-- Simulator Kernel Output Terminal (6 cols) -->
        <div class="v2-col-6 v2-panel" style="grid-column: span 6;">
          <div class="v2-panel-header">
            <span class="v2-panel-title">Simulation Kernel Live Output</span>
            <span style="font-family: var(--font-mono); font-size: var(--text-2xs); color: var(--sev-compliant); display: flex; align-items: center; gap: 4px;"><span class="v2-status-dot compliant"></span> Active</span>
          </div>
          <div id="sim-kernel-terminal" style="background-color: var(--bg-sunken); border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); padding: var(--space-3); font-family: var(--font-mono); font-size: var(--text-xs); color: var(--text-secondary); height: 260px; overflow-y: auto; display: flex; flex-direction: column; gap: 6px;">
            ${state.simLogs.map(log => `<div>${log}</div>`).join('')}
          </div>
        </div>
      </div>
    `;

    DOM.mainView.innerHTML = html;
    bindSimulatorEvents();
  }

  function renderTerminalLogs() {
    const term = document.getElementById('sim-kernel-terminal');
    if (term) {
      term.innerHTML = state.simLogs.map(log => `<div>${log}</div>`).join('');
    }
  }

  function bindSimulatorEvents() {
    const sweepBtn = document.getElementById('btn-sim-sweep');
    const isolateBtn = document.getElementById('btn-sim-isolate');
    const remediateBtn = document.getElementById('btn-sim-remediate');
    const resetBtn = document.getElementById('btn-sim-reset');

    if (sweepBtn) sweepBtn.addEventListener('click', handleSimulateSweep);
    if (isolateBtn) isolateBtn.addEventListener('click', () => handleIsolateHost('AST-1001', false));
    if (remediateBtn) remediateBtn.addEventListener('click', () => handleDeployPatch('ALL'));
    if (resetBtn) resetBtn.addEventListener('click', handleResetData);
  }

  // ─── 9. SCREEN 6: AUDIT TRAIL TAB ───
  function renderAuditTab() {
    const html = `
      <div class="v2-table-wrapper">
        <table class="v2-table comfortable" id="audit-table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Action / Event</th>
              <th>Actor</th>
              <th>Affected Entity</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody id="audit-table-body">
            ${state.auditsList.map(a => `
              <tr>
                <td style="font-family: var(--font-mono); color: var(--text-muted); font-size: var(--text-xs);">
                  ${new Date(a.timestamp).toLocaleString()}
                </td>
                <td style="font-family: var(--font-mono); font-weight: 600; color: var(--brand-accent);">
                  ${a.action}
                </td>
                <td style="color: var(--text-primary); font-weight: 500;">${a.actor}</td>
                <td style="font-family: var(--font-mono); color: var(--text-secondary);">${a.affected_entity}</td>
                <td style="color: var(--text-muted);">${a.details}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `;

    DOM.mainView.innerHTML = html;
  }

  // ─── 10. DETAIL SIDE-DRAWER COMPONENT ───
  function openDrawer(type, item) {
    state.activeDrawer = { type, item, activeTab: 'overview' };
    renderDrawerContent();
    DOM.drawer.classList.add('open');
    DOM.drawerBackdrop.classList.add('open');
  }

  function closeDrawer() {
    state.activeDrawer = null;
    DOM.drawer.classList.remove('open');
    DOM.drawerBackdrop.classList.remove('open');
  }

  function renderDrawerContent() {
    if (!state.activeDrawer) return;
    const { type, item, activeTab } = state.activeDrawer;

    const headerTitle = type === 'asset' ? item.hostname : item.cve_id;
    const headerSub = type === 'asset' ? `${item.id} · ${item.ip_address}` : `${item.kb_id} · CVSS ${item.cvss_score}`;

    let bodyHtml = '';
    if (type === 'asset') {
      const assetFindings = state.findings.filter(f => f.asset_id === item.id);
      const unmitigatedCount = assetFindings.filter(f => f.status !== 'INSTALLED' && !f.is_exempt).length;

      const findingsHtml = assetFindings.length === 0 ? `
        <div style="font-size: var(--text-xs); color: var(--sev-compliant); padding: var(--space-2) var(--space-3); background: var(--brand-accent-subtle); border-radius: var(--radius-sm);">
          Verified Baseline: Zero vulnerability findings detected.
        </div>
      ` : assetFindings.map(f => {
        const p = state.patchesList.find(x => x.cve_id === f.cve_id);
        const isInstalled = f.status === 'INSTALLED';
        const isExempt = f.is_exempt;
        return `
          <div style="display: flex; justify-content: space-between; align-items: center; padding: var(--space-2) var(--space-3); background-color: var(--bg-sunken); border-radius: var(--radius-sm); border: 1px solid var(--border-subtle); gap: var(--space-2);">
            <div style="display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1;">
              <div style="display: flex; align-items: center; gap: var(--space-2); flex-wrap: wrap;">
                <span style="font-family: var(--font-mono); font-size: var(--text-xs); font-weight: 600; color: var(--text-primary);">${f.cve_id}</span>
                <span class="v2-sev-chip ${isInstalled ? 'compliant' : isExempt ? 'medium' : (p && p.severity === 'CRITICAL' ? 'critical' : 'high')}" style="padding: 1px 6px; font-size: 10px;">
                  ${isInstalled ? 'INSTALLED' : isExempt ? 'WAIVER' : `CVSS ${p ? p.cvss_score : '9.0'}`}
                </span>
              </div>
              <div style="font-size: 11px; color: var(--text-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;">${p ? p.title : ''}</div>
            </div>
            ${!isInstalled && !isExempt ? `
              <button class="v2-btn v2-btn-primary drawer-patch-deploy-btn" data-cve="${f.cve_id}" style="padding: 3px 8px; font-size: 11px; flex-shrink: 0;">
                Deploy
              </button>
            ` : `
              <span style="font-size: 11px; color: ${isInstalled ? 'var(--sev-compliant)' : 'var(--sev-medium)'}; font-weight: 500; flex-shrink: 0;">
                ${isInstalled ? 'Remediated' : 'Exempted'}
              </span>
            `}
          </div>
        `;
      }).join('');

      bodyHtml = `
        <div style="display: flex; flex-direction: column; gap: var(--space-3);">
          <div style="display: flex; justify-content: space-between; align-items: center; padding: var(--space-3); background-color: var(--bg-sunken); border-radius: var(--radius-sm);">
            <span style="font-size: var(--text-xs); color: var(--text-muted);">Compliance State</span>
            <span class="v2-sev-chip ${item.compliance_status === 'COMPLIANT' ? 'compliant' : 'critical'}">
              ${item.compliance_status === 'COMPLIANT' ? 'COMPLIANT' : 'NON-COMPLIANT'}
            </span>
          </div>

          <div style="display: flex; justify-content: space-between; align-items: center; padding: var(--space-3); background-color: var(--bg-sunken); border-radius: var(--radius-sm);">
            <span style="font-size: var(--text-xs); color: var(--text-muted);">Endpoint Risk Score</span>
            <span class="v2-sev-chip ${item.risk_score <= 2.0 ? 'compliant' : item.risk_score <= 6.9 ? 'medium' : item.risk_score <= 8.9 ? 'high' : 'critical'}">
              ${item.risk_score <= 2.0 ? `${item.risk_score.toFixed(1)} (LOW RISK)` : `${item.risk_score.toFixed(1)} (${item.risk_score >= 9.0 ? 'CRITICAL' : 'ELEVATED'})`}
            </span>
          </div>

          <div style="display: flex; justify-content: space-between; align-items: center; padding: var(--space-3); background-color: var(--bg-sunken); border-radius: var(--radius-sm);">
            <span style="font-size: var(--text-xs); color: var(--text-muted);">Containment Status</span>
            <span class="v2-sev-chip ${item.is_isolated ? 'critical' : 'compliant'}">
              ${item.is_isolated ? 'ISOLATED' : 'CONNECTED'}
            </span>
          </div>

          <div style="display: flex; flex-direction: column; gap: 4px;">
            <span style="font-size: var(--text-2xs); text-transform: uppercase; color: var(--text-muted); font-weight: 600;">System Information</span>
            <div style="font-size: var(--text-xs); color: var(--text-secondary);">OS: ${item.os_type} ${item.os_version}</div>
            <div style="font-size: var(--text-xs); color: var(--text-secondary);">Group: ${item.group_name}</div>
            <div style="font-size: var(--text-xs); color: var(--text-secondary);">Region: ${item.region} (${item.country})</div>
            <div style="font-size: var(--text-xs); color: var(--text-secondary);">Agent Version: ${item.agent_version}</div>
          </div>

          <div style="display: flex; flex-direction: column; gap: 6px; margin-top: var(--space-2); border-top: 1px solid var(--border-subtle); padding-top: var(--space-3);">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <span style="font-size: var(--text-2xs); text-transform: uppercase; color: var(--text-muted); font-weight: 600;">
                Assigned Vulnerabilities (${assetFindings.length})
              </span>
              <span style="font-size: 11px; color: ${unmitigatedCount === 0 ? 'var(--sev-compliant)' : 'var(--sev-critical)'}; font-weight: 500;">
                ${unmitigatedCount === 0 ? 'Zero Unmitigated' : `${unmitigatedCount} unmitigated`}
              </span>
            </div>
            ${findingsHtml}
          </div>

          <div style="display: flex; gap: var(--space-2); margin-top: var(--space-3);">
            <button class="v2-btn ${item.is_isolated ? 'v2-btn' : 'v2-btn-danger'}" id="drawer-isolate-btn" style="flex: 1;">
              ${item.is_isolated ? 'Reintegrate Endpoint' : 'Isolate from Network'}
            </button>
          </div>
        </div>
      `;
    } else {
      bodyHtml = `
        <div style="display: flex; flex-direction: column; gap: var(--space-4);">
          <div style="display: flex; justify-content: space-between; align-items: center; padding: var(--space-3); background-color: var(--bg-sunken); border-radius: var(--radius-sm);">
            <span style="font-size: var(--text-xs); color: var(--text-muted);">Severity Rating</span>
            <span class="v2-sev-chip ${item.severity.toLowerCase()}">
              ${item.severity} (CVSS ${item.cvss_score})
            </span>
          </div>

          <div style="display: flex; flex-direction: column; gap: 4px;">
            <span style="font-size: var(--text-2xs); text-transform: uppercase; color: var(--text-muted); font-weight: 600;">Description</span>
            <p style="font-size: var(--text-xs); color: var(--text-secondary); line-height: var(--leading-relaxed);">
              ${item.description}
            </p>
          </div>

          <div style="display: flex; flex-direction: column; gap: 4px;">
            <span style="font-size: var(--text-2xs); text-transform: uppercase; color: var(--text-muted); font-weight: 600;">Advisory Details</span>
            <div style="font-size: var(--text-xs); color: var(--text-secondary);">Vendor: ${item.vendor}</div>
            <div style="font-size: var(--text-xs); color: var(--text-secondary);">Release Date: ${item.release_date}</div>
            <div style="font-size: var(--text-xs); color: var(--text-secondary);">Affected Platforms: ${item.affected_os}</div>
            <div style="font-size: var(--text-xs); color: var(--text-secondary);">Reboot Required: ${item.reboot_required ? 'Yes' : 'No'}</div>
          </div>

          <button class="v2-btn v2-btn-primary" id="drawer-deploy-btn" style="margin-top: var(--space-4);">
            Initialize Deployment Pipeline →
          </button>
        </div>
      `;
    }

    DOM.drawer.innerHTML = `
      <div class="v2-drawer-header">
        <div>
          <div style="font-size: var(--text-md); font-weight: 700; color: var(--text-primary);">${headerTitle}</div>
          <div style="font-size: var(--text-xs); font-family: var(--font-mono); color: var(--text-muted); margin-top: 2px;">${headerSub}</div>
        </div>
        <button id="close-drawer-btn" class="v2-btn v2-btn-icon" style="background: transparent; border: none; font-size: 16px;">✕</button>
      </div>
      <div class="v2-drawer-body">
        ${bodyHtml}
      </div>
    `;

    document.getElementById('close-drawer-btn').addEventListener('click', closeDrawer);

    const drawerIsolateBtn = document.getElementById('drawer-isolate-btn');
    if (drawerIsolateBtn) {
      drawerIsolateBtn.addEventListener('click', () => {
        handleIsolateHost(item.id, item.is_isolated);
        closeDrawer();
      });
    }

    const drawerDeployBtn = document.getElementById('drawer-deploy-btn');
    if (drawerDeployBtn) {
      drawerDeployBtn.addEventListener('click', () => {
        handleDeployPatch(item.cve_id);
        closeDrawer();
      });
    }

    DOM.drawer.querySelectorAll('.drawer-patch-deploy-btn').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const cve = e.currentTarget.getAttribute('data-cve');
        handleDeployPatch(cve);
        const updatedAsset = state.assetsList.find(a => a.id === item.id);
        if (updatedAsset) {
          state.activeDrawer.item = updatedAsset;
          renderDrawerContent();
        }
      });
    });
  }

  // ─── 11. COMMAND PALETTE (CMD/CTRL + K) ───
  function openCommandPalette() {
    state.commandPaletteOpen = true;
    DOM.paletteBackdrop.classList.add('open');
    DOM.paletteInput.value = '';
    renderPaletteResults('');
    setTimeout(() => DOM.paletteInput.focus(), 50);
  }

  function closeCommandPalette() {
    state.commandPaletteOpen = false;
    DOM.paletteBackdrop.classList.remove('open');
  }

  function renderPaletteResults(query) {
    const q = query.toLowerCase().trim();
    const items = [
      { type: 'Navigation', label: 'Go to Overview Dashboard', action: () => switchTab('overview') },
      { type: 'Navigation', label: 'Go to Endpoints Inventory', action: () => switchTab('endpoints') },
      { type: 'Navigation', label: 'Go to Advisories Catalog', action: () => switchTab('advisories') },
      { type: 'Navigation', label: 'Go to Deployments Pipeline', action: () => switchTab('deployments') },
      { type: 'Navigation', label: 'Go to Incident Simulator', action: () => switchTab('simulator') },
      { type: 'Navigation', label: 'Go to Audit Log', action: () => switchTab('audit') },
      { type: 'Action', label: 'Run Fleet-Wide Vulnerability Sweep', action: handleSimulateSweep },
      { type: 'Action', label: 'Reset Sandbox to Baseline State', action: handleResetData }
    ];

    // Add matching CVEs
    state.patchesList.forEach(p => {
      if (p.cve_id.toLowerCase().includes(q) || p.title.toLowerCase().includes(q)) {
        items.push({
          type: 'CVE Advisory',
          label: `${p.cve_id} : ${p.title}`,
          action: () => {
            switchTab('advisories');
            openDrawer('cve', p);
          }
        });
      }
    });

    // Add matching Hosts
    state.assetsList.forEach(a => {
      if (a.hostname.toLowerCase().includes(q) || a.ip_address.includes(q) || a.id.toLowerCase().includes(q)) {
        items.push({
          type: 'Endpoint',
          label: `${a.hostname} (${a.ip_address}) : ${a.id}`,
          action: () => {
            switchTab('endpoints');
            openDrawer('asset', a);
          }
        });
      }
    });

    const filtered = q ? items.filter(it => it.label.toLowerCase().includes(q) || it.type.toLowerCase().includes(q)) : items.slice(0, 8);

    DOM.paletteResults.innerHTML = filtered.map((it, idx) => `
      <div class="v2-palette-item ${idx === 0 ? 'selected' : ''}" data-idx="${idx}">
        <div style="display: flex; align-items: center; gap: var(--space-2);">
          <span style="font-size: var(--text-2xs); font-family: var(--font-mono); color: var(--text-muted); background: var(--bg-sunken); padding: 2px 6px; border-radius: var(--radius-xs);">${it.type}</span>
          <span style="font-size: var(--text-xs); color: var(--text-primary); font-weight: 500;">${it.label}</span>
        </div>
        <span style="font-size: var(--text-2xs); color: var(--text-muted); font-family: var(--font-mono);">SELECT</span>
      </div>
    `).join('');

    DOM.paletteResults.querySelectorAll('.v2-palette-item').forEach((el, idx) => {
      el.addEventListener('click', () => {
        filtered[idx].action();
        closeCommandPalette();
      });
    });
  }

  // ─── 12. FLOATING BULK ACTION BAR ───
  function updateBulkActionBar() {
    const count = state.selectedAssetIds.size;
    if (count > 0) {
      DOM.selectedCountText.textContent = `${count} host${count > 1 ? 's' : ''} selected`;
      DOM.bulkBar.classList.add('visible');
    } else {
      DOM.bulkBar.classList.remove('visible');
    }
  }

  // ─── 13. BUSINESS ACTIONS & SIMULATOR LOGIC ───
  function switchTab(tab) {
    state.activeTab = tab;
    renderApp();
  }

  function recalculateMetrics() {
    const total = state.assetsList.length;
    const patchMap = {};
    state.patchesList.forEach(p => {
      patchMap[p.cve_id] = p;
    });

    // An asset is COMPLIANT if and only if all findings are INSTALLED or exempted
    state.assetsList.forEach(asset => {
      const assetFindings = state.findings.filter(f => f.asset_id === asset.id);
      const unmitigated = assetFindings.filter(f => f.status !== 'INSTALLED' && !f.is_exempt);

      if (unmitigated.length === 0) {
        asset.compliance_status = 'COMPLIANT';
        asset.risk_score = 0.2;
      } else {
        asset.compliance_status = 'NON-COMPLIANT';
        const maxCvss = Math.max(...unmitigated.map(f => patchMap[f.cve_id]?.cvss_score || 5.0));
        const mult = CRITICALITY_MULTIPLIERS[asset.criticality] || 0.8;
        asset.risk_score = Math.min(10.0, Math.round(maxCvss * mult * 10) / 10);
      }
    });

    const compliant = state.assetsList.filter(a => a.compliance_status === 'COMPLIANT').length;
    const nonCompliant = total - compliant;
    const pct = total > 0 ? (compliant / total) * 100 : 100;

    state.metrics.total_assets = total;
    state.metrics.compliant_assets = compliant;
    state.metrics.non_compliant_assets = nonCompliant;
    state.metrics.compliance_percentage = Math.round(pct * 10) / 10;

    // Count unmitigated findings across the entire fleet
    const activeUnmitigatedFindings = state.findings.filter(f => f.status !== 'INSTALLED' && !f.is_exempt);

    let critCount = 0;
    let highCount = 0;
    let medCount = 0;
    let overdueCount = 0;

    activeUnmitigatedFindings.forEach(f => {
      const p = patchMap[f.cve_id];
      const sev = p ? p.severity : 'MEDIUM';
      if (sev === 'CRITICAL') critCount++;
      else if (sev === 'HIGH') highCount++;
      else if (sev === 'MEDIUM') medCount++;
      if (f.is_overdue) overdueCount++;
    });

    state.metrics.critical_unpatched = critCount;
    state.metrics.high_unpatched = highCount;
    state.metrics.medium_unpatched = medCount;
    state.metrics.overdue_critical_count = overdueCount;

    // Synchronize patch status in patchesList based on findings
    state.patchesList.forEach(p => {
      const remainingForPatch = state.findings.filter(f => f.cve_id === p.cve_id && f.status !== 'INSTALLED' && !f.is_exempt);
      if (remainingForPatch.length === 0) {
        p.status = 'DEPLOYED';
      }
    });

    // Update regions breakdown
    state.regionsList.forEach(r => {
      const regionAssets = state.assetsList.filter(a => r.asset_ids.includes(a.id));
      const rCompliant = regionAssets.filter(a => a.compliance_status === 'COMPLIANT').length;
      r.compliant_count = rCompliant;
      r.non_compliant_count = regionAssets.length - rCompliant;
      if (r.non_compliant_count === 0) {
        r.worst_severity = 'COMPLIANT';
        r.overdue_count = 0;
      } else {
        r.worst_severity = regionAssets.some(a => a.compliance_status !== 'COMPLIANT' && a.risk_score >= 9.0) ? 'CRITICAL' : 'HIGH';
      }
    });

    syncCampaignsWithFleet();
  }

  function handleSimulateSweep() {
    addSimLog('[SWEEP] Initiating fleet telemetry sweep across 20 hosts...');
    setTimeout(() => {
      recalculateMetrics();
      const pct = state.metrics.compliance_percentage;
      addSimLog(`[SWEEP] Fleet telemetry verified. Current compliance SLA: ${pct.toFixed(1)}%. ${state.metrics.critical_unpatched} Critical, ${state.metrics.high_unpatched} High findings.`);
      showToast(`Fleet sweep complete. Compliance evaluated at ${pct.toFixed(1)}%.`);
      renderApp();
    }, 400);
  }

  function handleIsolateHost(assetId, currentlyIsolated) {
    const asset = state.assetsList.find(a => a.id === assetId);
    if (!asset) return;

    asset.is_isolated = !currentlyIsolated;
    asset.isolated_reason = !currentlyIsolated ? 'Operator simulated containment' : null;

    if (currentlyIsolated) {
      addSimLog(`Reintegrated host ${asset.hostname} (${assetId}) to simulated network.`);
      showToast(`Host ${asset.hostname} successfully reintegrated.`);
    } else {
      addSimLog(`CONTAINMENT ACTIVATED: Host ${asset.hostname} (${assetId}) quarantined.`);
      showToast(`CONTAINMENT: Host ${asset.hostname} quarantined.`);
    }

    renderApp();
  }

  function handleDeployPatch(cveId) {
    addSimLog(`[DEPLOY] Initiating mitigation rollout for ${cveId}...`);

    let affectedFindings = 0;
    const patch = state.patchesList.find(p => p.cve_id === cveId);

    if (cveId === 'ALL') {
      // Rapid Remediation: Remediate all findings across all 20 nodes
      state.findings.forEach(f => {
        if (f.status !== 'INSTALLED') {
          f.status = 'INSTALLED';
          f.is_overdue = false;
          affectedFindings++;
        }
      });
      state.patchesList.forEach(p => {
        p.status = 'DEPLOYED';
        let camp = state.campaigns.find(c => c.cve_id === p.cve_id);
        if (!camp) {
          camp = createCampaignForPatch(p, true);
          if (camp) state.campaigns.push(camp);
        } else {
          camp.status = 'COMPLETED';
          camp.completed_hosts = camp.total_hosts;
          camp.progress_pct = 100;
          camp.targets.forEach(t => {
            t.stage = 'COMPLETED';
            t.progress = 100;
            t.diag = 'Package verified & hotfix applied';
          });
        }
      });
      addSimLog(`[ROLLOUT] Applied fleet-wide kernel patches across all 20 nodes. ${state.campaigns.length} campaigns active & verified.`);
    } else {
      // Targeted Remediation: Remediate ONLY findings for this specific CVE
      const targets = state.findings.filter(f => f.cve_id === cveId && f.status !== 'INSTALLED');
      targets.forEach(f => {
        f.status = 'INSTALLED';
        f.is_overdue = false;
        affectedFindings++;
      });
      if (patch) {
        patch.status = 'DEPLOYED';
        let camp = state.campaigns.find(c => c.cve_id === cveId);
        if (!camp) {
          camp = createCampaignForPatch(patch, true);
          if (camp) state.campaigns.push(camp);
        } else {
          camp.status = 'COMPLETED';
          camp.completed_hosts = camp.total_hosts;
          camp.progress_pct = 100;
          camp.targets.forEach(t => {
            t.stage = 'COMPLETED';
            t.progress = 100;
            t.diag = 'Package verified & hotfix applied';
          });
        }
        if (camp) {
          state.selectedCampaignId = camp.id;
        }
      }
      addSimLog(`[VERIFIED] Patch ${cveId} validated. Remediated ${affectedFindings} host finding(s). Campaign updated.`);
    }

    recalculateMetrics();

    const pct = state.metrics.compliance_percentage;
    const compCount = state.metrics.compliant_assets;

    // Record Immutable Audit Log
    state.auditsList.unshift({
      id: `AUD-${Date.now().toString().slice(-4)}`,
      timestamp: new Date().toISOString(),
      action: 'PATCH_DEPLOYED',
      actor: 'SecOps Automated Kernel',
      affected_entity: cveId === 'ALL' ? 'FLEET_ALL (20 Hosts)' : `${cveId} (${patch ? patch.kb_id : 'HOTFIX'})`,
      details: `Remediation completed. ${affectedFindings} finding(s) patched. Derived fleet compliance: ${pct.toFixed(1)}% (${compCount}/20 hosts compliant).`
    });

    if (pct >= 100) {
      addSimLog(`[STATUS] 100.0% FLEET COMPLIANCE SLA ACHIEVED! Posture Grade A+ (ZERO CRITICAL FINDINGS).`);
      showToast(`🎉 FLEET COMPLIANCE AT 100.0%! All 20 hosts fully compliant & safe (Risk Score 0.2).`);
    } else {
      showToast(`Patch ${cveId} deployed. Remediated ${affectedFindings} finding(s). Compliance: ${pct.toFixed(1)}% (${compCount}/20).`);
    }

    renderApp();
  }

  function handleResetData() {
    const fresh = JSON.parse(JSON.stringify(rawData));
    state.data = fresh;
    state.assetsList = JSON.parse(JSON.stringify(fresh.assets || []));
    state.patchesList = JSON.parse(JSON.stringify(fresh.patches || []));
    state.regionsList = JSON.parse(JSON.stringify(fresh.regions || []));
    state.auditsList = JSON.parse(JSON.stringify(fresh.audits || []));
    state.metrics = JSON.parse(JSON.stringify(fresh.metrics || {}));
    state.findings = JSON.parse(JSON.stringify(DEFAULT_FINDINGS));
    state.campaigns = getDefaultCampaigns();
    state.selectedCampaignId = 'JOB-2026-004';
    state.selectedAssetIds.clear();
    state.regionFilter = null;
    state.searchQuery = '';
    state.groupFilter = 'All';

    recalculateMetrics();

    addSimLog('[RESET] Sandbox data restored to baseline state (20.0% compliance).');
    showToast('Simulation sandbox restored to baseline state.');
    renderApp();
  }

  function showToast(msg) {
    const toast = document.createElement('div');
    toast.style.position = 'fixed';
    toast.style.top = 'var(--space-6)';
    toast.style.right = 'var(--space-6)';
    toast.style.backgroundColor = 'var(--bg-raised)';
    toast.style.color = 'var(--text-primary)';
    toast.style.border = '1px solid var(--border-strong)';
    toast.style.borderRadius = 'var(--radius-md)';
    toast.style.padding = 'var(--space-3) var(--space-5)';
    toast.style.fontSize = 'var(--text-xs)';
    toast.style.fontWeight = '500';
    toast.style.boxShadow = 'var(--shadow-lg)';
    toast.style.zIndex = 'var(--z-toast)';
    toast.textContent = msg;

    document.body.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transition = 'opacity 0.3s ease';
      setTimeout(() => toast.remove(), 300);
    }, 2800);
  }

  // ─── 14. 3D GLOBE ENGINE (HTML5 2D CANVAS) ───
  let globeAnimId = null;

  function init3DGlobe() {
    const canvas = document.getElementById('globe-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    if (globeAnimId) {
      cancelAnimationFrame(globeAnimId);
      globeAnimId = null;
    }

    // Orient toward selected region if active
    let rotY = -0.75;
    let rotX = 0.28;
    if (state.regionFilter) {
      const target = state.regionsList.find(r => r.name === state.regionFilter);
      if (target) {
        rotY = - (target.lon * Math.PI) / 180;
        rotX = Math.max(-0.85, Math.min(0.85, (target.lat * 0.7 * Math.PI) / 180));
      }
    }

    let targetRotY = null;
    let targetRotX = null;
    let isDragging = false;
    let startX = 0;
    let startY = 0;
    let lastX = 0;
    let lastY = 0;
    let velX = 0;
    let velY = 0;
    let dragDist = 0;
    let visiblePins = [];
    let hoveredPin = null;
    let zoomScale = 1.0;
    let targetZoom = 1.0;

    const polylines = window.CONTINENT_POLYLINES || [];

    const handleResize = () => {
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      canvas.width = rect.width * dpr;
      canvas.height = rect.height * dpr;
      ctx.resetTransform();
      ctx.scale(dpr, dpr);
    };

    handleResize();

    // Global hook so clicking region card items on the right smoothly rotates the globe
    window.__globeRotateToRegion = (regionName) => {
      if (!regionName) {
        targetRotY = -0.75;
        targetRotX = 0.28;
        return;
      }
      const target = state.regionsList.find(r => r.name === regionName);
      if (target) {
        targetRotY = - (target.lon * Math.PI) / 180;
        targetRotX = Math.max(-0.85, Math.min(0.85, (target.lat * 0.7 * Math.PI) / 180));
        velX = 0;
        velY = 0;
      }
    };

    // Zoom on wheel
    const onWheel = (e) => {
      e.preventDefault();
      targetZoom = Math.max(0.75, Math.min(1.85, targetZoom - e.deltaY * 0.0012));
    };
    canvas.addEventListener('wheel', onWheel, { passive: false });

    const onMouseDown = (e) => {
      isDragging = true;
      startX = e.clientX;
      startY = e.clientY;
      lastX = e.clientX;
      lastY = e.clientY;
      dragDist = 0;
      velX = 0;
      velY = 0;
      targetRotY = null;
      targetRotX = null;
      canvas.style.cursor = 'grabbing';
    };

    const onMouseMove = (e) => {
      if (isDragging) {
        const dx = e.clientX - lastX;
        const dy = e.clientY - lastY;
        dragDist += Math.hypot(dx, dy);
        lastX = e.clientX;
        lastY = e.clientY;

        velX = dx * 0.008;
        velY = dy * 0.008;
        rotY += velX;
        rotX = Math.max(-0.85, Math.min(0.85, rotX + velY));
        targetRotY = null;
        targetRotX = null;
      } else {
        // Detect hovering over pins
        const rect = canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const my = e.clientY - rect.top;

        let found = null;
        for (const pin of visiblePins) {
          if (Math.hypot(mx - pin.px, my - pin.py) <= 24) {
            found = pin.region;
            break;
          }
        }
        hoveredPin = found;
        canvas.style.cursor = found ? 'pointer' : 'grab';
      }
    };

    const onMouseUp = () => {
      isDragging = false;
      canvas.style.cursor = hoveredPin ? 'pointer' : 'grab';
    };

    const onClick = (e) => {
      if (dragDist > 6) return; // User was dragging, not clicking
      const rect = canvas.getBoundingClientRect();
      const clickX = e.clientX - rect.left;
      const clickY = e.clientY - rect.top;

      let closest = null;
      let minDist = 26; // generous hit area for touch/mouse
      for (const pin of visiblePins) {
        const d = Math.hypot(clickX - pin.px, clickY - pin.py);
        if (d < minDist) {
          minDist = d;
          closest = pin;
        }
      }

      if (closest) {
        const isSelected = state.regionFilter === closest.region.name;
        state.regionFilter = isSelected ? null : closest.region.name;

        if (!isSelected) {
          targetRotY = - (closest.region.lon * Math.PI) / 180;
          targetRotX = Math.max(-0.85, Math.min(0.85, (closest.region.lat * 0.7 * Math.PI) / 180));
          velX = 0;
          velY = 0;
          showToast(`Focused on ${closest.region.name} (${closest.region.count} hosts)`);
        } else {
          showToast('Cleared region filter');
        }

        renderEndpointsTab();
      }
    };

    canvas.addEventListener('mousedown', onMouseDown);
    window.addEventListener('mousemove', onMouseMove);
    window.addEventListener('mouseup', onMouseUp);
    canvas.addEventListener('click', onClick);

    // Telemetry routes between primary enterprise nodes
    const telemetryRoutes = [
      { from: 'US-East (Virginia)', to: 'UK-South (London)', speed: 0.00045, offset: 0.0 },
      { from: 'US-East (Virginia)', to: 'EU-Central (Frankfurt)', speed: 0.00038, offset: 0.4 },
      { from: 'US-East (Virginia)', to: 'US-Central (Chicago)', speed: 0.0006, offset: 0.15 },
      { from: 'US-Central (Chicago)', to: 'US-West (Oregon)', speed: 0.0005, offset: 0.6 },
      { from: 'US-West (Oregon)', to: 'AP-East (Tokyo)', speed: 0.00032, offset: 0.25 },
      { from: 'EU-Central (Frankfurt)', to: 'AP-East (Tokyo)', speed: 0.00028, offset: 0.75 }
    ];

    const render = () => {
      const rect = canvas.getBoundingClientRect();
      const w = rect.width;
      const h = rect.height;
      ctx.clearRect(0, 0, w, h);

      // Interpolate zoom
      zoomScale += (targetZoom - zoomScale) * 0.1;

      // Smooth camera interpolation toward target
      if (targetRotY !== null && targetRotX !== null) {
        rotY += (targetRotY - rotY) * 0.1;
        rotX += (targetRotX - rotX) * 0.1;
        if (Math.abs(targetRotY - rotY) < 0.002 && Math.abs(targetRotX - rotX) < 0.002) {
          rotY = targetRotY;
          rotX = targetRotX;
          targetRotY = null;
          targetRotX = null;
        }
      } else if (!isDragging) {
        rotY += velX;
        rotX += velY;
        velX *= 0.94; // Viscous momentum decay
        velY *= 0.94;
        rotY += 0.0015; // Slow ambient orbit
      }

      const cx = w / 2;
      const cy = h / 2;
      const R = Math.min(w, h) * 0.38 * zoomScale;

      // Project spherical 3D points
      function project(lat, lon, alt = 1.0) {
        const phi = (lat * Math.PI) / 180;
        const theta = (lon * Math.PI) / 180 + rotY;

        const cosPhi = Math.cos(phi);
        const x = cosPhi * Math.sin(theta);
        const y = Math.sin(phi);
        const z = cosPhi * Math.cos(theta);

        // Tilt X
        const cosRotX = Math.cos(rotX);
        const sinRotX = Math.sin(rotX);
        const yTilted = y * cosRotX - z * sinRotX;
        const zTilted = y * sinRotX + z * cosRotX;

        return {
          x: x * alt,
          y: yTilted * alt,
          z: zTilted * alt,
          px: cx + x * alt * R,
          py: cy - yTilted * alt * R,
          visible: zTilted >= -0.02
        };
      }

      // Detect active theme
      const isLight = document.documentElement.getAttribute('data-theme') === 'light' ||
                      document.body.classList.contains('theme-light');

      // 0. Ambient backdrop glow (light mode only for soft depth)
      if (isLight) {
        const ambientGlow = ctx.createRadialGradient(cx, cy, R * 0.5, cx, cy, R * 1.35);
        ambientGlow.addColorStop(0, 'rgba(235, 243, 252, 0.65)');
        ambientGlow.addColorStop(0.7, 'rgba(240, 247, 255, 0.2)');
        ambientGlow.addColorStop(1, 'rgba(255, 255, 255, 0)');
        ctx.fillStyle = ambientGlow;
        ctx.beginPath();
        ctx.arc(cx, cy, R * 1.35, 0, Math.PI * 2);
        ctx.fill();
      }

      // 1. Draw Atmospheric Glow Halo
      const halo = ctx.createRadialGradient(cx, cy, R * 0.95, cx, cy, R * 1.15);
      if (isLight) {
        halo.addColorStop(0, 'rgba(56, 189, 248, 0.22)');
        halo.addColorStop(0.4, 'rgba(56, 189, 248, 0.07)');
        halo.addColorStop(1, 'rgba(56, 189, 248, 0)');
      } else {
        halo.addColorStop(0, 'rgba(80, 150, 255, 0.22)');
        halo.addColorStop(0.4, 'rgba(80, 150, 255, 0.08)');
        halo.addColorStop(1, 'rgba(80, 150, 255, 0)');
      }
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(cx, cy, R * 1.15, 0, Math.PI * 2);
      ctx.fill();

      // 2. Draw Globe Base Atmosphere with 3D Radial Lighting
      const baseGrad = ctx.createRadialGradient(
        cx - R * 0.35, cy - R * 0.35, R * 0.1,
        cx, cy, R
      );
      if (isLight) {
        baseGrad.addColorStop(0, '#F5FAFE');
        baseGrad.addColorStop(0.35, '#E6F1FA');
        baseGrad.addColorStop(0.7, '#D2E5F5');
        baseGrad.addColorStop(1, '#BCD6EE');
      } else {
        baseGrad.addColorStop(0, '#132132');
        baseGrad.addColorStop(0.5, '#0c1520');
        baseGrad.addColorStop(0.85, '#080d14');
        baseGrad.addColorStop(1, '#04070a');
      }
      ctx.fillStyle = baseGrad;
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.fill();

      // 3. Draw Graticules (Latitude & Longitude Grid) inside Sphere Clip
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.clip();

      const parallels = [-60, -30, 0, 30, 60];
      parallels.forEach(lat => {
        ctx.beginPath();
        let first = true;
        for (let lon = -180; lon <= 180; lon += 4) {
          const pt = project(lat, lon);
          if (pt.visible) {
            if (first) {
              ctx.moveTo(pt.px, pt.py);
              first = false;
            } else {
              ctx.lineTo(pt.px, pt.py);
            }
          } else {
            first = true;
          }
        }
        if (isLight) {
          ctx.strokeStyle = lat === 0 ? 'rgba(2, 132, 199, 0.35)' : 'rgba(100, 135, 175, 0.18)';
          ctx.lineWidth = lat === 0 ? 1.2 : 0.75;
        } else {
          ctx.strokeStyle = lat === 0 ? 'rgba(100, 180, 255, 0.28)' : 'rgba(70, 115, 160, 0.15)';
          ctx.lineWidth = lat === 0 ? 1.3 : 0.8;
        }
        ctx.stroke();
      });

      for (let lon = -180; lon < 180; lon += 30) {
        ctx.beginPath();
        let first = true;
        for (let lat = -82; lat <= 82; lat += 4) {
          const pt = project(lat, lon);
          if (pt.visible) {
            if (first) {
              ctx.moveTo(pt.px, pt.py);
              first = false;
            } else {
              ctx.lineTo(pt.px, pt.py);
            }
          } else {
            first = true;
          }
        }
        if (isLight) {
          ctx.strokeStyle = lon === 0 ? 'rgba(2, 132, 199, 0.32)' : 'rgba(100, 135, 175, 0.15)';
          ctx.lineWidth = lon === 0 ? 1.2 : 0.75;
        } else {
          ctx.strokeStyle = lon === 0 ? 'rgba(100, 180, 255, 0.24)' : 'rgba(70, 115, 160, 0.13)';
          ctx.lineWidth = lon === 0 ? 1.2 : 0.8;
        }
        ctx.stroke();
      }

      // 4. Draw Continents with Solid Landmass Fill and Illuminated Coastlines
      for (const poly of polylines) {
        const projected = [];
        for (let i = 0; i < poly.length; i++) {
          projected.push(project(poly[i][0], poly[i][1]));
        }

        const n = projected.length;
        if (n < 3) continue;

        // Clip polygon to visible horizon rim
        const clipped = [];
        for (let i = 0; i < n; i++) {
          const p1 = projected[i];
          const p2 = projected[(i + 1) % n];

          if (p1.z >= 0) {
            clipped.push(p1);
            if (p2.z < 0) {
              const t = -p1.z / (p2.z - p1.z);
              const xh = p1.x + t * (p2.x - p1.x);
              const yh = p1.y + t * (p2.y - p1.y);
              const r = Math.hypot(xh, yh) || 1;
              clipped.push({
                px: cx + (xh / r) * R,
                py: cy - (yh / r) * R,
                z: 0
              });
            }
          } else if (p2.z >= 0) {
            const t = -p1.z / (p2.z - p1.z);
            const xh = p1.x + t * (p2.x - p1.x);
            const yh = p1.y + t * (p2.y - p1.y);
            const r = Math.hypot(xh, yh) || 1;
            clipped.push({
              px: cx + (xh / r) * R,
              py: cy - (yh / r) * R,
              z: 0
            });
          }
        }

        if (clipped.length >= 3) {
          ctx.beginPath();
          ctx.moveTo(clipped[0].px, clipped[0].py);
          for (let k = 1; k < clipped.length; k++) {
            ctx.lineTo(clipped[k].px, clipped[k].py);
          }
          ctx.closePath();
          ctx.fillStyle = isLight ? 'rgba(255, 255, 255, 0.90)' : 'rgba(25, 41, 58, 0.88)';
          ctx.fill();
        }

        // Draw illuminated coastlines
        ctx.beginPath();
        let drawing = false;
        for (let i = 0; i < n; i++) {
          const p1 = projected[i];
          const p2 = projected[(i + 1) % n];

          if (p1.z >= 0 && p2.z >= 0) {
            if (!drawing) {
              ctx.moveTo(p1.px, p1.py);
              drawing = true;
            }
            ctx.lineTo(p2.px, p2.py);
          } else if (p1.z >= 0 && p2.z < 0) {
            const t = -p1.z / (p2.z - p1.z);
            const xh = p1.x + t * (p2.x - p1.x);
            const yh = p1.y + t * (p2.y - p1.y);
            const r = Math.hypot(xh, yh) || 1;
            if (!drawing) {
              ctx.moveTo(p1.px, p1.py);
              drawing = true;
            }
            ctx.lineTo(cx + (xh / r) * R, cy - (yh / r) * R);
            drawing = false;
          } else if (p1.z < 0 && p2.z >= 0) {
            const t = -p1.z / (p2.z - p1.z);
            const xh = p1.x + t * (p2.x - p1.x);
            const yh = p1.y + t * (p2.y - p1.y);
            const r = Math.hypot(xh, yh) || 1;
            ctx.moveTo(cx + (xh / r) * R, cy - (yh / r) * R);
            ctx.lineTo(p2.px, p2.py);
            drawing = true;
          } else {
            drawing = false;
          }
        }
        ctx.strokeStyle = isLight ? 'rgba(2, 132, 199, 0.45)' : 'rgba(56, 189, 248, 0.26)';
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }

      // 5. Spherical Depth Overlay (Inner Shadow & Limb Darkening)
      const depthGrad = ctx.createRadialGradient(
        cx - R * 0.35, cy - R * 0.35, R * 0.2,
        cx, cy, R
      );
      if (isLight) {
        depthGrad.addColorStop(0, 'rgba(255, 255, 255, 0.14)');
        depthGrad.addColorStop(0.55, 'rgba(230, 240, 250, 0)');
        depthGrad.addColorStop(0.82, 'rgba(100, 135, 175, 0.16)');
        depthGrad.addColorStop(1, 'rgba(50, 85, 125, 0.36)');
      } else {
        depthGrad.addColorStop(0, 'rgba(0, 0, 0, 0)');
        depthGrad.addColorStop(0.65, 'rgba(4, 8, 14, 0.2)');
        depthGrad.addColorStop(0.9, 'rgba(3, 6, 11, 0.7)');
        depthGrad.addColorStop(1, 'rgba(2, 4, 8, 0.95)');
      }
      ctx.fillStyle = depthGrad;
      ctx.fillRect(cx - R, cy - R, R * 2, R * 2);

      ctx.restore(); // Restore clip

      // 6. Limb Rim Stroke
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.strokeStyle = isLight ? 'rgba(2, 132, 199, 0.45)' : 'rgba(56, 189, 248, 0.4)';
      ctx.lineWidth = 1.5;
      ctx.stroke();

      // 7. Telemetry Arcs & Data Pulse Particles
      const now = Date.now();
      telemetryRoutes.forEach(route => {
        const r1 = state.regionsList.find(r => r.name === route.from);
        const r2 = state.regionsList.find(r => r.name === route.to);
        if (!r1 || !r2) return;

        const phi1 = (r1.lat * Math.PI) / 180, th1 = (r1.lon * Math.PI) / 180;
        const phi2 = (r2.lat * Math.PI) / 180, th2 = (r2.lon * Math.PI) / 180;

        const v1 = [Math.cos(phi1)*Math.sin(th1), Math.sin(phi1), Math.cos(phi1)*Math.cos(th1)];
        const v2 = [Math.cos(phi2)*Math.sin(th2), Math.sin(phi2), Math.cos(phi2)*Math.cos(th2)];

        let dot = v1[0]*v2[0] + v1[1]*v2[1] + v1[2]*v2[2];
        dot = Math.max(-1, Math.min(1, dot));
        const omega = Math.acos(dot);
        if (omega < 0.05) return;
        const sinO = Math.sin(omega);

        // Draw Arc
        ctx.beginPath();
        ctx.setLineDash([3, 4]);
        let drawingArc = false;
        const steps = 24;
        for (let s = 0; s <= steps; s++) {
          const t = s / steps;
          const k1 = Math.sin((1 - t) * omega) / sinO;
          const k2 = Math.sin(t * omega) / sinO;
          const vx = k1 * v1[0] + k2 * v2[0];
          const vy = k1 * v1[1] + k2 * v2[1];
          const vz = k1 * v1[2] + k2 * v2[2];

          const alt = 1.0 + 0.14 * Math.sin(Math.PI * t);
          const pLat = Math.asin(Math.max(-1, Math.min(1, vy))) * 180 / Math.PI;
          const pLon = Math.atan2(vx, vz) * 180 / Math.PI;

          const pt = project(pLat, pLon, alt);
          if (pt.visible) {
            if (!drawingArc) {
              ctx.moveTo(pt.px, pt.py);
              drawingArc = true;
            } else {
              ctx.lineTo(pt.px, pt.py);
            }
          } else {
            drawingArc = false;
          }
        }
        ctx.strokeStyle = isLight ? 'rgba(2, 132, 199, 0.45)' : 'rgba(56, 189, 248, 0.32)';
        ctx.lineWidth = 1.2;
        ctx.stroke();
        ctx.setLineDash([]);

        // Animated Traveling Packet
        const packetT = ((now * route.speed + route.offset) % 1.0);
        const pk1 = Math.sin((1 - packetT) * omega) / sinO;
        const pk2 = Math.sin(packetT * omega) / sinO;
        const pkvx = pk1 * v1[0] + pk2 * v2[0];
        const pkvy = pk1 * v1[1] + pk2 * v2[1];
        const pkvz = pk1 * v1[2] + pk2 * v2[2];

        const pkAlt = 1.0 + 0.14 * Math.sin(Math.PI * packetT);
        const pkLat = Math.asin(Math.max(-1, Math.min(1, pkvy))) * 180 / Math.PI;
        const pkLon = Math.atan2(pkvx, pkvz) * 180 / Math.PI;

        const pkPt = project(pkLat, pkLon, pkAlt);
        if (pkPt.visible) {
          ctx.beginPath();
          ctx.arc(pkPt.px, pkPt.py, 2.5, 0, Math.PI * 2);
          ctx.fillStyle = isLight ? '#0284C7' : '#38BDF8';
          ctx.fill();

          ctx.beginPath();
          ctx.arc(pkPt.px, pkPt.py, 6, 0, Math.PI * 2);
          ctx.fillStyle = isLight ? 'rgba(2, 132, 199, 0.24)' : 'rgba(56, 189, 248, 0.22)';
          ctx.fill();
        }
      });

      // 8. Draw Region Pins & Beacons with hit-detection coordinates
      visiblePins = [];
      const pulseT = (now % 1800) / 1800;
      const pulseR = 7 + pulseT * 12;
      const pulseAlpha = (1 - pulseT) * 0.7;

      state.regionsList.forEach(r => {
        const pt = project(r.lat, r.lon);
        if (pt.visible) {
          visiblePins.push({ region: r, px: pt.px, py: pt.py });

          const isCrit = r.worst_severity === 'CRITICAL';
          const isSelected = state.regionFilter === r.name;
          const isHovered = hoveredPin && hoveredPin.name === r.name;
          const pinColor = isCrit ? '#EF4444' : (isLight ? '#D97706' : '#F59E0B');

          // Selection / Hover Aura
          if (isSelected || isHovered) {
            ctx.beginPath();
            ctx.arc(pt.px, pt.py, 16, 0, Math.PI * 2);
            if (isLight) {
              ctx.fillStyle = isSelected ? 'rgba(2, 132, 199, 0.16)' : 'rgba(15, 23, 42, 0.08)';
              ctx.fill();
              ctx.strokeStyle = isSelected ? '#0284C7' : '#64748B';
            } else {
              ctx.fillStyle = isSelected ? 'rgba(56, 189, 248, 0.22)' : 'rgba(255, 255, 255, 0.12)';
              ctx.fill();
              ctx.strokeStyle = isSelected ? '#38BDF8' : '#FFFFFF';
            }
            ctx.lineWidth = 1.5;
            ctx.stroke();
          }

          // Pulsing halo
          ctx.beginPath();
          ctx.arc(pt.px, pt.py, pulseR, 0, Math.PI * 2);
          if (isLight) {
            ctx.strokeStyle = isCrit ? `rgba(239, 68, 68, ${pulseAlpha})` : `rgba(217, 119, 6, ${pulseAlpha})`;
          } else {
            ctx.strokeStyle = isCrit ? `rgba(239, 68, 68, ${pulseAlpha})` : `rgba(245, 158, 11, ${pulseAlpha})`;
          }
          ctx.lineWidth = 1.2;
          ctx.stroke();

          // Center pin
          ctx.beginPath();
          ctx.arc(pt.px, pt.py, isHovered ? 6 : 5, 0, Math.PI * 2);
          ctx.fillStyle = pinColor;
          ctx.fill();
          ctx.strokeStyle = '#FFFFFF';
          ctx.lineWidth = 1.2;
          ctx.stroke();

          // High-contrast Pill Label
          const labelText = `${r.name.split(' ')[0]} (${r.count})`;
          ctx.font = isHovered ? 'bold 11px -apple-system, sans-serif' : '10px -apple-system, sans-serif';
          const textWidth = ctx.measureText(labelText).width;

          if (isLight) {
            ctx.fillStyle = isSelected ? '#0F172A' : 'rgba(255, 255, 255, 0.96)';
            ctx.beginPath();
            if (ctx.roundRect) {
              ctx.roundRect(pt.px + 10, pt.py - 10, textWidth + 8, 18, 4);
            } else {
              ctx.rect(pt.px + 10, pt.py - 10, textWidth + 8, 18);
            }
            ctx.fill();
            ctx.strokeStyle = isSelected ? '#0284C7' : 'rgba(15, 23, 42, 0.22)';
            ctx.lineWidth = 1;
            ctx.stroke();

            ctx.fillStyle = isSelected ? '#38BDF8' : '#0F172A';
            ctx.fillText(labelText, pt.px + 14, pt.py + 3);
          } else {
            ctx.fillStyle = isSelected ? 'rgba(14, 20, 28, 0.96)' : 'rgba(10, 14, 20, 0.9)';
            ctx.beginPath();
            if (ctx.roundRect) {
              ctx.roundRect(pt.px + 10, pt.py - 10, textWidth + 8, 18, 4);
            } else {
              ctx.rect(pt.px + 10, pt.py - 10, textWidth + 8, 18);
            }
            ctx.fill();
            ctx.strokeStyle = isSelected ? '#38BDF8' : 'rgba(255, 255, 255, 0.15)';
            ctx.lineWidth = 1;
            ctx.stroke();

            ctx.fillStyle = isSelected ? '#38BDF8' : '#E8EEF5';
            ctx.fillText(labelText, pt.px + 14, pt.py + 3);
          }
        }
      });

      globeAnimId = requestAnimationFrame(render);
    };

    globeAnimId = requestAnimationFrame(render);
  }

  // ─── 15. TELEMETRY OSCILLOSCOPE (DYNAMIC WAVEFORM) ───
  function initOscilloscope() {
    const canvas = document.getElementById('telemetry-stream-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let phase = 0;
    let animId;

    const render = () => {
      const w = canvas.width;
      const h = canvas.height;
      ctx.clearRect(0, 0, w, h);

      const isLight = document.documentElement.getAttribute('data-theme') === 'light' ||
                      document.body.classList.contains('theme-light');

      // 1. Technical Coordinate Reticle Grid
      ctx.strokeStyle = isLight ? 'rgba(15, 23, 42, 0.06)' : 'rgba(255, 255, 255, 0.03)';
      ctx.lineWidth = 1;
      const gridStep = 18;
      for (let x = gridStep; x < w; x += gridStep) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, h);
        ctx.stroke();
      }
      for (let y = gridStep; y < h; y += gridStep) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(w, y);
        ctx.stroke();
      }

      // 2. Calibrated zero baseline with hash ticks
      ctx.strokeStyle = isLight ? 'rgba(2, 132, 199, 0.22)' : 'rgba(56, 189, 248, 0.16)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(0, h * 0.72);
      ctx.lineTo(w, h * 0.72);
      ctx.stroke();

      // 3. Oscilloscope Waveform (Tactical Cyan Phosphor Trace)
      const points = 72;
      const dx = w / points;
      const baseline = h * 0.72;

      // Glow pass
      ctx.strokeStyle = isLight ? 'rgba(2, 132, 199, 0.20)' : 'rgba(56, 189, 248, 0.22)';
      ctx.lineWidth = 3.5;
      ctx.beginPath();
      for (let i = 0; i <= points; i++) {
        const x = i * dx;
        const pulse = Math.exp(-Math.pow((i - (phase % (points + 20))), 2) / 28);
        const harmonic = 0.06 * Math.sin(i * 0.45 + phase * 0.12);
        const y = baseline - pulse * (h * 0.46) + harmonic * (h * 0.1);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();

      // Sharp core trace
      ctx.strokeStyle = isLight ? '#0284C7' : '#38BDF8';
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      for (let i = 0; i <= points; i++) {
        const x = i * dx;
        const pulse = Math.exp(-Math.pow((i - (phase % (points + 20))), 2) / 28);
        const harmonic = 0.06 * Math.sin(i * 0.45 + phase * 0.12);
        const y = baseline - pulse * (h * 0.46) + harmonic * (h * 0.1);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();

      phase += 0.35;
      animId = requestAnimationFrame(render);
    };

    render();
  }

  // ─── 16. GLOBAL SHORTCUTS & EVENT LISTENERS ───
  function setupGlobalEvents() {
    // Navigation items
    document.querySelectorAll('.v2-nav-item').forEach(btn => {
      btn.addEventListener('click', () => {
        const tab = btn.getAttribute('data-tab');
        switchTab(tab);
      });
    });

    // Top actions
    if (DOM.btnReset) DOM.btnReset.addEventListener('click', handleResetData);

    // Theme Switcher (Dark / Light)
    if (DOM.themeToggle) {
      DOM.themeToggle.addEventListener('click', () => {
        if (typeof window.syncTheme === 'function') {
          // Handled centrally by index.html unified theme controller
          return;
        }
        const isCurrentlyLight = document.body.classList.contains('theme-light') ||
                                 document.documentElement.getAttribute('data-theme') === 'light';
        state.theme = isCurrentlyLight ? 'dark' : 'light';
        document.documentElement.setAttribute('data-theme', state.theme);
        localStorage.setItem('secpatch_theme', state.theme);
        if (state.theme === 'light') {
          document.body.classList.add('theme-light');
          document.body.classList.remove('theme-dark');
          DOM.themeToggle.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg> <span>Switch Theme</span>';
        } else {
          document.body.classList.add('theme-dark');
          document.body.classList.remove('theme-light');
          DOM.themeToggle.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/></svg> <span>Switch Theme</span>';
        }
      });
    }

    // Bulk actions
    const bulkIsolateBtn = document.getElementById('btn-bulk-isolate');
    if (bulkIsolateBtn) {
      bulkIsolateBtn.addEventListener('click', () => {
        state.selectedAssetIds.forEach(id => {
          const a = state.assetsList.find(x => x.id === id);
          if (a) a.is_isolated = true;
        });
        addSimLog(`BULK CONTAINMENT: ${state.selectedAssetIds.size} hosts isolated.`);
        showToast(`Bulk containment activated for ${state.selectedAssetIds.size} hosts.`);
        state.selectedAssetIds.clear();
        renderApp();
      });
    }

    // Command Palette Hotkey (Cmd/Ctrl + K)
    window.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (state.commandPaletteOpen) closeCommandPalette();
        else openCommandPalette();
      }
      if (e.key === 'Escape') {
        if (state.commandPaletteOpen) closeCommandPalette();
        if (state.activeDrawer) closeDrawer();
      }
    });

    if (DOM.paletteBackdrop) {
      DOM.paletteBackdrop.addEventListener('click', (e) => {
        if (e.target === DOM.paletteBackdrop) closeCommandPalette();
      });
    }

    if (DOM.paletteInput) {
      DOM.paletteInput.addEventListener('input', (e) => {
        renderPaletteResults(e.target.value);
      });
    }

    if (DOM.drawerBackdrop) {
      DOM.drawerBackdrop.addEventListener('click', closeDrawer);
    }
  }

  // ─── 17. INITIAL BOOTSTRAP ───
  function init() {
    recalculateMetrics();
    setupGlobalEvents();
    renderApp();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

})();
