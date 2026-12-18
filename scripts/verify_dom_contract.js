/**
 * SecPatch Sentinel - DOM Contract Verification Script (ESM & Node Compatible)
 * Validates that all required structural IDs, data attributes, and selectors
 * defined in the Phase 0 DOM Contract are present in the target HTML/DOM structure.
 * 
 * Usage: node scripts/verify_dom_contract.js [optional_path_to_html]
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Contract definition: essential selectors and elements that must persist across phases
export const DOM_CONTRACT = [
  // 1. Root Shell & Global Controls
  { selector: '#root, #app-root, #app-shell', description: 'Application Root Container', required: true },
  { selector: '#theme-toggle', description: 'Dark / Light Theme Switcher', required: true },
  { selector: '#btn-reset-data', description: 'Header Secondary Action: Reset Sandbox', required: true },

  // 2. Navigation Tabs
  { selector: '[data-tab="overview"], #nav-overview', description: 'Nav Tab: Overview', required: true },
  { selector: '[data-tab="endpoints"], #nav-endpoints', description: 'Nav Tab: Endpoints', required: true },
  { selector: '[data-tab="advisories"], #nav-advisories', description: 'Nav Tab: Advisories', required: true },
  { selector: '[data-tab="deployments"], #nav-deployments', description: 'Nav Tab: Deployments', required: true },
  { selector: '[data-tab="simulator"], #nav-simulator', description: 'Nav Tab: Simulator', required: true },
  { selector: '[data-tab="audit"], #nav-audit', description: 'Nav Tab: Audit', required: true },

  // 3. Overview Page Metrics & Posture Hero
  { selector: '#compliance-score, [data-metric="compliance_percentage"]', description: 'Compliance Grade / Score Indicator', required: true },
  { selector: '#overview-compliance-gauge, #compliance-donut-svg', description: 'Compliance Animated Ring / Donut Hero', required: true },
  { selector: '#kpi-critical-findings, [data-metric="critical_unpatched"]', description: 'KPI Card: Critical Findings', required: true },
  { selector: '#kpi-high-findings, [data-metric="high_unpatched"]', description: 'KPI Card: High Severity Findings', required: true },
  { selector: '#kpi-overdue-sla, [data-metric="overdue_critical_count"]', description: 'KPI Card: Overdue SLAs', required: true },
  { selector: '#vulnerability-severity-chart', description: 'Vulnerability Breakdown by Severity Bars', required: true },
  { selector: '#telemetry-stream-canvas', description: 'Deployment Network Telemetry Oscilloscope Canvas', required: true },
  { selector: '#priority-action-queue', description: 'Priority Action Queue Container', required: true },

  // 4. Endpoints Page
  { selector: '#endpoint-search-input', description: 'Endpoint Hostname/IP Search Input', required: true },
  { selector: '#endpoint-group-filter', description: 'Endpoint Asset Group Filter Dropdown', required: true },
  { selector: '#globe-canvas', description: '3D Interactive Geographical Globe Canvas', required: true },
  { selector: '#regions-list-container', description: 'Geographical Regions Breakdown Cards', required: true },
  { selector: '#endpoints-table', description: 'Endpoints Data Table', required: true },

  // 5. Advisories Page
  { selector: '#advisories-table', description: 'Advisories / CVEs Catalog Table', required: true },

  // 6. Deployments Page
  { selector: '#deployments-list, #active-campaigns-container', description: 'Active Deployment Campaigns View', required: true },

  // 7. Simulator Page
  { selector: '#btn-sim-sweep', description: 'Simulator Action: Run Fleet Sweep', required: true },
  { selector: '#btn-sim-isolate', description: 'Simulator Action: Quarantine Host', required: true },
  { selector: '#btn-sim-remediate', description: 'Simulator Action: Rapid Remediation', required: true },
  { selector: '#sim-kernel-terminal', description: 'Simulation Kernel Live Output Terminal', required: true },

  // 8. Audit Log Page
  { selector: '#audit-table', description: 'Audit Trail Events Table', required: true }
];

export function verifyDomContract(targetFile) {
  console.log('===============================================================');
  console.log('  SecPatch Sentinel : DOM Contract Verification Runner');
  console.log(`  Target Source: ${targetFile}`);
  console.log('===============================================================\n');

  if (!fs.existsSync(targetFile)) {
    console.error(`[ERROR] Target file not found: ${targetFile}`);
    process.exit(1);
  }

  // Read target file + any referenced local scripts
  let content = fs.readFileSync(targetFile, 'utf8');
  const dir = path.dirname(targetFile);

  // Find all <script src="..."> tags
  const scriptMatches = content.matchAll(/<script[^>]+src=["']([^"']+)["']/gi);
  for (const m of scriptMatches) {
    const relPath = m[1].split('?')[0].split('#')[0];
    const scriptPath = path.resolve(dir, relPath);
    if (fs.existsSync(scriptPath)) {
      content += '\n' + fs.readFileSync(scriptPath, 'utf8');
    }
  }

  let passed = 0;
  let failed = 0;
  const missingSelectors = [];

  for (const item of DOM_CONTRACT) {
    const selectorParts = item.selector.split(',').map(s => s.trim());
    let found = false;

    for (const part of selectorParts) {
      if (part.startsWith('#')) {
        const id = part.slice(1);
        // Match id="xyz" or id='xyz' or id: "xyz" or getElementById('xyz')
        const regex = new RegExp(`(?:id=["']${id}["']|getElementById\\(["']${id}["']\\)|#${id}\\b)`, 'i');
        if (regex.test(content)) {
          found = true;
          break;
        }
      } else if (part.startsWith('[data-')) {
        // Match [data-key="val"] or data-key="val"
        const dataMatch = part.match(/\[(data-[a-z0-9-_]+)(?:=["']([^"']+)["'])?\]/i);
        if (dataMatch) {
          const attr = dataMatch[1];
          const val = dataMatch[2];
          const regex = val
            ? new RegExp(`${attr}=["']${val}["']`, 'i')
            : new RegExp(`${attr}(?:=|>|\\s)`, 'i');
          if (regex.test(content)) {
            found = true;
            break;
          }
        }
      } else if (part.startsWith('.')) {
        const className = part.slice(1);
        const regex = new RegExp(`(?:class=["'][^"']*\\b${className}\\b[^"']*["']|\\.${className}\\b)`, 'i');
        if (regex.test(content)) {
          found = true;
          break;
        }
      }
    }

    if (found) {
      console.log(`  [PASS] ${item.description.padEnd(46)} -> Found (${item.selector})`);
      passed++;
    } else {
      console.log(`  [FAIL] ${item.description.padEnd(46)} -> MISSING (${item.selector})`);
      failed++;
      missingSelectors.push(item);
    }
  }

  console.log('\n---------------------------------------------------------------');
  console.log(`Verification Summary: ${passed} Passed, ${failed} Failed out of ${DOM_CONTRACT.length} checks`);
  console.log('---------------------------------------------------------------');

  return { passed, failed, total: DOM_CONTRACT.length, missingSelectors };
}

const target = process.argv[2] || path.join(__dirname, '..', 'ui-v2', 'dashboard.html');
const results = verifyDomContract(target);

if (results.failed > 0) {
  process.exit(1);
} else {
  process.exit(0);
}
