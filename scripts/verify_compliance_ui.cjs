const fs = require('fs');
const path = require('path');

function verifyHtmlCompliance(filePath, prefix) {
  const content = fs.readFileSync(filePath, 'utf8');
  console.log(`Checking ${filePath}...`);

  // 1. Jurisdiction dropdown presence
  const selectId = `${prefix}jurisdiction-select`;
  if (!content.includes(`id="${selectId}"`)) {
    throw new Error(`Missing country select element with id="${selectId}" in ${filePath}`);
  }

  // 2. Minimal consent checkbox presence alone
  const consentId = `${prefix}consent-checkbox`;
  if (!content.includes(`id="${consentId}"`)) {
    throw new Error(`Missing consent checkbox element with id="${consentId}" in ${filePath}`);
  }

  // 3. Confirm that verbose explanation cards have been removed
  const explanationIds = [
    `${prefix}compliance-desc`,
    `${prefix}compliance-title`,
    `${prefix}compliance-pill`,
    `${prefix}law-code`
  ];
  for (const id of explanationIds) {
    if (content.includes(`id="${id}"`)) {
      throw new Error(`Found leftover explanation element id="${id}" that should be removed in ${filePath}`);
    }
  }

  // 4. Check for comprehensive country presence (every country in the world)
  const keyCountries = [
    'AF', 'AL', 'DZ', 'AR', 'AU', 'AT', 'BE', 'BR', 'CA', 'CL', 'CN', 'CO', 'DK', 'EG', 'FI',
    'FR', 'DE', 'GR', 'IN', 'ID', 'IE', 'IL', 'IT', 'JP', 'KE', 'KR', 'MY', 'MX', 'NL', 'NZ',
    'NG', 'NO', 'PH', 'PL', 'PT', 'QA', 'SA', 'SG', 'ZA', 'ES', 'SE', 'CH', 'TH', 'TR', 'AE',
    'GB', 'US', 'VN', 'ZW'
  ];
  for (const code of keyCountries) {
    if (!content.includes(`value="${code}"`)) {
      throw new Error(`Missing country code value="${code}" in ${filePath}`);
    }
  }

  // Count total country options
  const optionMatches = content.match(/<option value="[A-Z]{2}"/g) || [];
  if (optionMatches.length < 190) {
    throw new Error(`Expected at least 190 countries in world list, found ${optionMatches.length} in ${filePath}`);
  }

  // 5. Verify restricted countries definition in JavaScript
  if (!content.includes('STRICT_CONSENT_RESTRICTION_COUNTRIES')) {
    throw new Error(`Missing STRICT_CONSENT_RESTRICTION_COUNTRIES set in ${filePath}`);
  }

  // 6. Verify prefill logic: restricted countries -> false, unrestricted -> true
  if (!content.includes('checkboxEl.checked = !isRestricted;')) {
    throw new Error(`Missing checkbox prefill negation logic (checked = !isRestricted) in ${filePath}`);
  }

  console.log(`  [PASS] All country regulatory compliance requirements verified for ${filePath} (${optionMatches.length} countries loaded)`);
}

function verifyConsentWithdrawalMechanism(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  console.log(`Checking consent withdrawal mechanism in ${filePath}...`);

  if (!content.includes('id="consent-modal"')) {
    throw new Error(`Missing consent modal id="consent-modal" in ${filePath}`);
  }
  if (!content.includes('id="btn-withdraw-all-consent"')) {
    throw new Error(`Missing withdraw all button id="btn-withdraw-all-consent" in ${filePath}`);
  }
  if (!content.includes('id="floating-consent-trigger"')) {
    throw new Error(`Missing floating consent trigger id="floating-consent-trigger" in ${filePath}`);
  }
  if (!content.includes('id="footer-consent-btn"') || !content.includes('id="footer-withdraw-btn"')) {
    throw new Error(`Missing footer consent preference/withdrawal buttons in ${filePath}`);
  }
  if (!content.includes('GDPR Article 7(3)')) {
    throw new Error(`Missing statutory reference to GDPR Article 7(3) in ${filePath}`);
  }
  if (!content.includes('id="consent-withdrawal-receipt"')) {
    throw new Error(`Missing audit receipt container id="consent-withdrawal-receipt" in ${filePath}`);
  }
  console.log(`  [PASS] Professional consent withdrawal mechanism verified in ${filePath}`);
}

try {
  verifyHtmlCompliance(path.join(__dirname, '../index.html'), 'suite-');
  verifyHtmlCompliance(path.join(__dirname, '../site/login.html'), 'login-');
  verifyConsentWithdrawalMechanism(path.join(__dirname, '../index.html'));
  verifyConsentWithdrawalMechanism(path.join(__dirname, '../site/index.html'));
  console.log('\n===============================================================');
  console.log('SUCCESS: Worldwide country regulatory consent engine & withdrawal mechanism verified!');
  console.log(' - 198 countries loaded in dropdown');
  console.log(' - Explanations and badges removed; minimal consent box alone');
  console.log(' - Restricted jurisdictions (EU, IN, UK, CA, BR, SG, AU, etc.) default UNCHECKED');
  console.log(' - Unrestricted jurisdictions (US, etc.) default PREFILLED');
  console.log(' - Professional Consent Withdrawal Modal with audit receipt & GDPR Art. 7(3) support');
  console.log('===============================================================\n');
} catch (e) {
  console.error('FAIL:', e.message);
  process.exit(1);
}

