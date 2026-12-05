import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

const repoRoot = execFileSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' }).trim()
const files = execFileSync('git', ['-C', repoRoot, 'ls-files', '--full-name', '-z'], { encoding: 'utf8' })
  .split('\0')
  .filter(Boolean)

const violations = []
const isAppSource = (file) => file.startsWith('slotwise/src/') && /\.(?:[cm]?[jt]sx?)$/.test(file)
const envFiles = files.filter((file) =>
  /(?:^|\/)\.env(?:\..*)?$/.test(file) && !/(?:^|\/)\.env\.example$/.test(file)
)
for (const file of envFiles) violations.push(`Tracked environment/secret file: ${file}`)

const sourceFiles = files.filter(isAppSource)
const textFiles = files.filter((file) =>
  /\.(?:[cm]?[jt]sx?|mjs|json|ya?ml|md|example|sql|toml|ini|conf|sh|css|html|xml|txt)$/.test(file) ||
  /(?:^|\/)\.env\.example$/.test(file)
)

if (sourceFiles.length === 0) violations.push('No application source files were discovered; refusing to report a false green result.')
if (textFiles.length === 0) violations.push('No tracked text/configuration files were discovered; refusing to report a false green result.')

const secretPatterns = [
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b/i,
  /\bwhsec_[A-Za-z0-9]{12,}\b/i,
  /\bgsk_[A-Za-z0-9_-]{12,}\b/i,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/i,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/i,
  /\bshp(?:at|ca|pa|ss|rt)_[A-Za-z0-9_-]{12,}\b/i,
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/i,
  /\bnpm_[A-Za-z0-9]{20,}\b/i,
  /\bGOCSPX-[A-Za-z0-9_-]{12,}\b/,
  /\bsk-ant-[A-Za-z0-9_-]{12,}\b/i,
  /\bSG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\bsb_secret_[A-Za-z0-9_-]{12,}\b/i,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
]
const hardcodedSecretAssignment = /\b(?:[A-Z0-9_]*(?:API_KEY|API_SECRET|ACCESS_TOKEN|REFRESH_TOKEN|WEBHOOK_SECRET|PRIVATE_KEY|SECRET_KEY|AUTH_TOKEN))\b\s*[:=]\s*(['"])[^'"]{12,}\1/

// Disallow direct runtime logging in application source. This intentionally checks
// call sites rather than every occurrence of the word "console" in comments/text.
const unsafeOutput = /\b(?:console\s*\.\s*(?:log|info|warn|error|debug|trace)|logger\s*\.\s*(?:log|info|warn|error|debug|trace)|process\s*\.\s*(?:stdout|stderr)\s*\.\s*write|util\s*\.\s*debuglog)\s*\(/
const publicSecretEnv = /\bNEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|TOKEN|PRIVATE|SERVICE_ROLE|WEBHOOK|API_KEY)\b/i
const serverOnlyCapability = /\b(?:createAdmin|getSupabaseSecretKey|getStripeSecretKey|getStripeWebhookSecret|getShopifyApiSecret|getShopifyTokenEncryptionKey|getGroqApiKey|getTurnstileSecretKey)\b/

for (const file of textFiles) {
  const content = readFileSync(resolve(repoRoot, file), 'utf8')
  if (isAppSource(file) && /^\s*['"]use client['"]/m.test(content) && serverOnlyCapability.test(content)) {
    violations.push(`${file}: client component references a server-only capability`)
  }
  const lines = content.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (isAppSource(file) && unsafeOutput.test(line)) violations.push(`${file}:${i + 1}: direct runtime logging is prohibited`)
    if (publicSecretEnv.test(line)) violations.push(`${file}:${i + 1}: secret-like variable must never use NEXT_PUBLIC_`)
    if (secretPatterns.some((pattern) => pattern.test(line)) || hardcodedSecretAssignment.test(line)) {
      violations.push(`${file}:${i + 1}: possible hard-coded credential detected`)
    }
  }
}

if (violations.length) {
  process.stderr.write('Security audit failed. Review the listed file/line references; secret values are never printed.\n')
  for (const violation of violations) process.stderr.write(`- ${violation}\n`)
  process.exit(1)
}

process.stdout.write(`Security source audit passed: ${sourceFiles.length} application files and ${textFiles.length} tracked text/config files scanned; no tracked env files, credential literals, or unsafe runtime logging found.\n`)
