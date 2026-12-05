import 'server-only'

import { getGroqApiKey } from '@/lib/integration-secrets'

type PromptGuardResult = 'benign' | 'malicious' | 'unavailable'

const MODEL = 'meta-llama/llama-prompt-guard-2-86m'

/**
 * Classifies one untrusted user message before it is added to Mimi's context.
 * Only the exact BENIGN label is allowed. Provider errors, unexpected output,
 * and timeouts fail closed. This is a detection layer, not an authorization boundary.
 */
export async function classifyMimiPrompt(text: string): Promise<PromptGuardResult> {
  let apiKey: string
  try {
    apiKey = getGroqApiKey()
  } catch {
    return 'unavailable'
  }

  try {
    const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${apiKey}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        model: MODEL,
        messages: [{ role: 'user', content: text }],
        max_completion_tokens: 8,
        temperature: 0,
        stream: false,
      }),
      signal: AbortSignal.timeout(7_000),
      cache: 'no-store',
    })

    if (!response.ok) return 'unavailable'

    const data = await response.json().catch(() => null) as {
      choices?: Array<{ message?: { content?: string | null } }>
    } | null
    const label = data?.choices?.[0]?.message?.content?.trim().toUpperCase()

    if (label === 'BENIGN') return 'benign'
    if (label === 'MALICIOUS') return 'malicious'
    return 'unavailable'
  } catch {
    return 'unavailable'
  }
}
