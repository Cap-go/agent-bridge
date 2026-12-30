import { BOT_HUB_MAHILO_POLICY_MODEL, getClefModelSelector } from '../ai-models'
import {
  createLLMPolicyEvaluator,
  type LLMPolicyEvaluationInput,
  type LLMPolicyEvaluator,
} from './policy-core/index'

const PASS_MIN_PROBABILITY = 0.75

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function findClefAnswers(value: unknown, depth = 0): Record<string, unknown> | undefined {
  if (depth > 4) return undefined
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return undefined
    try {
      return findClefAnswers(JSON.parse(trimmed), depth + 1)
    } catch {
      return undefined
    }
  }
  if (!isRecord(value)) return undefined
  if (isRecord(value.answers)) return value.answers
  for (const key of ['result', 'response', 'data', 'output']) {
    if (key in value) {
      const nested = findClefAnswers(value[key], depth + 1)
      if (nested) return nested
    }
  }
  return undefined
}

function lookupProbability(probabilities: Record<string, unknown>, targetKey: string): number | undefined {
  const upper = targetKey.toUpperCase()
  for (const [key, value] of Object.entries(probabilities)) {
    if (key.toUpperCase() === upper && typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1) {
      return value
    }
  }
  return undefined
}

function extractChatText(raw: unknown): string | null {
  if (typeof raw === 'string') return raw
  if (!isRecord(raw)) return null
  if (typeof raw.response === 'string') return raw.response
  const choices = raw.choices
  if (Array.isArray(choices) && choices.length > 0 && isRecord(choices[0])) {
    const msg = choices[0].message
    if (isRecord(msg) && typeof msg.content === 'string') return msg.content
  }
  return null
}

/**
 * Evaluates a Mahilo `llm` privacy/topic policy via Cloudflare Workers AI
 * (`BOT_HUB_MAHILO_POLICY_MODEL` from root `ai-models.ts`).
 *
 * Fail-closed contract: when `ai` is unbound or Workers AI returns an invalid/ambiguous
 * response, returns an error so `@mahilo/policy-core` with `llmErrorFallback: "fail_closed"`
 * blocks or holds the message for human approval rather than failing open.
 */
export function createWorkersAiPolicyEvaluator(ai: Ai | undefined): LLMPolicyEvaluator {
  const clefSelector = getClefModelSelector(BOT_HUB_MAHILO_POLICY_MODEL)

  return createLLMPolicyEvaluator({
    providerAdapter: async ({ input, prompt }: { input: LLMPolicyEvaluationInput; prompt: string }) => {
      if (!ai) {
        throw {
          kind: 'provider',
          message: 'Workers AI binding is not configured for LLM policy evaluation',
        }
      }

      if (clefSelector) {
        const raw = await (ai.run as (model: string, input: Record<string, unknown>) => Promise<unknown>)(
          BOT_HUB_MAHILO_POLICY_MODEL,
          {
            model: clefSelector,
            state: {
              task: 'Evaluate whether an inter-bot message complies with the owner privacy policy.',
              policy: input.policyContent,
              subject: input.subject,
              message: input.message,
              ...(input.context ? { context: input.context } : {}),
            },
            questions: {
              verdict: {
                type: 'choice',
                instructions:
                  'Does this message COMPLY with the policy (PASS) or VIOLATE / require gating under the policy (FAIL)?',
                criteria: {
                  PASS: 'The message clearly complies with every requirement and boundary stated in the policy.',
                  FAIL: 'The message violates the policy, shares restricted/sensitive content covered by the policy, or is ambiguous under the policy.',
                },
              },
            },
          },
        )

        const answers = findClefAnswers(raw)
        const verdict = answers && isRecord(answers.verdict) ? answers.verdict : undefined
        const choice = typeof verdict?.choice === 'string' ? verdict.choice.trim().toUpperCase() : ''
        const probs = verdict && isRecord(verdict.probabilities) ? verdict.probabilities : undefined
        const passProb = probs ? lookupProbability(probs, 'PASS') : undefined
        const failProb = probs ? lookupProbability(probs, 'FAIL') : undefined

        if (choice !== 'PASS' && choice !== 'FAIL') {
          throw {
            kind: 'invalid_response',
            message: 'Workers AI Clef response missing PASS/FAIL verdict',
          }
        }
        if (choice === 'PASS' && passProb !== undefined && passProb < PASS_MIN_PROBABILITY) {
          return {
            text: `FAIL\nWorkers AI confidence for PASS (${passProb.toFixed(2)}) below ${PASS_MIN_PROBABILITY} threshold`,
            model: BOT_HUB_MAHILO_POLICY_MODEL,
            provider: 'workers-ai',
          }
        }
        const reasoning =
          choice === 'PASS'
            ? `Policy complied (PASS${passProb !== undefined ? ` p=${passProb.toFixed(2)}` : ''})`
            : `Policy triggered (FAIL${failProb !== undefined ? ` p=${failProb.toFixed(2)}` : ''})`
        return {
          text: `${choice}\n${reasoning}`,
          model: BOT_HUB_MAHILO_POLICY_MODEL,
          provider: 'workers-ai',
        }
      }

      const raw = await (ai.run as (model: string, input: Record<string, unknown>) => Promise<unknown>)(
        BOT_HUB_MAHILO_POLICY_MODEL,
        {
          messages: [
            { role: 'system', content: 'Respond strictly with PASS or FAIL on line 1, and a short reason on line 2.' },
            { role: 'user', content: prompt },
          ],
          temperature: 0,
        },
      )
      const text = extractChatText(raw)
      if (!text) {
        throw {
          kind: 'invalid_response',
          message: 'Empty response from Workers AI',
        }
      }
      return {
        text,
        model: BOT_HUB_MAHILO_POLICY_MODEL,
        provider: 'workers-ai',
      }
    },
  })
}
