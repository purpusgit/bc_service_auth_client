/**
 * Organisation membership asked of service_orbit_orgs (specs auth-middleware/org-membership-check-spec.md rev 4, M3 and M4;
 * CLOSE-A2-AUTH-A01 #23). Additive only (Rule 66): a two-argument predicate that answers a boolean keeps working unchanged.
 *
 * Orgs is the one place that knows who belongs to an organisation. Its existing route `GET /client/org-membership`
 * answers for the caller only, from the caller's own token and organisation headers, so a person can only ever ask about
 * themselves. This file is the ready-made predicate that asks it, and the one decision both adapters make from the answer.
 */
import { TtlCache } from './cache';

/** What a predicate is given besides the principal and the organisation. Never the request (see ResolverContext). */
export interface MembershipContext {
  /** The verified bearer token, without "Bearer ". A live credential: forward it to orgs only, never log it. */
  bearerToken: string;
  /** `x-org-identifier` as sent, or null when absent, blank or the install placeholder. */
  orgIdentifier: string | null;
  /** `x-flavor-code` as sent, or null. */
  flavorCode: string | null;
}

export type MembershipRefusal = 'ORG_SCOPE_MISMATCH' | 'not_a_member_of_organisation' | 'organisation_required' | 'invalid_token';

/** The richer answer (M4). `standing` is member or admin; `isMember` alone is what a members-only route needs. */
export interface MembershipVerdict {
  standing: boolean;
  isMember: boolean;
  /** The organisation orgs resolved. The handler reads this one and nothing else. */
  orgIdfr: number | null;
  /** Why not, when `standing` is false. */
  refusal: MembershipRefusal | null;
}

/** The value the apps send in `x-org-identifier` before an organisation is chosen. It names nothing. */
export const PLACEHOLDER_ORG_IDENTIFIER = 'something';

export function realOrgIdentifier(raw: string | string[] | undefined): string | null {
  const value = (Array.isArray(raw) ? raw[0] : raw)?.trim() ?? '';
  return value !== '' && value !== PLACEHOLDER_ORG_IDENTIFIER ? value : null;
}

/** A boolean answer, from an existing predicate, read as a verdict. */
export function toVerdict(answer: boolean | MembershipVerdict): MembershipVerdict {
  if (typeof answer === 'object' && answer !== null) return answer;
  // Boolean(), as before: a JS predicate answering 1 or a non-empty string kept getting through.
  const yes = Boolean(answer);
  return { standing: yes, isMember: yes, orgIdfr: null, refusal: yes ? null : 'not_a_member_of_organisation' };
}

export interface OrgMembershipOptions {
  /** Admins who are not members are refused (standing is `isMember` alone). */
  membersOnly?: boolean;
  /**
   * The organisation when it comes from the path, query or body. Its value is what is sent to orgs as `x-org-id`, so the
   * check and the read are about the same organisation. Return null to fall back to the `x-org-id` header.
   */
  orgFrom?: (req: never) => string | number | null | undefined;
}

export type MembershipDecision =
  | { ok: true; verdict: MembershipVerdict }
  | { ok: false; status: number; body: { error: string } };

/**
 * The one decision both adapters make. `ask` is the client's membership call; it throws only when the answer is unknown.
 */
export async function decideMembership(
  headers: Record<string, string | string[] | undefined>,
  fromRoute: string | number | null | undefined,
  options: OrgMembershipOptions,
  ask: (organisationId: string, context: MembershipContext) => Promise<MembershipVerdict>,
): Promise<MembershipDecision> {
  const first = (name: string) => {
    const raw = headers[name];
    return (Array.isArray(raw) ? raw[0] : raw)?.trim() ?? '';
  };
  const routeOrg = fromRoute === null || fromRoute === undefined ? '' : String(fromRoute).trim();
  const organisationId = routeOrg !== '' ? routeOrg : first('x-org-id');
  const orgIdentifier = realOrgIdentifier(headers['x-org-identifier']);
  // Omitting both is not a bypass: an organisation-scoped route refuses when none is named.
  if (organisationId === '' && orgIdentifier === null) return { ok: false, status: 403, body: { error: 'organisation_required' } };

  const authorization = first('authorization');
  const context: MembershipContext = {
    bearerToken: authorization.startsWith('Bearer ') ? authorization.slice(7) : '',
    orgIdentifier,
    flavorCode: first('x-flavor-code') || null,
  };

  let verdict: MembershipVerdict;
  try {
    verdict = await ask(organisationId, context);
  } catch {
    return { ok: false, status: 503, body: { error: 'membership_check_unavailable' } };
  }

  const standing = options.membersOnly ? verdict.isMember : verdict.standing;
  if (standing) return { ok: true, verdict };
  switch (verdict.refusal) {
    case 'ORG_SCOPE_MISMATCH':
      return { ok: false, status: 403, body: { error: 'ORG_SCOPE_MISMATCH' } };
    case 'organisation_required':
      return { ok: false, status: 403, body: { error: 'organisation_required' } };
    case 'invalid_token':
      return { ok: false, status: 401, body: { error: 'invalid_token' } };
    default:
      // 403, not 401: the credential is good and the action is not permitted; a 401 makes the app retry a refresh.
      return { ok: false, status: 403, body: { error: 'not_a_member_of_organisation' } };
  }
}

export interface OrgsMembershipOptions {
  /** service_orbit_orgs' base, e.g. https://…/orbit-org-service. Required; no default. */
  orgsBaseUrl: string;
  timeoutMs?: number;
}

/** A yes is kept 60 s (the removal reach), a no 5 s (someone who just joined isn't held out), an unknown answer never. */
export const MEMBERSHIP_YES_TTL_MS = 60_000;
export const MEMBERSHIP_NO_TTL_MS = 5_000;
const MAX_ENTRIES = 5_000;

type Answer = { isMember: boolean; isAdmin: boolean; orgIdfr: number | null } | { refusal: MembershipRefusal };

/**
 * The ready-made predicate (M4): asks orgs' `GET /client/org-membership` as the caller, forwarding the caller's token and
 * the organisation headers. Throws when orgs did not answer (a timeout, a network error, a 5xx, an answer it can't read),
 * which the adapters turn into 503 `membership_check_unavailable`; nothing falls back to "yes".
 *
 * `internals` is a test seam, as in createAuthClient.
 */
export function orgsMembership(
  options: OrgsMembershipOptions,
  internals: { now?: () => number; fetchImpl?: typeof fetch } = {},
): (principal: { userId: string }, organisationId: string, context?: MembershipContext) => Promise<MembershipVerdict> {
  if (!options || typeof options.orgsBaseUrl !== 'string' || options.orgsBaseUrl === '') {
    throw new Error('orgsMembership: orgsBaseUrl is required. There is deliberately no default.');
  }
  const base = options.orgsBaseUrl.replace(/\/+$/, '');
  const timeoutMs = options.timeoutMs ?? 3_000;
  const now = internals.now ?? Date.now;
  const fetchImpl = internals.fetchImpl ?? fetch;
  const yes = new TtlCache<Answer>(MAX_ENTRIES, MEMBERSHIP_YES_TTL_MS, now);
  const no = new TtlCache<Answer>(MAX_ENTRIES, MEMBERSHIP_NO_TTL_MS, now);
  const inFlight = new Map<string, Promise<Answer>>();

  async function askOrgs(organisationId: string, context: MembershipContext): Promise<Answer> {
    const headers: Record<string, string> = { Authorization: `Bearer ${context.bearerToken}` };
    if (organisationId !== '') headers['x-org-id'] = organisationId;
    if (context.orgIdentifier !== null) headers['x-org-identifier'] = context.orgIdentifier;
    if (context.flavorCode !== null) headers['x-flavor-code'] = context.flavorCode;
    const res = await fetchImpl(`${base}/client/org-membership`, { method: 'GET', headers, signal: AbortSignal.timeout(timeoutMs) });
    let body: unknown = null;
    try {
      body = await res.json();
    } catch {
      /* read below */
    }
    const data = (body as { data?: Record<string, unknown> } | null)?.data;
    if (res.status === 200) {
      if (!data || typeof data.is_member !== 'boolean' || typeof data.is_admin !== 'boolean') {
        throw new Error('orgs answered 200 without is_member and is_admin');
      }
      const orgIdfr = typeof data.org_idfr === 'number' && Number.isInteger(data.org_idfr) ? data.org_idfr : null;
      return { isMember: data.is_member, isAdmin: data.is_admin, orgIdfr };
    }
    if (res.status === 400) return { refusal: 'organisation_required' };
    if (res.status === 401) return { refusal: 'invalid_token' };
    if (res.status === 403) {
      const code = data?.code ?? (body as { code?: unknown } | null)?.code;
      return { refusal: code === 'ORG_SCOPE_MISMATCH' ? 'ORG_SCOPE_MISMATCH' : 'not_a_member_of_organisation' };
    }
    throw new Error(`orgs answered ${res.status}`);
  }

  return async (principal, organisationId, context) => {
    if (!context || context.bearerToken === '') throw new Error('orgsMembership needs the caller\'s bearer token');
    // Both headers as sent and the flavour: a cached yes for one pair can never answer a mismatched pair.
    const key = JSON.stringify([principal.userId, organisationId, context.orgIdentifier, context.flavorCode]);
    let answer = yes.get(key) ?? no.get(key);
    if (!answer) {
      let pending = inFlight.get(key);
      if (!pending) {
        pending = askOrgs(organisationId, context).finally(() => inFlight.delete(key));
        inFlight.set(key, pending);
      }
      answer = await pending;
      // 401 is never kept: the token is auth's to judge, and requireAuth already caches that.
      if ('refusal' in answer) {
        if (answer.refusal !== 'invalid_token') no.set(key, answer);
      } else if (answer.isMember || answer.isAdmin) {
        yes.set(key, answer);
      } else {
        no.set(key, answer);
      }
    }
    if ('refusal' in answer) return { standing: false, isMember: false, orgIdfr: null, refusal: answer.refusal };
    const standing = answer.isMember || answer.isAdmin;
    return { standing, isMember: answer.isMember, orgIdfr: answer.orgIdfr, refusal: standing ? null : 'not_a_member_of_organisation' };
  };
}
